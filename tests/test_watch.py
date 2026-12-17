import io
import shutil
import sys
from datetime import datetime
from pathlib import Path

import pytest

import flood_logs
import vigie.watch as watch
from vigie.cli import main
from vigie.collect import collect
from vigie.parsers import unifiedlog
from vigie.rules import RULES_DIR
from vigie.sigma.engine import Engine
from vigie.sigma.loader import load_rules
from vigie.timeutils import UTC
from vigie.watch import FileSource, UnifiedLogSource, Watcher, WatchError

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2024, 3, 11, tzinfo=UTC)  # the day after the synthetic auth.log
LINE = (
    "Mar 10 09:00:{:02d} web01 sshd[100]: "
    "Failed password for root from 203.0.113.9 port 4{:04d} ssh2\n"
)


def append(path, text):
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)


@pytest.fixture
def auth_log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(LINE.format(0, 0) * 3, encoding="utf-8")
    return path


def test_file_source_reads_new_lines_only(auth_log):
    source = FileSource(auth_log, "authlog")
    assert source.poll(NOW) == []
    append(auth_log, LINE.format(1, 1) + LINE.format(2, 2))
    events = source.poll(NOW)
    assert [event.origin for event in events] == ["auth.log:4", "auth.log:5"]
    assert events[0].get("src_ip") == "203.0.113.9"
    assert source.report.events == 2


def test_file_source_waits_for_the_end_of_a_line(auth_log):
    source = FileSource(auth_log, "authlog")
    line = LINE.format(3, 3)
    append(auth_log, line[:30])
    assert source.poll(NOW) == []
    append(auth_log, line[30:])
    assert len(source.poll(NOW)) == 1


def test_file_source_follows_rotation(auth_log):
    source = FileSource(auth_log, "authlog")
    append(auth_log, LINE.format(4, 4))
    auth_log.rename(auth_log.with_name("auth.log.1"))
    assert len(source.poll(NOW)) == 1  # the last line of the rotated file
    auth_log.write_text(LINE.format(5, 5), encoding="utf-8")
    (event,) = source.poll(NOW)
    assert event.origin == "auth.log:1"


def test_file_source_follows_truncation(auth_log):
    source = FileSource(auth_log, "authlog")
    auth_log.write_text("", encoding="utf-8")
    assert source.poll(NOW) == []
    append(auth_log, LINE.format(6, 6))
    (event,) = source.poll(NOW)
    assert event.origin == "auth.log:1"


def test_classic_syslog_year_around_new_year(auth_log):
    source = FileSource(auth_log, "authlog")
    append(auth_log, "Dec 31 23:59:58 web01 sudo: pam_unix(sudo:session): session closed\n")
    (event,) = source.poll(datetime(2025, 1, 1, 0, 0, 5, tzinfo=UTC))
    assert event.timestamp.year == 2024


def test_file_source_reads_unified_log_exports(tmp_path):
    path = tmp_path / "live.ndjson"
    path.write_text("", encoding="utf-8")
    source = FileSource(path, "unifiedlog")
    fixture = FIXTURES / "unifiedlog" / "mac_sudo.ndjson"
    append(path, fixture.read_text(encoding="utf-8"))
    assert len(source.poll(NOW)) == len(unifiedlog.parse(fixture).events)


def test_unified_log_source_reads_log_stream_output():
    fixture = FIXTURES / "unifiedlog" / "mac_ssh.ndjson"
    command = [sys.executable, "-c", f"print(open({str(fixture)!r}).read(), end='')"]
    source = UnifiedLogSource(command=command)
    events = []
    with pytest.raises(WatchError, match=r"log stream stopped \(exit code 0\)"):
        for _ in range(500):
            events += source.poll(NOW)
            watch.time.sleep(0.01)
    source.close()
    assert len(events) == len(unifiedlog.parse(fixture).events) == 14
    assert events[0].origin == "log stream:2"  # line 1 is the "Filtering the log data" header


def test_unified_log_source_reports_why_log_stream_failed():
    command = [sys.executable, "-c", "import sys; sys.exit('log: Must be admin to run this')"]
    source = UnifiedLogSource(command=command)
    with pytest.raises(WatchError, match=r"exit code 1.*Must be admin"):
        for _ in range(500):
            source.poll(NOW)
            watch.time.sleep(0.01)
    source.close()


def make_watcher(tmp_path, sources, **options):
    notes = []
    watcher = Watcher(
        sources,
        load_rules(RULES_DIR),
        tmp_path / "out" / "report.html",
        out=io.StringIO(),
        notifier=lambda title, message: notes.append((title, message)),
        clock=lambda: NOW,
        **options,
    )
    return watcher, notes


def test_watcher_raises_the_alerts_of_analyze(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("", encoding="utf-8")
    watcher, notes = make_watcher(tmp_path, [FileSource(path, "authlog")])
    shutil.copyfileobj((FIXTURES / "authlog" / "auth.log").open(), path.open("a"))
    fired = watcher.step()

    def key(alert):
        return alert.rule.id, tuple(event.origin for event in alert.events)

    batch = Engine(load_rules(RULES_DIR)).evaluate(
        collect(FIXTURES / "authlog" / "auth.log").events
    )
    assert sorted(map(key, fired)) == sorted(map(key, batch.alerts))
    printed = watcher.out.getvalue().splitlines()
    assert len(printed) == 5  # 1 high, 3 medium, 1 low; the informational ones are hidden
    # A correlation is printed when it completes, with its group and size.
    assert (
        "2024-03-10 09:07:05Z  HIGH          SSH Login After Brute Force  [T1078.003, T1110.001]  "
        "src_ip=203.0.113.45 (11 events)"
    ) in printed
    assert notes == [
        ("Vigie: high alert", "SSH Login After Brute Force: src_ip=203.0.113.45 (11 events)")
    ]


def test_notifications_of_a_rule_wait_a_minute(tmp_path, auth_log):
    watcher, notes = make_watcher(tmp_path, [FileSource(auth_log, "authlog")], notify_level="low")
    append(auth_log, "".join(LINE.format(10 + i, i) for i in range(25)))
    watcher.step()
    # 25 failures make 2 brute force alerts: one notification.
    assert [title for title, _ in notes] == ["Vigie: medium alert"]


def test_notifications_off(tmp_path, auth_log):
    watcher, notes = make_watcher(tmp_path, [FileSource(auth_log, "authlog")], notify_level=None)
    append(auth_log, "".join(LINE.format(10 + i, i) for i in range(10)))
    assert len(watcher.step()) == 1
    assert notes == []


def test_live_and_final_report(tmp_path, auth_log):
    watcher, _ = make_watcher(tmp_path, [FileSource(auth_log, "authlog")], refresh=7)
    append(auth_log, "".join(LINE.format(10 + i, i) for i in range(10)))
    watcher.step()
    watcher.update_report()
    html = watcher.report_path.read_text(encoding="utf-8")
    assert '<meta http-equiv="refresh" content="7">' in html
    assert 'id="live"' in html and ">Live</button></strong>" in html
    assert "SSH Brute Force" in html
    assert '<span class="n" data-count="10">10</span> <span class="l">' in html
    assert ">events analyzed</span>" in html
    watcher.write_report(live=False)
    html = watcher.report_path.read_text(encoding="utf-8")
    assert 'http-equiv="refresh"' not in html
    assert "ran from 2024-03-11 00:00:00Z to 2024-03-11 00:00:00Z" in html
    assert not list(watcher.report_path.parent.glob(".*.tmp"))


class Interrupting:
    """A source that stops the watch on its second poll, as Ctrl-C would."""

    def __init__(self):
        self.report = watch.FileReport("test", "authlog", 0)
        self.polls = 0
        self.closed = False

    def poll(self, now):
        self.polls += 1
        if self.polls == 2:
            raise KeyboardInterrupt
        return []

    def close(self):
        self.closed = True


def test_run_writes_the_final_report_on_ctrl_c(tmp_path):
    source = Interrupting()
    watcher, _ = make_watcher(tmp_path, [source])
    watcher.run(interval=0)
    assert source.closed
    assert 'http-equiv="refresh"' not in watcher.report_path.read_text(encoding="utf-8")


# --- Command line --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ([], "nothing to watch"),
        (["missing.log"], "no such file"),
        (["--refresh", "0", "auth.log"], "--refresh expects a positive number"),
        (["evtx/DE_1102_security_log_cleared.evtx"], "vigie watch follows auth.log files"),
        (["authlog/auth.log.2.gz"], "vigie watch follows auth.log files"),
        (["--tz", "Mars/Olympus", "auth.log"], "unknown time zone"),
    ],
)
def test_watch_usage_errors(tmp_path, monkeypatch, capsys, extra, message):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "auth.log").write_text("", encoding="utf-8")
    shutil.copytree(FIXTURES / "evtx", tmp_path / "evtx")
    (tmp_path / "authlog").mkdir()
    (tmp_path / "authlog" / "auth.log.2.gz").write_bytes(b"")
    assert main(["watch", *extra]) == 2
    assert message in capsys.readouterr().err


def test_watch_macos_needs_macos(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "linux")
    assert main(["watch", "--macos"]) == 2
    assert "needs macOS" in capsys.readouterr().err


def test_watch_command(tmp_path, monkeypatch, capsys, auth_log):
    def stop(_seconds):
        append(auth_log, "".join(LINE.format(10 + i, i) for i in range(10)))
        raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", stop)
    out = tmp_path / "out"
    assert main(["watch", str(auth_log), "-o", str(out), "--notify-level", "off"]) == 0
    printed = capsys.readouterr().out
    assert f"Watching {auth_log} with 53 rules. Stop with Ctrl-C." in printed
    assert "Alerts at level low and above are printed." in printed
    assert f"Stopped. Read 0 events, alerts: none. Report: {out / 'report.html'}" in printed
    assert (out / "report.html").is_file()


def test_alert_line_lists_attack_and_atlas_techniques(tmp_path, auth_log):
    rule = tmp_path / "rules" / "atlas.yml"
    rule.parent.mkdir()
    rule.write_text(
        "title: Failed Password Seen As A Tool Call\n"
        "status: test\n"
        "tags: [attack.t1110, atlas.aml.t0053]\n"
        "logsource: {product: linux, service: sshd}\n"
        "detection: {selection: {action: ssh_failed_password}, condition: selection}\n"
        "level: low\n",
        encoding="utf-8",
    )
    watcher = Watcher(
        [FileSource(auth_log, "authlog")],
        load_rules(rule),
        tmp_path / "out" / "report.html",
        out=io.StringIO(),
        notifier=lambda title, message: None,
        clock=lambda: NOW,
    )
    append(auth_log, LINE.format(1, 1))
    (alert,) = watcher.step()
    assert "Failed Password Seen As A Tool Call  [T1110, AML.T0053]  " in watcher.format_alert(
        alert
    )


def test_live_report_lists_every_source_and_says_where_every_alert_is(tmp_path):
    """The live page groups a flooded rule's alerts like vigie analyze, lists every
    source, and sends its reader to the terminal, which prints every alert."""
    path = tmp_path / "auth.log"
    path.write_text("", encoding="utf-8")
    watcher, _ = make_watcher(tmp_path, [FileSource(path, "authlog")])
    append(path, flood_logs.lost_in_the_middle())
    assert len(watcher.step()) == 62
    watcher.write_report(live=False)
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert f"<code>src_ip = {flood_logs.ATTACKER}</code>" in html
    assert "Every alert is printed in the terminal where <code>vigie watch</code> runs" in html
    assert "<code>vigie watch --all-alerts</code>" in html
    assert "report.json" not in html.split('id="alerts"')[1].split('id="timeline"')[0]
    assert watcher.out.getvalue().count(" SSH Brute Force ") == 62


def test_watch_all_alerts(tmp_path, monkeypatch, capsys):
    path = tmp_path / "auth.log"
    path.write_text("", encoding="utf-8")

    def flood_then_stop(_seconds):
        if path.stat().st_size:
            raise KeyboardInterrupt
        append(path, flood_logs.lost_in_the_middle())

    monkeypatch.setattr(watch.time, "sleep", flood_then_stop)
    for option, cards, listings in (([], 25, 1), (["--all-alerts"], 62, 0)):
        out = tmp_path / f"out{len(option)}"
        path.write_text("", encoding="utf-8")
        argv = ["watch", str(path), "-o", str(out), "--notify-level", "off", *option]
        assert main(argv) == 0
        html = (out / "report.html").read_text(encoding="utf-8")
        assert html.count('<article class="card sev-') == cards
        assert html.count('<article class="card sources-card ') == listings
    capsys.readouterr()


# --- AI agent logs -------------------------------------------------------------------


def test_file_source_follows_agent_logs_with_their_state(tmp_path):
    path = tmp_path / "agent.jsonl"
    path.write_text("", encoding="utf-8")
    source = FileSource(path, "agentlog")
    lines = (FIXTURES / "agentlog" / "agent_system_prompt.jsonl").read_text(encoding="utf-8")
    system, prompt, response = lines.splitlines(keepends=True)
    append(path, system + prompt)
    assert [event.get("type") for event in source.poll(NOW)] == ["system", "prompt"]
    append(path, response)
    (event,) = source.poll(NOW)
    # The system prompt read in an earlier poll is still known: the leak is recognized.
    assert event.get("system_prompt_echo") == "true"
    assert event.origin == "agent.jsonl:3"


def test_watcher_raises_the_alerts_of_analyze_on_agent_logs(tmp_path):
    fixture = FIXTURES / "agentlog" / "agent_indirect_injection.jsonl"
    path = tmp_path / "agent.jsonl"
    path.write_text("", encoding="utf-8")
    watcher, _ = make_watcher(tmp_path, [FileSource(path, "agentlog")])
    append(path, fixture.read_text(encoding="utf-8"))
    fired = watcher.step()

    def key(alert):
        return alert.rule.id, tuple(event.get("type") for event in alert.events)

    batch = Engine(load_rules(RULES_DIR)).evaluate(collect(fixture).events)
    assert sorted(map(key, fired)) == sorted(map(key, batch.alerts))
    printed = watcher.out.getvalue()
    assert "AI Agent Sensitive Tool Call After Prompt Injection  [AML.T0051.001, AML.T0053]" in (
        printed
    )


def test_watch_command_accepts_agent_logs(tmp_path, monkeypatch, capsys):
    path = tmp_path / "agent.jsonl"
    shutil.copy(FIXTURES / "agentlog" / "agent_benign.jsonl", path)

    sleeps = []

    def sleep(_seconds):
        sleeps.append(_seconds)
        if len(sleeps) == 1:  # the agent writes new lines, read at the next step
            append(path, (FIXTURES / "agentlog" / "agent_jailbreak.jsonl").read_text("utf-8"))
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", sleep)
    out = tmp_path / "out"
    assert main(["watch", str(path), "-o", str(out), "--notify-level", "off"]) == 0
    printed = capsys.readouterr().out
    assert f"Watching {path} with 53 rules." in printed
    assert printed.count("MEDIUM        LLM Jailbreak Attempt  [AML.T0054]") == 2
    assert "Stopped. Read 5 events, alerts: 2 medium." in printed
    assert "LLM Jailbreak Attempt" in (out / "report.html").read_text(encoding="utf-8")


class TTY(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


def test_terminal_shows_alert_toasts_above_a_status_line(tmp_path, auth_log):
    from vigie.term import Console

    console = Console(TTY(), TTY(), environ={}, platform="linux")
    watcher, _ = make_watcher(tmp_path, [FileSource(auth_log, "authlog")], console=console)
    append(auth_log, "".join(LINE.format(10 + i, i) for i in range(10)))
    watcher.step()
    printed = console.out.getvalue()
    assert " MEDIUM " in printed and "SSH Brute Force" in printed and "T1110.001" in printed
    # The status line is redrawn at the bottom: sources, events, rate, alerts.
    status = printed.rsplit("\r\033[2K", 1)[-1]
    assert "watching 1 source" in status and "10 events" in status
    assert "1 alert (1 medium)" in status


def test_plain_console_prints_plain_lines(tmp_path, auth_log):
    from vigie.term import Console

    console = Console(TTY(), TTY(), plain=True)
    watcher, _ = make_watcher(tmp_path, [FileSource(auth_log, "authlog")], console=console)
    watcher.out = console.out
    append(auth_log, "".join(LINE.format(10 + i, i) for i in range(10)))
    watcher.step()
    printed = console.out.getvalue()
    assert "\033" not in printed
    assert "MEDIUM        SSH Brute Force  [T1110.001]" in printed


def test_warnings_are_made_like_a_list():
    assert watch.Warnings() == [] and watch.Warnings(["a", "b"]) == ["a", "b"]
    kept = watch.Warnings(iter(["a", "b", "c", "d"]), limit=2)
    assert kept == ["a", "b", "2 more warnings not kept (the first 2 are above)"]
    assert kept.limit == 2 and kept.dropped == 2
    copied = type(kept)(kept)  # what copying a list by its type does
    assert copied[:2] == ["a", "b"] and copied.limit == watch.MAX_WARNINGS


def test_a_watch_keeps_a_bounded_number_of_warnings(tmp_path, monkeypatch):
    # A log malformed on every line, followed for days: the warnings stop growing.
    monkeypatch.setattr(watch, "MAX_WARNINGS", 5)
    path = tmp_path / "agent.jsonl"
    path.write_text("", encoding="utf-8")
    source = FileSource(path, "agentlog")
    with path.open("a", encoding="utf-8") as stream:
        stream.write("not json\n" * 1000)
    source.poll(NOW)
    warnings = source.report.warnings
    assert len(warnings) == 6
    assert warnings[-1] == "995 more warnings not kept (the first 5 are above)"
    # The count of lines skipped for their length still appears, and stays up to date.
    monkeypatch.setitem(watch.LINE_LIMITS, "agentlog", 100)
    with path.open("a", encoding="utf-8") as stream:
        stream.write("x" * 200 + "\n" + "not json\n" + "y" * 300 + "\n")
    source.poll(NOW)
    assert len(warnings) == 7
    assert "2 lines longer than 100 bytes skipped (first at line 1001)" in warnings[5]
    assert warnings[-1] == "996 more warnings not kept (the first 5 are above)"
