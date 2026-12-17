import gc
import io
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

import flood_logs
from vigie import __version__, cli
from vigie.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def logs(tmp_path):
    folder = tmp_path / "logs"
    folder.mkdir()
    shutil.copy(FIXTURES / "authlog" / "auth.log", folder / "auth.log")
    shutil.copy(FIXTURES / "evtx" / "DE_1102_security_log_cleared.evtx", folder)
    return folder


def test_analyze_writes_html_and_markdown_by_default(logs, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["analyze", str(logs), "-o", str(out), "--year", "2024"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["report.html", "report.md"]
    stdout = capsys.readouterr().out
    assert (
        "Read 141 events from 2 file(s), 1 parser warning(s) listed in the report. 53 rules loaded."
        in stdout
    )
    assert "Alerts: 2 high, 3 medium, 1 low (3 below low not shown)." in stdout
    assert "SSH Login After Brute Force" in (out / "report.md").read_text(encoding="utf-8")


def test_analyze_json_and_min_level(logs, tmp_path):
    out = tmp_path / "out"
    args = ["analyze", str(logs), "-o", str(out), "--format", "json", "--min-level", "high"]
    assert main([*args, "--year", "2024"]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["min_level"] == "high"
    assert {alert["rule"]["level"] for alert in data["alerts"]} == {"high"}


def test_full_timeline(logs, tmp_path):
    out = tmp_path / "out"
    argv = ["analyze", str(logs), "-o", str(out), "--format", "json", "--full-timeline"]
    assert main(argv) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert len(data["timeline"]) == data["event_count"] == 141


def test_utc_needs_no_time_zone_database(logs, tmp_path, monkeypatch):
    # Windows has no time zone database of its own: the default must not need one.
    def no_database(name):
        raise cli.ZoneInfoNotFoundError(name)

    monkeypatch.setattr(cli, "ZoneInfo", no_database)
    out = tmp_path / "out"
    argv = ["analyze", str(logs), "-o", str(out), "--format", "json", "--year", "2024"]
    assert main(argv) == 0
    assert main([*argv, "--tz", "utc"]) == 0
    assert main([*argv, "--tz", "Europe/Berlin"]) == 2


def test_time_zone_shifts_classic_syslog(logs, tmp_path):
    out = tmp_path / "out"
    argv = ["analyze", str(logs), "-o", str(out), "--format", "json", "--year", "2024"]
    assert main([*argv, "--tz", "Europe/Berlin"]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    (chain,) = [a for a in data["alerts"] if a["rule"]["title"] == "SSH Login After Brute Force"]
    assert chain["first_seen"] == "2024-03-10T08:05:42Z"  # 09:05:42 in Berlin (UTC+1)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names are always Unicode")
def test_undecodable_text_does_not_break_the_report(tmp_path):
    folder = tmp_path / "logs"
    folder.mkdir()
    # A file name that is not valid UTF-8 decodes to a lone surrogate (PEP 383).
    name = os.fsdecode(b"auth-\xff.log")
    try:
        shutil.copy(FIXTURES / "authlog" / "auth.log", folder / name)
    except OSError as exc:  # APFS (macOS) only accepts UTF-8 file names
        pytest.skip(f"the file system rejects non UTF-8 names: {exc.strerror}")
    out = tmp_path / "out"
    argv = ["analyze", str(folder), "-o", str(out), "--format", "html,md,json"]
    assert main(argv) == 0
    for report in ("report.html", "report.md", "report.json"):
        assert "auth-\\udcff.log" in (out / report).read_text(encoding="utf-8")


def test_custom_rules_replace_the_shipped_ones(logs, tmp_path, capsys):
    rule = tmp_path / "rule.yml"
    rule.write_text(
        "title: Any Cron Session\nlevel: low\nlogsource: {product: linux, service: auth}\n"
        "detection: {sel: {program: CRON}, condition: sel}\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    assert main(["analyze", str(logs), "-o", str(out), "--rules", str(rule)]) == 0
    assert "1 rules loaded" in capsys.readouterr().out


def _rules_folder(tmp_path, *, valid):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "broken.yml").write_text("title: Broken\nlevel: nope\n", encoding="utf-8")
    if valid:
        (folder / "cron.yml").write_text(
            "title: Any Cron Session\nlevel: low\nlogsource: {product: linux, service: auth}\n"
            "detection: {sel: {program: CRON}, condition: sel}\n",
            encoding="utf-8",
        )
    return folder


def test_rejected_rules_are_reported(logs, tmp_path, capsys):
    rules = _rules_folder(tmp_path, valid=True)
    assert main(["analyze", str(logs), "-o", str(tmp_path / "out"), "--rules", str(rules)]) == 0
    captured = capsys.readouterr()
    assert "warning: rule rejected:" in captured.err
    assert "1 rules loaded" in captured.out


def test_no_valid_rule_is_an_error(logs, tmp_path, capsys):
    rules = _rules_folder(tmp_path, valid=False)
    out = tmp_path / "out"
    assert main(["analyze", str(logs), "-o", str(out), "--rules", str(rules)]) == 2
    err = capsys.readouterr().err
    assert "warning: rule rejected:" in err
    assert "no valid rule loaded" in err
    assert not out.exists()


def test_missing_rules_path_is_an_error(logs, tmp_path, capsys):
    argv = ["analyze", str(logs), "-o", str(tmp_path / "out"), "--rules", str(tmp_path / "nope")]
    assert main(argv) == 2
    assert "no such rule file or directory" in capsys.readouterr().err


def test_output_must_not_be_a_file(logs, tmp_path, capsys):
    target = tmp_path / "report.html"
    target.write_text("keep me", encoding="utf-8")
    assert main(["analyze", str(logs), "-o", str(target)]) == 2
    assert "--output must be a folder" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "keep me"


def test_timeline_limit(logs, tmp_path, capsys):
    out = tmp_path / "out"
    argv = ["analyze", str(logs), "-o", str(out), "--format", "json", "--full-timeline"]
    assert main([*argv, "--timeline-limit", "3"]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert len(data["timeline"]) == 3
    assert data["timeline_omitted"] == 138
    assert data["timeline_head"] == 2  # the first two events and the last one
    assert "Timeline: 138 event(s) between the first 2 and the last 1 left out" in (
        capsys.readouterr().out
    )


def test_empty_folder_warns(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    assert main(["analyze", str(tmp_path / "empty"), "-o", str(tmp_path / "out")]) == 0
    assert "no supported log file found" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--format", "pdf"], "--format expects html, md or json"),
        (["--format", ","], "--format expects html, md or json"),
        (["--tz", "Mars/Olympus"], "unknown time zone"),
        (["--year", "0"], "--year expects a year from 1 to 9999"),
        (["--year", "10000"], "--year expects a year from 1 to 9999"),
        (["--timeline-limit", "0"], "--timeline-limit expects a positive number"),
    ],
)
def test_usage_errors(logs, tmp_path, capsys, extra, message):
    assert main(["analyze", str(logs), "-o", str(tmp_path / "out"), *extra]) == 2
    assert message in capsys.readouterr().err


def test_missing_logs(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope")]) == 2
    assert "no such file or directory" in capsys.readouterr().err


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 53
    assert lines[0].startswith("high")
    assert any("SSH Failed Password (feeds a correlation)" in line for line in lines)
    assert any("[T1003.001]" in line for line in lines)


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"vigie {__version__}"


def test_broken_pipe_is_quiet(monkeypatch):
    """`vigie rules | head` must not end with a traceback."""
    import vigie.cli as cli

    def broken(_args):
        raise BrokenPipeError

    redirected = []
    monkeypatch.setattr(cli, "_list_rules", broken)
    monkeypatch.setattr(cli.os, "dup2", lambda *args: redirected.append(args))
    assert main(["rules"]) == 1
    assert len(redirected) == 1


def test_system_error_is_one_line_not_a_traceback(logs, tmp_path, capsys):
    """An OSError no command checks for (here a file where a folder must be created)."""
    (tmp_path / "taken").write_text("keep me", encoding="utf-8")
    out = tmp_path / "taken" / "report"
    assert main(["analyze", str(logs), "-o", str(out), "--year", "2024", "--plain"]) == 1
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1, lines
    # The path the system names: the folder to create, or (on Windows) the file in its way.
    assert lines[0].startswith("vigie: error: ")
    assert lines[0].endswith((str(out), str(out.parent)))
    assert (tmp_path / "taken").read_text(encoding="utf-8") == "keep me"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (PermissionError(13, "Permission denied", "/srv/out"), "permission denied: /srv/out"),
        # (errno, strerror, filename, winerror, filename2), as os.rename raises it
        (
            OSError(18, "Invalid cross-device link", "/a", None, "/b"),
            "invalid cross-device link: /a -> /b",
        ),
        (
            OSError(28, "No space left on device", b"/srv/r\xc3\xa9port"),
            "no space left on device: /srv/r\xe9port",
        ),
        (OSError("the disk went away"), "the disk went away"),
        (ConnectionRefusedError(), "ConnectionRefusedError"),
    ],
)
def test_system_errors_are_printed_with_exit_code_1(monkeypatch, capsys, error, message):
    def failing(_args):
        raise error

    monkeypatch.setattr(cli, "_list_rules", failing)
    assert main(["rules"]) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"vigie: error: {message}")
    assert len(err.splitlines()) == 1


def test_other_exceptions_keep_their_traceback(monkeypatch):
    """The backstop is for the system's errors only: a bug must not be hidden."""

    def buggy(_args):
        raise KeyError("a bug")

    monkeypatch.setattr(cli, "_list_rules", buggy)
    with pytest.raises(KeyError, match="a bug"):
        main(["rules"])


def test_rules_command_reports_rejected_rules(tmp_path, capsys):
    assert main(["rules", "--rules", str(_rules_folder(tmp_path, valid=True))]) == 0
    captured = capsys.readouterr()
    assert captured.out.splitlines() == ["low           Any Cron Session  []"]
    assert "warning: rule rejected:" in captured.err


def test_rules_command_without_valid_rule(tmp_path, capsys):
    assert main(["rules", "--rules", str(_rules_folder(tmp_path, valid=False))]) == 2
    assert "no valid rule loaded" in capsys.readouterr().err


# --- Friendlier command line ---------------------------------------------------------


class TTY(io.StringIO):
    """Standard output that says it is a terminal."""

    encoding = "utf-8"

    def isatty(self):
        return True


def use_terminal(monkeypatch):
    """Make stdout a terminal (inside the test: pytest resets sys.stdout after setup)."""
    out = TTY()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)
    monkeypatch.setattr("vigie.term.time.sleep", lambda _seconds: None)
    # On Windows, stands for a console where escape sequences could be turned on.
    monkeypatch.setattr("vigie.term.enable_windows_vt", lambda _stream: True)
    return out


@pytest.fixture
def browser(monkeypatch):
    opened = []
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: opened.append(url) or True)
    return opened


def test_terminal_gets_a_summary_box(logs, tmp_path, monkeypatch):
    terminal = use_terminal(monkeypatch)
    out = tmp_path / "out"
    assert main(["analyze", str(logs), "-o", str(out), "--year", "2024"]) == 0
    printed = terminal.getvalue()
    assert "\033[" in printed and "Summary" in printed and "Top alerts" in printed
    assert "SSH Login After Brute Force" in printed
    # The report paths come last, after a tip about --open.
    lines = printed.rstrip("\n").splitlines()
    assert "--open" in lines[-2]
    assert lines[-1].endswith(f"{out / 'report.html'}, {out / 'report.md'}")


@pytest.mark.parametrize("how", ["NO_COLOR", "--plain"])
def test_no_color_and_plain_print_what_a_pipe_gets(logs, tmp_path, monkeypatch, how):
    terminal = use_terminal(monkeypatch)
    piped = io.StringIO()
    monkeypatch.setattr(sys, "stdout", piped)
    assert main(["analyze", str(logs), "-o", str(tmp_path / "a"), "--year", "2024"]) == 0
    monkeypatch.setattr(sys, "stdout", terminal)
    argv = ["analyze", str(logs), "-o", str(tmp_path / "a"), "--year", "2024"]
    if how == "NO_COLOR":
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        argv.append("--plain")
    assert main(argv) == 0
    assert terminal.getvalue() == piped.getvalue()
    assert "\033" not in terminal.getvalue()


def test_open_shows_the_report_in_the_browser(logs, tmp_path, capsys, browser):
    out = tmp_path / "out"
    assert main(["analyze", str(logs), "-o", str(out), "--open"]) == 0
    assert browser == [(out / "report.html").resolve().as_uri()]
    lines = capsys.readouterr().out.splitlines()
    assert lines[-2] == "Opening the report in your browser."
    assert lines[-1].startswith("Report: ")


def test_open_without_a_browser_warns(logs, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: False)
    assert main(["analyze", str(logs), "-o", str(tmp_path / "out"), "--open"]) == 0
    assert "could not open a browser" in capsys.readouterr().err


def test_open_needs_the_html_report(logs, tmp_path, capsys, browser):
    assert main(["analyze", str(logs), "-o", str(tmp_path), "--format", "json", "--open"]) == 2
    assert "--open opens the HTML report" in capsys.readouterr().err
    assert browser == []


def test_demo_writes_and_opens_a_report(tmp_path, capsys, browser):
    out = tmp_path / "demo"
    assert main(["demo", "-o", str(out)]) == 0
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "LLM Prompt Injection In Retrieved Content Or Tool Result" in html
    assert "Poisoned MCP Tool Description" in html
    assert "SSH Login After Brute Force" in html
    assert sorted(p.name for p in out.iterdir()) == ["report.html"]
    assert browser == [(out / "report.html").resolve().as_uri()]
    printed = capsys.readouterr().out
    assert printed.startswith("Analyzing the sample logs shipped with Vigie")
    assert "Read 90 events from 9 file(s)" in printed


def test_demo_no_open(tmp_path, capsys, browser):
    out = tmp_path / "demo"
    assert main(["demo", "--no-open", "-o", str(out)]) == 0
    assert (out / "report.html").is_file()
    assert browser == []
    assert capsys.readouterr().out.splitlines()[-1] == f"Report: {out / 'report.html'}"


def test_demo_defaults_to_a_new_temporary_folder(capsys, browser, monkeypatch, tmp_path):
    monkeypatch.setattr(cli.tempfile, "tempdir", str(tmp_path))
    assert main(["demo", "--no-open"]) == 0
    (folder,) = tmp_path.glob("vigie-demo-*")
    assert (folder / "report.html").is_file()


def test_demo_prints_the_real_path_of_its_temporary_folder(capsys, browser, monkeypatch, tmp_path):
    # A link stands in for a Windows short 8.3 name of %TEMP%: another name for
    # the same folder, which only resolve() turns into the real one.
    real = tmp_path / "a-long-folder-name"
    real.mkdir()
    alias = tmp_path / "ALONGF~1"
    try:
        alias.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    monkeypatch.setattr(cli.tempfile, "tempdir", str(alias))
    assert main(["demo", "--no-open"]) == 0
    (folder,) = real.glob("vigie-demo-*")
    last = capsys.readouterr().out.splitlines()[-1]
    assert last == f"Report: {folder.resolve() / 'report.html'}"
    assert "ALONGF~1" not in last


def test_demo_samples_are_copies_of_the_fixtures():
    from vigie.demo import DEMO_LOGS

    names = sorted(path.name for path in DEMO_LOGS.iterdir())
    assert "auth.log" in names and len(names) == 9
    for path in DEMO_LOGS.iterdir():
        folder = "authlog" if path.name == "auth.log" else "agentlog"
        assert path.read_bytes() == (FIXTURES / folder / path.name).read_bytes(), path.name


def test_errors_say_what_to_try(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope")]) == 2
    err = capsys.readouterr().err
    assert err.splitlines()[0] == f"vigie: error: no such file or directory: {tmp_path / 'nope'}"
    assert err.splitlines()[1].startswith("hint: ") and "vigie demo" in err
    (tmp_path / "empty").mkdir()
    assert main(["analyze", str(tmp_path / "empty"), "-o", str(tmp_path / "out")]) == 0
    err = capsys.readouterr().err
    assert "no supported log file found" in err and ".evtx" in err and "vigie demo" in err


def test_no_command_prints_help_with_examples(capsys):
    assert main([]) == 2
    printed = capsys.readouterr().out
    assert "vigie demo" in printed and "vigie analyze ./logs --open" in printed


def test_all_alerts(tmp_path, capsys):
    """A SYNTHETIC auth.log: 300 failed logins from one address make 30 brute force alerts."""
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "auth.log").write_text(
        "".join(
            f"Mar 10 09:{i // 60:02d}:{i % 60:02d} web01 sshd[1]: Failed password for root "
            f"from 203.0.113.66 port {4000 + i} ssh2\n"
            for i in range(300)
        ),
        encoding="utf-8",
    )
    grouped, every = tmp_path / "grouped", tmp_path / "every"
    argv = ["analyze", str(logs), "--year", "2024", "--format", "html,md,json", "-o"]
    assert main([*argv, str(grouped)]) == 0
    assert (
        "Cards: 30 alerts in 1 card in the HTML and Markdown reports, which list the 1 source "
        "of the grouped rule; they do not show the evidence of 27 alerts, which report.json "
        "has: those of sources with neither a card nor a line, and those of a card or a source "
        "past its examples or its lines (--all-alerts gives each alert a card)."
    ) in capsys.readouterr().out
    assert main([*argv, str(every), "--all-alerts"]) == 0
    assert "Cards:" not in capsys.readouterr().out
    html = (grouped / "report.html").read_text(encoding="utf-8")
    # One card for the address, and the list of the rule's sources before it.
    assert html.count('<article class="card ') == 2 and 'data-alerts="30"' in html
    assert html.count('<article class="card sources-card ') == 1
    assert (every / "report.html").read_text(encoding="utf-8").count('<article class="card ') == 30
    for folder in (grouped, every):
        data = json.loads((folder / "report.json").read_text(encoding="utf-8"))
        assert data["alert_count"] == len(data["alerts"]) == 30


@pytest.fixture
def flooded(tmp_path):
    """The flood of the review (tests/flood_logs.py): one alert of the attacker under 750."""
    folder = tmp_path / "flooded"
    folder.mkdir()
    (folder / "auth.log").write_text(flood_logs.buried(), encoding="utf-8")
    return folder


def test_no_source_drops_out_of_the_default_reports(flooded, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["analyze", str(flooded), "-o", str(out), "--year", "2024"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["report.html", "report.md"]
    html = (out / "report.html").read_text(encoding="utf-8")
    markdown = (out / "report.md").read_text(encoding="utf-8")
    for page in (html, markdown):
        assert flood_logs.ATTACKER in page
        # Each of the 26 addresses, in the list of the rule's sources at least.
        assert all(flood_logs.decoy(index) in page for index in range(25))
    # No report.json was written: neither page nor the summary sends the reader to one.
    assert "No JSON report was written with this page" in html
    assert "No JSON report was written with this file" in markdown
    # The page also holds every text of its catalog, for its script: leave those out.
    page = re.sub(r'<script type="application/json" id="vigie-i18n">.*?</script>', "", html)
    assert "JSON report." not in page + markdown and "next to this" not in page + markdown
    printed = capsys.readouterr().out
    assert (
        "Cards: 751 alerts in 25 cards in the HTML and Markdown reports, which list the 26 "
        "sources of the grouped rule; they do not show the evidence of 678 alerts: those of "
        "sources with neither a card nor a line, and those of a card or a source past its "
        "examples or its lines (--all-alerts gives each alert a card)."
    ) in printed
    assert "json" not in printed.split("Cards:")[1].split("\n")[0]


def test_reports_name_report_json_only_when_it_is_written(flooded, tmp_path, capsys):
    out = tmp_path / "out"
    argv = ["analyze", str(flooded), "-o", str(out), "--year", "2024", "--format", "md,json"]
    assert main(argv) == 0
    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "report.json, written next to this file, lists every alert" in markdown
    assert "No JSON report was written" not in markdown
    printed = capsys.readouterr().out
    assert "Cards: 751 alerts in 25 cards in the Markdown report, which list the 26" in printed
    assert "the evidence of 678 alerts, which report.json has: those of sources" in printed
    # A JSON report alone has no cards: the summary does not speak of any.
    assert main([*argv[:-1], "json"]) == 0
    assert "Cards:" not in capsys.readouterr().out


def test_terminal_summary_names_what_the_cards_leave_out(flooded, tmp_path, monkeypatch):
    terminal = use_terminal(monkeypatch)
    argv = ["analyze", str(flooded), "-o", str(tmp_path / "out"), "--year", "2024"]
    assert main(argv) == 0
    assert "751 alerts in 25 cards, the 26 sources listed (--all-alerts: a card each)" in (
        terminal.getvalue()
    )
    terminal.truncate(0)
    assert main([*argv, "--format", "html,json"]) == 0
    assert "the 26 sources listed; report.json has every alert" in terminal.getvalue()


def test_analyze_pauses_the_garbage_collector(logs, tmp_path, monkeypatch):
    """The cyclic collector is off while an analysis runs, and on again afterwards."""
    seen = []
    run = cli._run

    def spy(*args, **kwargs):
        seen.append(gc.isenabled())
        return run(*args, **kwargs)

    monkeypatch.setattr(cli, "_run", spy)
    assert main(["analyze", str(logs), "-o", str(tmp_path / "out"), "--format", "json"]) == 0
    assert seen == [False] and gc.isenabled()

    def broken(*args, **kwargs):
        raise cli.UsageError("stop")

    monkeypatch.setattr(cli, "_run", broken)
    assert main(["analyze", str(logs), "-o", str(tmp_path / "out")]) == 2
    assert gc.isenabled()
