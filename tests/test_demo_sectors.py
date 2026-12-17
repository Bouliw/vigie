"""The sector examples of ``vigie demo --example`` and ``vigie assess --demo``, and the app's cards.

Each example is one day at a fictitious organization: its logs must raise the alerts of its
story, its questionnaire must be the generic one answered, and the assessment crossed with
both must say something meaningful under the threat profile of its sector.
"""

import http.client
import ipaddress
import json
import re
import threading
import time
from datetime import datetime, timedelta

import pytest

from vigie.analysis import analyze
from vigie.assess import questionnaire as questionnaires
from vigie.assess.engine import assess, observed_techniques
from vigie.assess.knowledge import default_knowledge
from vigie.cli import main
from vigie.demo import DEMO_ASSESSMENT, DEMOS, SECTORS_DIR, demo_for
from vigie.report.builder import build_report
from vigie.timeutils import UTC
from vigie.ui.server import App, make_server

SECTORS = ("bank", "health", "industry")

# Every rule that fires on the example, informational ones included.
EXPECTED_RULES = {
    "bank": {
        "6a55e742-68fb-4b56-8a9d-3364684fe986",  # PowerShell Encoded Command Execution
        "6cf25939-c0a0-43f8-bb43-34d254f459cb",  # Windows Logon Brute Force From Single Source
        "bf0ebcbf-b7ab-4600-8558-54ec2de7b272",  # Kerberos Password Spraying From Single Source
        "b2f53816-dce1-4a25-82ba-f9879e134928",  # Suspicious Scheduled Task Created
        "2c1226b5-f15c-4283-87bc-4cfade019cc6",  # Invisible Unicode Tag Text In LLM Input
        "3bae5d5e-2f8a-455c-bb7a-2d7be6144de4",  # LLM Prompt Injection In Retrieved Content...
        "99ee5c2d-b5e7-47d6-b14b-3358dd2300a8",  # AI Agent Sensitive Tool Call After Prompt Inj.
        "b483ddeb-f337-4f08-8869-bcc47f0bf6ad",  # AI Agent Sensitive Tool Call (informational)
        "57c548dc-da0b-420c-9ae5-db829cb1edc2",  # Payment Card Or IBAN In LLM Response
    },
    "health": {
        "6cf25939-c0a0-43f8-bb43-34d254f459cb",  # Windows Logon Brute Force From Single Source
        "6a55e742-68fb-4b56-8a9d-3364684fe986",  # PowerShell Encoded Command Execution
        "d44cf25a-9d55-4b94-a59f-d4ca3362fac3",  # File Download Via Certutil
        "cbea5c72-bafb-4200-b58d-fa251eeef003",  # LSASS Memory Access With Credential Dumping
        "4d9d8b96-f9b9-4454-86d2-5dc723e625bb",  # PsExec-Like Service Installed (two servers)
        "a03abeec-d83e-4d29-93f3-1304bb90594e",  # Hidden User Account Created
        "87270cf5-a164-4eb4-bd0b-f92d2ef57c1c",  # User Account Created
        "e28d89fc-b094-4869-be4d-63c90efcdd22",  # Important Windows Event Log Cleared
        "bbb4b441-8965-4e18-8efe-12bec2b08423",  # Security Event Log Cleared
    },
    "industry": {
        "a5668195-278b-4b24-aaf9-53ee8ff41701",  # SSH Password Spraying
        "44043ef0-67f0-4380-9c98-b348be632e58",  # SSH Brute Force
        "156d0b6d-aea1-479c-91ce-eaf6c08cfa67",  # SSH Login After Brute Force
        "27bf0608-f806-4c77-b4ac-b8b45dfecba8",  # SSH Login Accepted (informational)
        "87c54c54-38eb-4d79-88a8-714dbb6a656d",  # Sudo Authentication Failure
        "30bda398-aea5-47d4-bc2c-0a7a01d09698",  # Local User Account Created
        "32b87f74-31c8-401e-9efe-288445b0431b",  # File Download Via Bitsadmin
        "6d03b054-8230-47ba-a957-6b59a2d71c33",  # Suspicious Service Installed
        "b2f53816-dce1-4a25-82ba-f9879e134928",  # Suspicious Scheduled Task Created
        "270adca0-a0e4-4a35-afcf-4baafab81a90",  # Poisoned MCP Tool Description
    },
}
# Alerts shown in the report (level low and above), as {level: count}.
EXPECTED_LEVELS = {
    "bank": {"critical": 0, "high": 3, "medium": 5, "low": 0},
    "health": {"critical": 0, "high": 4, "medium": 5, "low": 1},
    "industry": {"critical": 0, "high": 3, "medium": 5, "low": 1},
}
# ATT&CK exposure index under the sector's threat profile, and what the story must show:
# techniques seen in the logs that the maturity leaves open, and controls among the first
# priorities.
EXPECTED_ASSESSMENT = {
    "bank": ((30, 40), {"AML.T0051", "AML.T0053"}, "AML.M0020"),
    "health": ((45, 60), {"T1110", "T1569"}, "M1026"),
    "industry": ((45, 60), {"T1110", "AML.T0110"}, "M1032"),
}

# Addresses the examples may use: the documentation ranges of RFC 5737, the private ranges
# of RFC 1918 and loopback.
ALLOWED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
    )
]
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# The host of a web address, or the domain of an email address.
DOMAIN = re.compile(r"https?://([A-Za-z0-9.-]+)|\b[\w.-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")


def _analysis(key):
    demo = demo_for(key)
    return analyze(demo.logs, year=demo.year)


@pytest.fixture(scope="module", params=SECTORS)
def analyzed(request):
    return request.param, _analysis(request.param)


def test_the_examples_are_declared_with_a_known_threat_profile():
    knowledge = default_knowledge()
    assert [key for key in DEMOS if key] == list(SECTORS)
    for key in SECTORS:
        demo = DEMOS[key]
        assert demo.logs == SECTORS_DIR / key / "logs" and demo.logs.is_dir()
        assert demo.assessment.is_file() and demo.year == 2026
        assert knowledge.profile(demo.sector).sector == demo.sector


def test_the_logs_raise_the_alerts_of_the_story(analyzed):
    key, result = analyzed
    collection = result.collection
    assert collection.skipped == []
    assert all(report.events and not report.warnings for report in collection.files)
    assert 2 <= len(collection.files) <= 4
    fired = {alert.rule.id for alert in result.evaluation.alerts}
    assert fired == EXPECTED_RULES[key]
    report = build_report(result, generated_at=datetime.now(UTC))
    assert report.level_counts == EXPECTED_LEVELS[key]
    assert 6 <= report.alert_count <= 14


def test_the_story_holds_in_one_day_of_2026(analyzed):
    _, result = analyzed
    events = result.collection.events
    first, last = events[0].timestamp, events[-1].timestamp
    assert first.year == 2026 and first.date() == last.date()
    assert last - first < timedelta(hours=12)


def test_the_questionnaires_are_the_generic_one_answered():
    def wording(questionnaire):
        return [
            (c.id, c.domain, c.title, c.description, c.mitigations) for c in questionnaire.controls
        ]

    generic = questionnaires.load(DEMO_ASSESSMENT)
    for key in SECTORS:
        questionnaire = questionnaires.load(demo_for(key).assessment)
        assert len(questionnaire.controls) == 84
        assert questionnaire.answered == 84
        assert wording(questionnaire) == wording(generic)
        assert 6 <= sum(1 for c in questionnaire.controls if c.notes) <= 12


@pytest.mark.parametrize("key", SECTORS)
def test_the_assessment_crossed_with_the_logs_tells_the_story(key):
    demo = demo_for(key)
    result = _analysis(key)
    report = build_report(result, generated_at=datetime.now(UTC))
    knowledge = default_knowledge()
    assessment = assess(
        questionnaires.load(demo.assessment),
        knowledge,
        observed=observed_techniques(report.alerts),
        profile=knowledge.profile(demo.sector),
    )
    (low, high), seen_open, priority = EXPECTED_ASSESSMENT[key]
    attack = assessment.framework("attack")
    assert low <= attack.exposure_index <= high
    assert any(stage.status == "facilitated" for stage in attack.path)
    assert seen_open <= {t.technique.id for t in assessment.observed_open}
    assert priority in [p.control.id for p in assessment.priorities[:5]]


def test_every_file_is_listed_in_the_readme():
    readme = (SECTORS_DIR.parent / "README.md").read_text(encoding="utf-8")
    for key in SECTORS:
        section = readme.split(f"### `sectors/{key}`", 1)[1].split("\n### ", 1)[0]
        listed = set(re.findall(r"^\| `logs/([^`]+)` \|", section, re.MULTILINE))
        assert listed == {path.name for path in demo_for(key).logs.iterdir()}, key
        assert "| `assessment.csv` |" in section


def test_names_and_addresses_are_fictitious():
    for key in SECTORS:
        for path in [demo_for(key).assessment, *demo_for(key).logs.iterdir()]:
            text = path.read_text(encoding="utf-8")
            for address in IPV4.findall(text):
                ip = ipaddress.ip_address(address)
                assert any(ip in network for network in ALLOWED_NETWORKS), (path.name, address)
            for host in (url or mail for url, mail in DOMAIN.findall(text)):
                # The XML namespace of every Windows scheduled task is not a place.
                if not IPV4.fullmatch(host) and host != "schemas.microsoft.com":
                    assert host.endswith(".example"), (path.name, host)
            for line in text.splitlines():
                if line.startswith("{") and '"Hostname"' in line:
                    host = json.loads(line)["Hostname"]
                    assert host.endswith(".example"), (path.name, host)


# --- Command line -------------------------------------------------------------------------


def test_demo_analyzes_an_example(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--example", "health", "--no-open", "--plain", "-o", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "health example" in printed and "Alerts: 4 high, 5 medium, 1 low." in printed
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "LSASS Memory Access With Credential Dumping Rights" in html


def test_demo_refuses_an_unknown_example(capsys):
    with pytest.raises(SystemExit):
        main(["demo", "--example", "school", "--no-open"])
    assert "invalid choice: 'school'" in capsys.readouterr().err


@pytest.mark.parametrize("key", SECTORS)
def test_assess_demo_uses_the_example(tmp_path, capsys, key):
    out = tmp_path / "assess"
    args = ["assess", "--demo", key, "-o", str(out), "--no-open", "--format", "json", "--plain"]
    assert main(args) == 0
    capsys.readouterr()
    data = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    demo = demo_for(key)
    assert data["title"] == demo.title and data["source"] == "assessment.csv"
    assert data["profile"]["sector"] == demo.sector
    assert data["controls"] == {"total": 84, "answered": 84}
    attack = next(f for f in data["frameworks"] if f["key"] == "attack")
    (low, high), seen_open, _ = EXPECTED_ASSESSMENT[key]
    assert low <= attack["exposure_index"] <= high
    assert seen_open <= set(data["observed_open"])


def test_assess_demo_without_a_value_is_the_generic_sample(tmp_path, capsys):
    out = tmp_path / "assess"
    args = ["assess", "--demo", "-o", str(out), "--no-open", "--format", "json", "--plain"]
    assert main(args) == 0
    capsys.readouterr()
    data = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert data["title"] == "Sample organization (demo)" and data["profile"] is None


def test_assess_demo_names_the_examples_it_knows(tmp_path, capsys):
    assert main(["assess", "--demo", "answers.csv", "-o", str(tmp_path), "--no-open"]) == 2
    err = capsys.readouterr().err
    assert "unknown example 'answers.csv'" in err and "bank, health, industry" in err


# --- The app ------------------------------------------------------------------------------

TOKEN = "test-token-" + "s" * 32


@pytest.fixture
def app(tmp_path):
    app = App(token=TOKEN, reports_dir=tmp_path / "reports", opener=lambda url: None, reveal=None)
    server = make_server(app, 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield app
    server.shutdown()
    server.server_close()
    thread.join()
    app.close()


def _request(app, method, path, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    headers = {"Host": f"127.0.0.1:{app.port}", "X-Vigie-Token": TOKEN}
    if method == "GET":
        headers = {"Host": headers["Host"], "Cookie": f"{app.cookie}={app.session}"}
    connection.request(
        method, path, body=json.dumps(body).encode() if body else None, headers=headers
    )
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


def _wait_until_done(app, job, timeout=60):
    """The last event of an analysis: its recent entry when done."""
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=timeout)
    connection.request(
        "GET",
        f"/api/analyses/{job}/events",
        headers={"Host": f"127.0.0.1:{app.port}", "Cookie": f"{app.cookie}={app.session}"},
    )
    response = connection.getresponse()
    kind, deadline = None, time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            line = response.readline().decode().rstrip("\n")
            if line.startswith("event: "):
                kind = line[7:]
            elif line.startswith("data: ") and kind in ("done", "failed"):
                return kind, json.loads(line[6:])
    finally:
        connection.close()
    raise AssertionError("the analysis did not finish")


def test_the_app_analyzes_an_example_and_prefills_its_assessment(app):
    status, body = _request(app, "POST", "/api/analyses", {"source": "sample", "sector": "bank"})
    assert status == 201
    kind, entry = _wait_until_done(app, json.loads(body)["id"])
    assert kind == "done", entry
    assert entry["label"] == "Example: bank" and entry["demo"] == "bank"
    assert entry["files"] == 3 and entry["counts"] == EXPECTED_LEVELS["bank"]

    status, page = _request(app, "GET", f"/reports/{entry['id']}/assessment.html")
    assert status == 200
    data = json.loads(page.split(b'id="vigie-data">')[1].split(b"</script>")[0])
    assert data["meta"]["title"] == "Fictitious bank (demo)"
    assert data["profile"]["sector"] == "financial"
    assert len(data["controls"]) == 84
    assert all(control["maturity"] is not None for control in data["controls"])
    mfa = next(control for control in data["controls"] if control["id"] == "M1032")
    assert mfa["maturity"] == 1 and mfa["notes"]
    assert {"AML.T0051", "AML.T0053", "T1110", "T1053"} <= set(data["observed"])


def test_the_app_refuses_an_unknown_example(app):
    status, body = _request(app, "POST", "/api/analyses", {"source": "sample", "sector": "zoo"})
    assert status == 400 and b"unknown example" in body
