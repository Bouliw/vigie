"""Files Vigie writes: never through a link planted in an output folder, never readable by others.

Reports hold the evidence of an incident (user names, command lines, AI prompts,
secrets a rule flagged). An analyst can write them into a folder someone else can
write to (``-o`` inside a collected evidence tree, ``./vigie-report`` under
``/tmp``, a share), and work on a machine other people log in to.
"""

import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vigie import safeio
from vigie.cli import main
from vigie.rules import RULES_DIR
from vigie.sigma.loader import load_rules
from vigie.watch import FileSource, Watcher

FIXTURES = Path(__file__).parent / "fixtures"
PRECIOUS = "ssh-ed25519 AAAA... analyst@laptop\n"


def plant(folder, *names):
    """Links named like Vigie's outputs, all pointing at one file of the analyst."""
    folder.mkdir(parents=True, exist_ok=True)
    victim = folder.parent / "authorized_keys"
    victim.write_text(PRECIOUS, encoding="utf-8")
    for name in names:
        try:
            (folder / name).symlink_to(victim)
        except OSError:  # Windows without the right to make links
            pytest.skip("cannot make symbolic links here")
    return victim


def assert_replaced(folder, names, victim):
    assert victim.read_text(encoding="utf-8") == PRECIOUS
    for name in names:
        path = folder / name
        assert path.is_file() and not path.is_symlink(), name
    assert not [p.name for p in folder.iterdir() if p.name.endswith(".tmp")]


# --- No link is followed (SEC-09) ------------------------------------------------------------


def test_write_text_replaces_a_link_and_cleans_up_after_a_failure(tmp_path):
    victim = plant(tmp_path / "out", "report.md")
    safeio.write_text(tmp_path / "out" / "report.md", "# report\n")
    assert_replaced(tmp_path / "out", ["report.md"], victim)
    assert (tmp_path / "out" / "report.md").read_text(encoding="utf-8") == "# report\n"
    with pytest.raises(UnicodeEncodeError):
        safeio.write_text(tmp_path / "out" / "report.md", "\ud800")
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["report.md"]
    safeio.write_text(tmp_path / "out" / "report.md", "\ud800", errors="backslashreplace")
    assert (tmp_path / "out" / "report.md").read_text(encoding="utf-8") == "\\ud800"


def test_analyze_never_writes_through_a_planted_link(tmp_path):
    names = ["report.md", "report.html", "report.json"]
    victim = plant(tmp_path / "shared", *names)
    logs = FIXTURES / "authlog" / "auth.log"
    args = ["analyze", str(logs), "-o", str(tmp_path / "shared"), "--format", "md,html,json"]
    assert main([*args, "--year", "2024"]) == 0
    assert_replaced(tmp_path / "shared", names, victim)


def test_assess_never_writes_through_a_planted_link(tmp_path):
    names = ["assessment.html", "assessment.md", "assessment.json", "questionnaire-mapped.csv"]
    victim = plant(tmp_path / "shared", *names, "mapping-library.json")
    args = ["assess", "--demo", "--map", "-o", str(tmp_path / "shared"), "--no-open"]
    assert main([*args, "--format", "html,md,json"]) == 0
    assert_replaced(tmp_path / "shared", [*names, "mapping-library.json"], victim)


def test_watch_never_writes_through_a_planted_link(tmp_path):
    # The fixed name the watch used to write before renaming is covered too.
    victim = plant(tmp_path / "shared", "report.html", ".report.html.tmp")
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    watcher = Watcher(
        [FileSource(log, "authlog")],
        load_rules(RULES_DIR),
        tmp_path / "shared" / "report.html",
        notifier=lambda title, message: None,
        clock=lambda: datetime(2026, 10, 21, tzinfo=timezone.utc),
        out=io.StringIO(),
    )
    watcher.write_report(live=True)
    assert victim.read_text(encoding="utf-8") == PRECIOUS
    report = tmp_path / "shared" / "report.html"
    assert report.is_file() and not report.is_symlink()


def test_the_app_never_writes_through_a_planted_link(tmp_path):
    from vigie.ui.server import Recent

    folder = tmp_path / "reports"
    victim = plant(folder, ".recent.json.tmp", "recent.json")
    recent = Recent(folder)
    recent.add({"id": "20260101-000000-abcdef"})
    assert victim.read_text(encoding="utf-8") == PRECIOUS
    assert json.loads((folder / "recent.json").read_text(encoding="utf-8"))[0]["id"]
    assert not (folder / "recent.json").is_symlink()


@pytest.fixture(autouse=True)
def no_browser(monkeypatch):
    monkeypatch.setattr("webbrowser.open", lambda *args, **kwargs: True)


@pytest.fixture(autouse=True)
def private_data(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VIGIE_CONFIG_DIR", str(tmp_path / "config"))
