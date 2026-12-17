"""Files Vigie writes: never through a link planted in an output folder, never readable by others.

Reports hold the evidence of an incident (user names, command lines, AI prompts,
secrets a rule flagged). An analyst can write them into a folder someone else can
write to (``-o`` inside a collected evidence tree, ``./vigie-report`` under
``/tmp``, a share), and work on a machine other people log in to.
"""

import io
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from vigie import safeio
from vigie.cli import EXIT_USAGE, main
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


# --- Readable by the user only (SEC-08) --------------------------------------------------------

posix = pytest.mark.skipif(os.name == "nt", reason="Windows folders take the rights of the profile")


@pytest.fixture
def shared_umask():
    """The umask of most Linux distributions: what others may read unless Vigie says no."""
    old = os.umask(0o022)
    yield
    os.umask(old)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@posix
def test_reports_and_their_new_folders_are_private(tmp_path, shared_umask):
    out = tmp_path / "new" / "reports"
    logs = FIXTURES / "authlog" / "auth.log"
    assert main(["analyze", str(logs), "-o", str(out), "--format", "md,html,json"]) == 0
    assert mode(out) == mode(out.parent) == 0o700
    assert {p.name: mode(p) for p in out.iterdir()} == {
        "report.md": 0o600,
        "report.html": 0o600,
        "report.json": 0o600,
    }
    assessed = tmp_path / "assessed"
    assert main(["assess", "--demo", "--map", "-o", str(assessed), "--no-open"]) == 0
    assert mode(assessed) == 0o700
    assert {mode(p) for p in assessed.iterdir()} == {0o600}


@posix
def test_an_output_folder_the_user_chose_keeps_its_rights(tmp_path, shared_umask):
    out = tmp_path / "team"
    out.mkdir(mode=0o755)
    assert main(["analyze", str(FIXTURES / "authlog" / "auth.log"), "-o", str(out)]) == 0
    assert mode(out) == 0o755
    assert {mode(p) for p in out.iterdir()} == {0o600}


@posix
def test_the_watch_report_is_private(tmp_path, shared_umask):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    report = tmp_path / "live" / "report.html"
    Watcher(
        [FileSource(log, "authlog")],
        load_rules(RULES_DIR),
        report,
        notifier=lambda title, message: None,
        out=io.StringIO(),
    ).write_report(live=True)
    assert mode(report.parent) == 0o700 and mode(report) == 0o600


@posix
def test_the_apps_data_folder_reports_and_log_are_private(tmp_path, shared_umask):
    from vigie import standalone, userdirs
    from vigie.ui import server

    data = tmp_path / "data"
    data.mkdir(mode=0o755)  # as Vigie 0.8 made it
    (data / "app.log").write_text("Vigie is running at http://...\n", encoding="utf-8")
    (data / "app.log").chmod(0o644)
    app = server.App(opener=lambda url: None)
    try:
        assert app.reports_dir == data / "reports"
        assert mode(data) == 0o700
        demo = server.demo_for("")
        analysis = server.Analysis(app, {"kind": "sample", "path": demo.logs})
        analysis.source.update(label="Sample logs", year=demo.year)
        analysis.run()
        folder = app.reports_dir / analysis.id
        assert mode(app.reports_dir) == mode(folder) == 0o700
        assert {p.name: mode(p) for p in folder.iterdir()} == {
            "report.html": 0o600,
            "agent.json": 0o600,
            "observed.json": 0o600,
        }
        assert mode(app.reports_dir / "recent.json") == 0o600
    finally:
        app.close()
    log = standalone.open_log()
    log.close()
    assert mode(data / "app.log") == 0o600
    config = tmp_path / "config"
    config.mkdir(mode=0o755)
    userdirs.save_config({"update_check": False})
    assert mode(config) == 0o700 and mode(config / "config.json") == 0o600


# --- Only into a folder of the user's own --------------------------------------------------------


def analyze_into(out, capsys):
    code = main(["analyze", str(FIXTURES / "authlog" / "auth.log"), "-o", str(out)])
    return code, capsys.readouterr().err


def of_another_user(monkeypatch, *paths):
    """Make ``paths`` belong to another user, as Vigie sees them (only root could chown)."""
    others = {os.fspath(path) for path in paths}
    lstat = os.lstat

    def seen(path, *args, **kwargs):
        info = lstat(path, *args, **kwargs)
        if os.fspath(path) in others:
            fields = list(info)
            fields[stat.ST_UID] = info.st_uid + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "lstat", seen)


@posix
def test_a_folder_of_another_user_is_refused(tmp_path, monkeypatch, capsys):
    """./vigie-report under /tmp, made there first by someone else: whoever owns it could
    change or replace the report once written."""
    out = tmp_path / "vigie-report"
    out.mkdir(mode=0o755)
    of_another_user(monkeypatch, out)
    code, err = analyze_into(out, capsys)
    assert code == EXIT_USAGE and f"{out} belongs to another user" in err
    assert "hint: write to another folder, one that is yours" in err and "-o ~/" in err
    assert list(out.iterdir()) == []
    with pytest.raises(safeio.UnsafeFolder, match="belongs to another user"):
        safeio.private_dir(out, tighten=True)  # Vigie's own folders too
    assert mode(out) == 0o755


@posix
@pytest.mark.parametrize("rights", [0o777, 0o757])
def test_a_folder_others_may_write_to_is_refused_but_with_the_sticky_bit(tmp_path, capsys, rights):
    out = tmp_path / "shared"
    out.mkdir()
    out.chmod(rights)
    code, err = analyze_into(out, capsys)
    assert code == EXIT_USAGE and "other users can write to" in err
    assert list(out.iterdir()) == []
    out.chmod(rights | stat.S_ISVTX)  # as /tmp: others cannot rename or delete Vigie's files
    assert analyze_into(out, capsys)[0] == 0
    assert {mode(p) for p in out.iterdir()} == {0o600}


@posix
def test_a_new_folder_inside_a_folder_others_may_write_to_is_refused(tmp_path, capsys):
    """Whoever may write to a folder on the way can rename what Vigie made there and put a
    folder of their own in its place: every folder from / down is checked, as OpenSSH does."""
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)  # no sticky bit
    if os.geteuid() == 0:
        os.chown(shared, 12345, 12345)  # as it would be: another user's
    for out in (shared / "run1", shared / "deeper" / "run1"):
        code, err = analyze_into(out, capsys)
        assert code == EXIT_USAGE and f"{out} is inside {shared}, which" in err
        with pytest.raises(safeio.UnsafeFolder, match="put a folder of their own in its place"):
            safeio.private_dir(out)
    assert list(shared.iterdir()) == []
    # A folder made there before, of the user's own and private: its parent is still open.
    (shared / "made").mkdir(mode=0o700)
    if os.geteuid() == 0:
        os.chown(shared / "made", 0, 0)
    code, err = analyze_into(shared / "made", capsys)
    assert code == EXIT_USAGE and f"{shared / 'made'} is inside {shared}, which" in err
    # With the sticky bit, as /tmp: others can no longer rename what they did not make.
    shared.chmod(0o777 | stat.S_ISVTX)
    if os.geteuid() == 0:
        os.chown(shared, 0, 0)  # and root's: the owner of a folder may rename anything in it
    assert analyze_into(shared / "run1", capsys)[0] == 0
    assert mode(shared / "run1") == 0o700


@posix
def test_a_new_folder_inside_a_team_folder_is_refused(tmp_path, monkeypatch, capsys):
    team = tmp_path / "team"
    team.mkdir()
    team.chmod(0o770)  # writable by a group that has other members
    monkeypatch.setattr(safeio, "_own_group", lambda info: False)
    code, err = analyze_into(team / "case-42", capsys)
    assert code == EXIT_USAGE and f"is inside {team}, which other users can write to" in err
    assert list(team.iterdir()) == []
    monkeypatch.setattr(safeio, "_own_group", lambda info: True)  # the user's own group
    assert analyze_into(team / "case-42", capsys)[0] == 0


@posix
def test_a_folder_on_the_way_of_another_user_is_refused(tmp_path, monkeypatch, capsys):
    above = tmp_path / "theirs"
    above.mkdir(mode=0o755)
    of_another_user(monkeypatch, above)
    code, err = analyze_into(above / "mine" / "out", capsys)
    assert code == EXIT_USAGE and f"is inside {above}, which belongs to another user" in err
    assert list(above.iterdir()) == []


@posix
def test_a_group_may_write_to_the_folder_only_when_it_is_the_users_own(
    tmp_path, monkeypatch, capsys
):
    out = tmp_path / "team"
    out.mkdir()
    out.chmod(0o775)
    monkeypatch.setattr(safeio, "_own_group", lambda info: False)
    code, err = analyze_into(out, capsys)
    assert code == EXIT_USAGE and "other users can write to" in err
    # The group Linux distributions make for each user, with a umask of 002.
    monkeypatch.setattr(safeio, "_own_group", lambda info: True)
    assert analyze_into(out, capsys)[0] == 0
    assert mode(out) == 0o775


@posix
def test_a_group_of_the_users_own_has_the_users_name_and_no_one_else(monkeypatch):
    import grp
    import pwd

    own, other = "analyst", "auditor"
    groups = {1: (own, []), 2: (own, [own]), 3: (own, [other]), 4: ("staff", []), 6: (own, [])}
    # An account whose primary group is 6: /etc/group does not list it among the members.
    accounts = [
        SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)
        for name, uid, gid in [(own, 1000, 1), (other, 1001, 6), ("daemon", 2, 7)]
    ]

    def getgrgid(gid):
        name, members = groups[gid]  # KeyError for a number with no name, as grp raises
        return SimpleNamespace(gr_name=name, gr_mem=members)

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name=own))
    monkeypatch.setattr(pwd, "getpwall", lambda: accounts)
    monkeypatch.setattr(grp, "getgrgid", getgrgid)
    found = [gid for gid in (1, 2, 3, 4, 5, 6) if safeio._own_group(SimpleNamespace(st_gid=gid))]
    assert found == [1, 2]


def set_acl(folder, uid):
    """A POSIX ACL that lets ``uid`` write to ``folder`` (setfacl -m u:<uid>:rwx), as Linux
    stores it, or a skip where the file system keeps none."""
    import struct

    anyone = 0xFFFFFFFF
    # Owner rwx, the user uid rwx, the owning group ---, the mask rwx, others ---.
    entries = [(0x01, 7, anyone), (0x02, 7, uid), (0x04, 0, anyone), (0x10, 7, anyone)]
    entries.append((0x20, 0, anyone))
    blob = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    try:
        os.setxattr(folder, "system.posix_acl_access", blob)
    except (AttributeError, OSError) as exc:
        pytest.skip(f"no POSIX ACL here ({exc})")


@posix
def test_a_folder_an_acl_lets_others_write_to_is_refused(tmp_path, monkeypatch, capsys):
    """With an extended ACL the group bits of the mode are the most a named user or group
    gets: the group of the folder may be the user's own, someone else may still write."""
    monkeypatch.setattr(safeio, "_own_group", lambda info: True)
    folder = tmp_path / "acl"
    folder.mkdir()
    folder.chmod(0o770)
    set_acl(folder, 12345)
    code, err = analyze_into(folder, capsys)
    assert code == EXIT_USAGE and f"other users can write to {folder}" in err
    code, err = analyze_into(folder / "new", capsys)
    assert code == EXIT_USAGE and f"is inside {folder}, which other users can write to" in err
    assert list(folder.iterdir()) == []
    os.removexattr(folder, "system.posix_acl_access")
    assert analyze_into(folder, capsys)[0] == 0


def test_an_acl_that_cannot_be_read_counts_as_one(monkeypatch, tmp_path):
    import errno

    def getxattr_failing(code):
        def getxattr(*args, **kwargs):
            raise OSError(code, os.strerror(code))

        return getxattr

    for code, found in ((errno.ENODATA, False), (errno.EOPNOTSUPP, False), (errno.EIO, True)):
        monkeypatch.setattr(os, "getxattr", getxattr_failing(code), raising=False)
        assert safeio._extended_acl(tmp_path) is found, code


@posix
def test_a_link_to_another_folder_of_the_user_is_followed(tmp_path, capsys):
    """-o ~/reports, a link the user made to another disk: Vigie writes where it points,
    once that folder and the folders on its way pass the same checks."""
    disk = tmp_path / "disk"
    disk.mkdir(mode=0o700)
    (disk / "reports").mkdir(mode=0o755)
    out = tmp_path / "reports"
    out.symlink_to(disk / "reports")
    assert analyze_into(out, capsys)[0] == 0
    assert out.is_symlink() and (disk / "reports" / "report.html").is_file()
    # A link to a folder still to make: Vigie makes it where the link points, private.
    later = tmp_path / "later"
    later.symlink_to(disk / "cases" / "42")
    assert analyze_into(later, capsys)[0] == 0
    assert mode(disk / "cases") == mode(disk / "cases" / "42") == 0o700
    # Through a link on the way, and with .. taken from where the link points.
    assert analyze_into(out / ".." / "cases" / "43", capsys)[0] == 0
    assert (disk / "cases" / "43" / "report.html").is_file()
    # Where it points must pass the checks: not a folder others may write to, or inside one.
    disk.chmod(0o777)
    for link in (out, later, tmp_path / "missing"):
        if not link.exists():
            link.symlink_to(disk / "missing")
        code, err = analyze_into(link, capsys)
        assert code == EXIT_USAGE and f"is inside {disk}, which other users can write to" in err
    assert not (disk / "missing").exists()


@posix
def test_a_link_of_another_user_is_refused(tmp_path, monkeypatch, capsys):
    target = tmp_path / "elsewhere"
    target.mkdir()
    out = tmp_path / "vigie-report"
    out.symlink_to(target)
    above = tmp_path / "above"
    above.symlink_to(target)
    of_another_user(monkeypatch, out, above)
    for path in (out, above / "out"):
        code, err = analyze_into(path, capsys)
        assert code == EXIT_USAGE and "is a symbolic link of another user" in err
    assert list(target.iterdir()) == []


@posix
def test_a_link_that_loops_is_refused(tmp_path, capsys):
    (tmp_path / "a").symlink_to(tmp_path / "b")
    (tmp_path / "b").symlink_to(tmp_path / "a")
    code, err = analyze_into(tmp_path / "a", capsys)
    assert code == EXIT_USAGE and "too many symbolic links" in err


@posix
def test_a_link_planted_while_vigie_makes_its_folders_is_refused(tmp_path, monkeypatch):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    make = os.mkdir
    of_another_user(monkeypatch, tmp_path / "out")

    def planted_first(path, mode=0o777, **kwargs):
        if Path(path) == tmp_path / "out":
            os.symlink(elsewhere, path)  # by someone else, between Vigie's look and its mkdir
        return make(path, mode, **kwargs)

    monkeypatch.setattr(os, "mkdir", planted_first)
    with pytest.raises(safeio.UnsafeFolder, match="symbolic link of another user"):
        safeio.private_dir(tmp_path / "out" / "reports")
    assert not (elsewhere / "reports").exists() and mode(elsewhere) == 0o755


@posix
def test_the_mode_of_a_new_folder_is_never_set_through_a_link(tmp_path, monkeypatch):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    make = os.mkdir

    def swapped(path, mode=0o777, **kwargs):
        make(path, mode, **kwargs)
        os.rmdir(path)
        os.symlink(elsewhere, path)  # after Vigie made it, before it sets its mode

    monkeypatch.setattr(os, "mkdir", swapped)
    with pytest.raises(OSError):
        safeio.private_dir(tmp_path / "out")
    assert mode(elsewhere) == 0o755


@posix
def test_the_hints_say_what_to_do(monkeypatch):
    from vigie import cli

    monkeypatch.delenv("SUDO_UID", raising=False)
    assert "-o ~/vigie-report" in cli._folder_hint("analyze")
    assert "VIGIE_DATA_DIR" in cli._folder_hint("ui")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "501")
    assert "a folder that root owns" in cli._folder_hint("analyze")
    assert "-o /root/vigie-report" in cli._folder_hint("watch")
    assert cli._folder_hint("ui") == "run vigie ui as yourself, without sudo"


@posix
def test_the_app_does_not_run_under_sudo_on_macos(monkeypatch, capsys):
    """sudo keeps HOME on macOS: the app would run as root in the user's folders."""
    from vigie import cli

    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.setattr("vigie.ui.server.serve", lambda **kwargs: pytest.fail("served"))
    assert main(["ui", "--no-open"]) == EXIT_USAGE
    err = capsys.readouterr().err
    assert "vigie ui does not run under sudo" in err and "without sudo: vigie ui" in err


def test_the_installer_makes_private_files():
    text = (Path(__file__).parents[1] / "installer" / "install.sh").read_text(encoding="utf-8")
    assert "\numask 077\n" in text
    assert 'chmod 700 "$DATA"' in text and 'chmod 600 "$LOG"' in text
