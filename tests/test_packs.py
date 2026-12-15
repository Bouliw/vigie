"""Packs: loading and checking them, the mapping library, the web build and the translations."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from vigie import cli
from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.library import LibraryError, load_library, parse_library, to_csv
from vigie.assess.render import payload, render_html, script_hashes
from vigie.assess.suggest import (
    map_questionnaire,
    merge_keywords,
    normalized_keywords,
    raw_keywords,
)
from vigie.packs import (
    BUNDLED,
    MANIFEST,
    PackError,
    active_pack,
    find_pack,
    load_pack,
)
from vigie.packs.messages import catalog, missing, page_messages, script_messages
from vigie.packs.theme import ThemeError, check_theme, default_theme
from vigie.web import build, content_security_policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "pack"
NODE = shutil.which("node")


@pytest.fixture
def pack_dir(tmp_path: Path) -> Path:
    target = tmp_path / "pack"
    shutil.copytree(EXAMPLE, target)
    return target


def manifest(path: Path) -> dict:
    return json.loads((path / MANIFEST).read_text(encoding="utf-8"))


def write_manifest(path: Path, data: dict) -> None:
    (path / MANIFEST).write_text(json.dumps(data), encoding="utf-8")


def zipped(folder: Path, target: Path, prefix: str = "") -> Path:
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                archive.write(path, prefix + path.relative_to(folder).as_posix())
    return target


# --------------------------------------------------------------------------- the example


def test_the_example_pack_loads_whole():
    pack = load_pack(EXAMPLE)
    assert (pack.id, pack.name, pack.version) == ("example", "Example pack", "1.0.0")
    assert pack.warnings == ()
    assert [x.id for x in pack.questionnaires] == ["short-interview"]
    assert len(pack.questionnaires[0].questionnaire.controls) == 12
    assert len(pack.library) == 10
    assert {p.id for p in pack.presets} == {"ransomware-review", "ai-attacks"}
    assert pack.downloads[0].name == "interview-guide.md"
    assert pack.theme["colors"]["accent"] == "#0f766e"
    assert pack.theme["logo"]["pixels"] == [192, 48]
    assert base64.b64decode(pack.theme["logo"]["png"]).startswith(b"\x89PNG")
    described = pack.describe()
    assert described["library"] == 10 and "data" not in json.dumps(described)


@pytest.mark.parametrize("prefix", ["", "example-pack/"])
def test_a_zipped_pack_reads_like_its_folder(tmp_path, prefix):
    archive = zipped(EXAMPLE, tmp_path / "pack.zip", prefix)
    folder, packed = load_pack(EXAMPLE), load_pack(archive)
    assert packed.describe() == folder.describe()
    assert packed.theme == folder.theme


def test_which_pack_is_used(tmp_path, monkeypatch, pack_dir):
    monkeypatch.delenv("VIGIE_PACK", raising=False)
    assert find_pack() is None and active_pack() is None
    monkeypatch.setenv("VIGIE_PACK", str(pack_dir))
    assert find_pack() == pack_dir
    assert find_pack(EXAMPLE) == EXAMPLE  # --pack wins
    monkeypatch.delenv("VIGIE_PACK")
    bundle = tmp_path / "bundle"
    shutil.copytree(EXAMPLE, bundle / BUNDLED)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    assert active_pack().id == "example"


# --------------------------------------------------------------------------- checks


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"pack_format": 2}, "for a newer Vigie"),
        ({"pack_format": "1"}, "pack_format must be 1"),
        ({"id": "Not An Id"}, "id must be"),
        ({"name": ""}, "name is required"),
        ({"version": "1.0 beta"}, "not a version number"),
        ({"theme": "../outside.json"}, "must stay inside the pack"),
        ({"theme": "/etc/passwd"}, "must stay inside the pack"),
        ({"theme": "C:/windows/x.json"}, "must stay inside the pack"),
        ({"theme": "theme\\theme.json"}, "use / between folders"),
        ({"mappings": ["missing.csv"]}, "no such file"),
        ({"locales": {"en": "x.json"}}, "English is built in"),
        ({"locales": {"FR": "x.json"}}, "language code"),
        ({"default_locale": "fr"}, "has no locale file"),
        ({"presets": [{"id": "a", "title": "A", "rule": "average"}]}, "strongest or weakest"),
        ({"presets": [{"id": "a", "title": "A", "questionnaire": "nope"}]}, "not in the pack"),
        ({"presets": [{"id": "a", "title": "A", "ai_offense": "yes"}]}, "true or false"),
        ({"downloads": [{"title": "x", "file": "vigie-pack.json"}]}, "a download is one of"),
        ({"questionnaires": [{"id": "x", "title": "X", "file": "theme/logo.png"}]}, "use a .csv"),
    ],
)
def test_a_wrong_manifest_is_refused_with_a_reason(pack_dir, change, message):
    data = manifest(pack_dir)
    data.update(change)
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match=re.escape(message)):
        load_pack(pack_dir)


def test_unknown_entries_only_warn(pack_dir):
    data = manifest(pack_dir)
    data["future_feature"] = True
    write_manifest(pack_dir, data)
    assert any("future_feature" in w for w in load_pack(pack_dir).warnings)


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need rights on Windows")
def test_a_link_in_a_folder_pack_is_refused(pack_dir, tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text("{}", encoding="utf-8")
    (pack_dir / "theme" / "theme.json").unlink()
    (pack_dir / "theme" / "theme.json").symlink_to(secret)
    with pytest.raises(PackError, match="links are not allowed"):
        load_pack(pack_dir)
    shutil.rmtree(pack_dir / "theme")
    (pack_dir / "theme").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(PackError, match="links are not allowed"):
        load_pack(pack_dir)


def test_a_zip_cannot_escape_or_explode(tmp_path):
    good = json.dumps({"pack_format": 1, "id": "z", "name": "Z"})

    def make(name: str, entries: list[tuple[zipfile.ZipInfo | str, bytes]]) -> Path:
        path = tmp_path / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(MANIFEST, good)
            for info, data in entries:
                archive.writestr(info, data)
        return path

    with pytest.raises(PackError, match="must stay inside"):
        load_pack(make("slip.zip", [("../evil.json", b"{}")]))
    link = zipfile.ZipInfo("theme.json")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(PackError, match="links are not allowed"):
        load_pack(make("link.zip", [(link, b"/etc/passwd")]))
    with pytest.raises(PackError, match="expands too much"):
        load_pack(make("bomb.zip", [("a.csv", b"0" * 5_000_000)]))
    with pytest.raises(PackError, match="not a zip"):
        (tmp_path / "bad.zip").write_bytes(b"not a zip")
        load_pack(tmp_path / "bad.zip")
    assert load_pack(make("ok.zip", [])).id == "z"


def test_a_locale_keeps_its_placeholders_or_its_entry_is_dropped(pack_dir):
    (pack_dir / "locales").mkdir()
    (pack_dir / "locales" / "xx.json").write_text(
        json.dumps(
            {
                "_comment": "ignored",
                "Apply": "[Apply]",
                "Best level {level}": "[Best level]",
                "method.levels": "[{scale} {anything}]",
            }
        ),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data["locales"] = {"xx": "locales/xx.json"}
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    assert pack.locales["xx"] == {"Apply": "[Apply]", "method.levels": "[{scale} {anything}]"}
    assert any("Best level" in w for w in pack.warnings)


@pytest.mark.parametrize(
    ("theme", "message"),
    [
        ({"colors": {"accent": "red"}}, "#rrggbb"),
        ({"colors": {"accent": "#0f766e;}"}}, "#rrggbb"),
        ({"colors": {"background": "#000000"}}, "unknown color"),
        ({"fonts": {"body": "Arial; color: red"}}, "font name"),
        ({"min_font_pt": 3}, "from 6 to 14"),
        ({"footer": "two\nlines"}, "one line"),
        ({"logo": {"file": "theme/theme.json", "box": [0, 0, 10, 10]}}, "PNG"),
        ({"logo": {"file": "theme/logo.png", "box": [900, 0, 100, 10]}}, "on the 960 x 540"),
        ({"pptx": {"template": "theme/logo.png"}}, ".pptx or .potx"),
        ({"pptx": {"layout": "<script>"}}, "name of a slide layout"),
    ],
)
def test_a_theme_value_vigie_would_not_use_is_refused(theme, message):
    files = {
        "theme/logo.png": (EXAMPLE / "theme" / "logo.png").read_bytes(),
        "theme/theme.json": b"{}",
    }
    with pytest.raises(ThemeError, match=re.escape(message)):
        check_theme(theme, lambda path, limit: files[path])


def test_a_template_must_be_a_powerpoint_file(tmp_path):
    files = {"t.pptx": b"<html>"}
    with pytest.raises(ThemeError, match="not a PowerPoint file"):
        check_theme({"pptx": {"template": "t.pptx"}}, lambda path, limit: files[path])
    files = {"t.pptx": b"PK\x03\x04rest"}
    theme = check_theme(
        {"pptx": {"template": "t.pptx", "layout": "Title Only"}}, lambda p, n: files[p]
    )
    assert base64.b64decode(theme["pptx"]["template"]) == files["t.pptx"]
    assert theme["pptx"]["layout"] == "Title Only"
    assert default_theme()["pptx"]["template"] is None


# --------------------------------------------------------------------------- the library


def test_the_library_maps_a_control_before_its_words():
    library = load_library(EXAMPLE / "mappings" / "library.csv")
    entry = library.lookup("  multi-FACTOR authentications for remote access! ")
    assert entry is not None and entry.mitigations == ("M1032",)
    pack = load_pack(EXAMPLE)
    base = pack.questionnaire("short-interview").questionnaire
    _, report = map_questionnaire(base, library=pack.library)
    by_id = {item.control.id: item for item in report}
    assert by_id["INT.01"].validated.validated_by == "Security team"
    assert by_id["INT.01"].suggestions == ()
    assert by_id["INT.09"].control.mitigations == ("M1053",)
    # Not in the library: mapped from its words, as before.
    assert by_id["INT.12"].validated is None


def test_library_rows_are_checked():
    with pytest.raises(LibraryError, match="control"):
        parse_library("wording,mitigations\nx,M1032\n", "lib.csv")
    with pytest.raises(LibraryError, match="mitigations"):
        parse_library("control,owner\nx,y\n", "lib.csv")
    library = parse_library(
        "control;mitigations;validated_on\nMFA;M1032;2026-01-02\nNo id;nothing;\nMFA;M1026;soon\n",
        "lib.csv",
    )
    assert library.lookup("mfa").mitigations == ("M1026",)
    assert any("no MITRE id" in w for w in library.warnings)
    assert any("mapped twice" in w for w in library.warnings)
    assert any("YYYY-MM-DD" in w for w in library.warnings)
    again = parse_library(to_csv(library.entries.values()), "again.csv")
    assert again.lookup("MFA") == library.lookup("MFA")


def test_a_pack_adds_words_without_losing_the_shipped_ones():
    base = raw_keywords()
    extra = {"context": ["copilot"], "mitigations": {"M1053": {"terms": ["restore tests"]}}}
    merged = merge_keywords(base, extra)
    assert "restore tests" in merged["mitigations"]["M1053"]["terms"]
    assert set(base["mitigations"]["M1053"]["terms"]) <= set(
        merged["mitigations"]["M1053"]["terms"]
    )
    assert "copilot" in merged["context"]
    assert base is not merged and "restore tests" not in base["mitigations"]["M1053"]["terms"]
    words = normalized_keywords(merged)
    found = map_questionnaire(
        q.Questionnaire(
            title="t",
            source="t",
            scale=5,
            controls=[q.Control(id="X", title="Quarterly restore tests", domain="")],
        ),
        data=words,
    )[1][0]
    assert found.suggestions[0].mitigation == "M1053"


# --------------------------------------------------------------------------- the page


def test_the_page_carries_the_pack_but_no_more():
    pack = load_pack(EXAMPLE)
    data = payload(q.generic(), pack=pack, mode="web")
    assert data["meta"]["mode"] == "web"
    assert data["pack"]["id"] == "example"
    assert data["theme"]["colors"]["accent"] == "#0f766e"
    assert [t["id"] for t in data["templates"]] == ["generic", "short-interview"]
    assert len(data["library"]) == 10
    assert data["downloads"][0]["name"] == "interview-guide.md"
    assert set(data["variants"]["atlas"]) == {"default", "ai_offense"}
    plain = payload(q.generic())
    assert plain["pack"] is None and plain["i18n"] == {} and plain["library"] == []
    assert plain["theme"] == default_theme()
    with pytest.raises(ValueError):
        payload(q.generic(), mode="server")


def test_only_the_scripts_of_the_page_may_run():
    html = render_html(assess(q.generic()))
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
    sources = re.search(r"script-src ([^;]+)", policy).group(1).split()
    assert sources == script_hashes(html)
    assert "'unsafe-inline'" not in re.search(r"script-src [^;]+", policy).group(0)
    assert len(sources) == len(re.findall(r"<script(?![^>]*type=)[^>]*>", html)) == 3


def test_the_web_build_writes_a_closed_static_site(tmp_path):
    pack = load_pack(EXAMPLE)
    preset = next(p for p in pack.presets if p.id == "ransomware-review")
    site = build(tmp_path / "site", pack, None, preset)
    html = site.index.read_text(encoding="utf-8")
    assert "connect-src 'none'" in site.csp and "frame-ancestors 'self'" in site.csp
    assert site.csp == content_security_policy(html)
    headers = (tmp_path / "site" / "_headers").read_text(encoding="utf-8")
    assert "Content-Security-Policy: " + site.csp in headers
    assert 'add_header Referrer-Policy "no-referrer" always;' in (
        tmp_path / "site" / "security-headers.conf"
    ).read_text(encoding="utf-8")
    assert (tmp_path / "site" / "robots.txt").read_text() == "User-agent: *\nDisallow: /\n"
    data = json.loads(html.split('id="vigie-data">')[1].split("</script>")[0])
    assert data["meta"]["rule"] == "weakest"
    assert data["profile"]["sector"] == "financial"
    assert all(c["maturity"] is None for c in data["controls"])
    # The page asks for nothing on the network.
    script = "".join(re.findall(r"<script(?![^>]*type=)[^>]*>(.*?)</script>", html, re.S))
    assert not re.search(r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(", script)


def test_the_catalog_lists_what_a_translator_needs():
    texts = script_messages()
    assert "Weakest link" in texts and "{n} control" in texts and "{n} controls" in texts
    plain, rich = page_messages(render_html(assess(q.generic())))
    assert "How it is computed" in plain
    assert rich["method.levels"].startswith("With a maturity *m* on a scale of {scale}")
    assert "[ATT&CK](1)" in rich["method.controls"]
    full = catalog({"Apply": "[Apply]"})
    assert full["Apply"] == "[Apply]" and full["Undo"] == ""
    assert "Vigie" not in full
    assert "method.path" in full and "Identity and access" in full
    assert "Apply" not in missing({"Apply": "x"})


HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const script = html.split(/<script>\\r?\\n/).pop().split("</script>")[0];
const window = { __vigieAssessTest: function (api) {
  const controls = api.DATA.templates[1].controls.map(
    c => Object.assign({}, c, {mitigations: [], techniques: []}));
  const mapped = api.mapControls(controls);
  process.stdout.write(JSON.stringify({
    lang: api.lang,
    apply: api.T("Apply"), untranslated: api.T("Undo"),
    filled: api.T("Best level {level}", {level: 3}),
    one: api.TN(0, "{n} control", "{n} controls"), many: api.TN(2, "{n} control", "{n} controls"),
    mapped: mapped, validated: controls[0].validated, int09: controls[8].mitigations
  }));
} };
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
@pytest.mark.parametrize(("lang", "one"), [("fr", "[one 0]"), ("xx", "[many 0]")])
def test_the_page_speaks_the_pack_language(tmp_path, pack_dir, lang, one):
    (pack_dir / "locales").mkdir()
    (pack_dir / "locales" / f"{lang}.json").write_text(
        json.dumps(
            {
                "Apply": "[Apply]",
                "Best level {level}": "[level {level}]",
                "{n} control": "[one {n}]",
                "{n} controls": "[many {n}]",
            }
        ),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data["locales"] = {lang: f"locales/{lang}.json"}
    data["default_locale"] = lang
    write_manifest(pack_dir, data)
    page = tmp_path / "page.html"
    page.write_text(render_html(assess(q.generic()), pack=load_pack(pack_dir)), encoding="utf-8")
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page)], capture_output=True, text=True, check=True, timeout=60
    )
    got = json.loads(out.stdout)
    assert got["lang"] == lang
    assert (got["apply"], got["untranslated"], got["filled"]) == ("[Apply]", "Undo", "[level 3]")
    assert got["one"] == one  # French counts 0 as singular
    assert got["many"] == "[many 2]"
    assert got["mapped"] >= 10
    assert got["validated"] == {
        "by": "Security team",
        "on": "2026-11-02",
        "source": "Short interview (example)",
    }
    assert got["int09"] == ["M1053"]


# --------------------------------------------------------------------------- the commands


def run(*args: str) -> int:
    return cli.main(list(args))


def test_assess_with_a_preset_and_the_pack_questionnaire(tmp_path, capsys):
    code = run(
        "assess",
        "--pack",
        str(EXAMPLE),
        "--preset",
        "ai-attacks",
        "-o",
        str(tmp_path / "out"),
        "--no-open",
        "--format",
        "html,json",
        "--plain",
    )
    assert code == 0
    result = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert result["rule"] == "weakest" and result["ai_offense"] is True
    assert result["title"] == "Short interview (example)"
    mapped = (tmp_path / "out" / "questionnaire-mapped.csv").read_text(encoding="utf-8")
    assert "validated by Security team on 2026-11-02" in mapped
    assert "10 control(s) took a validated mapping" in capsys.readouterr().out


def test_options_given_win_over_the_preset(tmp_path):
    code = run(
        "assess",
        "--pack",
        str(EXAMPLE),
        "--preset",
        "ransomware-review",
        "--rule",
        "strongest",
        "--group",
        "APT29",
        "-o",
        str(tmp_path / "out"),
        "--no-open",
        "--format",
        "json",
    )
    assert code == 0
    result = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert result["rule"] == "strongest"
    assert "APT29" in json.dumps(result["profile"])


def test_mappings_without_a_pack(tmp_path):
    answers = tmp_path / "answers.csv"
    answers.write_text("id,control,maturity\nA,Multi-factor authentication for remote access,4\n")
    code = run(
        "assess",
        str(answers),
        "--map",
        "--mappings",
        str(EXAMPLE / "mappings" / "library.csv"),
        "-o",
        str(tmp_path / "out"),
        "--no-open",
        "--format",
        "json",
    )
    assert code == 0
    mapped = (tmp_path / "out" / "questionnaire-mapped.csv").read_text(encoding="utf-8")
    assert "M1032" in mapped and "validated" in mapped


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--preset", "x"], "--preset needs a pack"),
        (["--pack", str(EXAMPLE), "--preset", "nope"], "has no preset 'nope'"),
        (["--pack", str(EXAMPLE), "--questionnaire", "nope"], "has no questionnaire 'nope'"),
        (["--pack", "/no/such/pack"], "no such pack"),
    ],
)
def test_pack_options_explain_mistakes(tmp_path, capsys, args, message):
    assert run("assess", *args, "-o", str(tmp_path / "o"), "--no-open") == 2
    assert message in capsys.readouterr().err


def test_web_build_and_pack_commands(tmp_path, capsys):
    assert run("web", "build", "--pack", str(EXAMPLE), "-o", str(tmp_path / "site")) == 0
    assert (tmp_path / "site" / "index.html").is_file()
    assert run("pack", "check", str(EXAMPLE)) == 0
    out = capsys.readouterr().out
    assert "validated mappings: 10" in out and "presets: ransomware-review, ai-attacks" in out
    assert run("pack", "check", str(tmp_path)) == 1
    assert run("pack", "messages", str(tmp_path / "messages.json")) == 0
    messages = json.loads((tmp_path / "messages.json").read_text(encoding="utf-8"))
    assert messages["Weakest link"] == "" and "_paragraphs" in messages
