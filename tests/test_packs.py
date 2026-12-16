"""Packs: loading and checking them, the mapping library, the web build and the translations."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

from vigie import cli, packs
from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.knowledge import default_knowledge
from vigie.assess.library import LibraryError, load_library, parse_library, to_csv
from vigie.assess.render import (
    CSP_MARK,
    payload,
    render_html,
    script_hashes,
    with_script_hashes,
)
from vigie.assess.suggest import (
    map_questionnaire,
    merge_keywords,
    normalize,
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


REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def _rels(*rels: tuple[str, str, str]) -> str:
    """A .rels part: (type, target, mode) for each relationship."""
    body = "".join(
        f'<Relationship Id="rId{n}" Type="{kind}" Target="{target}"'
        + (f' TargetMode="{mode}"' if mode else "")
        + "/>"
        for n, (kind, target, mode) in enumerate(rels, start=1)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
        f'openxmlformats.org/package/2006/relationships">{body}</Relationships>'
    )


def _package(
    master: tuple = (), presentation: tuple = (), slide: tuple = (), parts: dict | None = None
) -> bytes:
    """A PowerPoint package with a master and a slide, and more relationships where asked."""
    files = {
        "[Content_Types].xml": "<Types/>",
        "_rels/.rels": _rels((REL + "officeDocument", "ppt/presentation.xml", "")),
        "ppt/presentation.xml": "<p:presentation/>",
        "ppt/_rels/presentation.xml.rels": _rels(
            (REL + "slideMaster", "slideMasters/slideMaster1.xml", ""),
            (REL + "slide", "slides/slide1.xml", ""),
            *presentation,
        ),
        "ppt/slideMasters/slideMaster1.xml": "<p:sldMaster/>",
        "ppt/slideMasters/_rels/slideMaster1.xml.rels": _rels(
            (REL + "theme", "../theme/theme1.xml", ""), *master
        ),
        "ppt/theme/theme1.xml": "<a:theme/>",
        "ppt/slides/slide1.xml": "<p:sld/>",
        "ppt/slides/_rels/slide1.xml.rels": _rels(
            (REL + "slideLayout", "../slideLayouts/slideLayout1.xml", ""), *slide
        ),
        **(parts or {}),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def _rewrite(data: bytes, name: str, method: int | None = None, old=b"", new=b"") -> bytes:
    """``data``, a .zip, with the compression method of ``name`` or some of its bytes changed."""
    info = zipfile.ZipFile(io.BytesIO(data)).getinfo(name)
    out = bytearray(data.replace(old, new) if old else data)
    if method is not None:
        struct.pack_into("<H", out, info.header_offset + 8, method)
        central = out.index(b"PK\x01\x02")
        while out[central + 46 : central + 46 + len(name)] != name.encode():
            central = out.index(b"PK\x01\x02", central + 4)
        struct.pack_into("<H", out, central + 10, method)
    return bytes(out)


def _zip_of(entries: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def zlib_of(data: bytes) -> bytes:
    """``data`` deflated as a .zip stores it (raw, without a zlib header)."""
    packer = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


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


THEMED = json.dumps({"pack_format": 1, "id": "z", "name": "Z", "theme": "theme.json"}).encode()


@pytest.mark.parametrize(
    "damage",
    [
        # A byte changed in a stored file: its CRC no longer matches.
        lambda: _rewrite(
            _zip_of({MANIFEST: THEMED, "theme.json": b'{"name": "X"}'}, zipfile.ZIP_STORED),
            "theme.json",
            old=b'{"name": "X"}',
            new=b'{"name": "Y"}',
        ),
        # A compression method zipfile does not know.
        lambda: _rewrite(
            _zip_of({MANIFEST: THEMED, "theme.json": b'{"name": "X"}'}, zipfile.ZIP_STORED),
            "theme.json",
            method=99,
        ),
        # A deflated stream that does not inflate.
        lambda: _rewrite(
            _zip_of({MANIFEST: THEMED, "theme.json": b'{"name": "X"}' + b" " * 400}),
            "theme.json",
            method=zipfile.ZIP_DEFLATED,
            old=zlib_of(b'{"name": "X"}' + b" " * 400)[:6],
            new=b"\xff" * 6,
        ),
        # The central directory names a compression the entry does not use.
        lambda: _rewrite(
            _zip_of({MANIFEST: THEMED, "theme.json": b'{"name": "X"}'}, zipfile.ZIP_STORED),
            "theme.json",
            method=zipfile.ZIP_BZIP2,
        ),
    ],
)
def test_a_damaged_zip_is_a_pack_error(tmp_path, capsys, damage):
    archive = tmp_path / "damaged.zip"
    archive.write_bytes(damage())
    with pytest.raises(PackError, match="damaged"):
        load_pack(archive)
    assert run("pack", "check", str(archive)) == 1
    assert "damaged" in capsys.readouterr().err
    code = run("assess", "--pack", str(archive), "-o", str(tmp_path / "o"), "--no-open")
    assert code == 2 and "damaged" in capsys.readouterr().err


def _workbook(sheet: str, shared: str = "", method: int = zipfile.ZIP_DEFLATED) -> bytes:
    """An .xlsx workbook with one sheet, its XML as given."""
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    return _zip_of(
        {
            "xl/workbook.xml": f'<workbook {ns} xmlns:r="http://schemas.openxmlformats.org/'
            'officeDocument/2006/relationships"><sheets><sheet name="Q" r:id="rId1"/>'
            "</sheets></workbook>",
            "xl/_rels/workbook.xml.rels": _rels((REL + "worksheet", "worksheets/sheet1.xml", "")),
            "xl/worksheets/sheet1.xml": sheet,
            **({"xl/sharedStrings.xml": shared} if shared else {}),
        },
        method,
    )


@pytest.mark.parametrize(
    "workbook",
    [
        _workbook("<worksheet><sheetData><row>"),  # XML cut short
        _workbook(
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="s"><v>one</v></c></row></sheetData></worksheet>'
        ),  # a shared string that is not a number
        _rewrite(
            _workbook("<worksheet/>", method=zipfile.ZIP_STORED),
            "xl/worksheets/sheet1.xml",
            old=b"<worksheet/>",
            new=b"<worksheet!>",
        ),  # a bad CRC
    ],
)
def test_a_damaged_workbook_is_a_questionnaire_error(tmp_path, pack_dir, capsys, workbook):
    with pytest.raises(q.QuestionnaireError):
        q.parse_bytes(workbook, "audit.xlsx")
    (pack_dir / "questionnaires" / "audit.xlsx").write_bytes(workbook)
    data = manifest(pack_dir)
    data["questionnaires"].append(
        {"id": "audit", "title": "Audit", "file": "questionnaires/audit.xlsx"}
    )
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match=r"audit\.xlsx"):
        load_pack(pack_dir)
    (tmp_path / "audit.xlsx").write_bytes(workbook)
    code = run("assess", str(tmp_path / "audit.xlsx"), "-o", str(tmp_path / "o"), "--no-open")
    assert code == 2 and "workbook is damaged" in capsys.readouterr().err


def test_a_file_named_many_times_is_read_once_and_counted_each_time(pack_dir, monkeypatch):
    loads = []
    original = packs._Folder._load

    def counted(self, name, limit):
        loads.append(name)
        return original(self, name, limit)

    monkeypatch.setattr(packs._Folder, "_load", counted)
    (pack_dir / "downloads" / "big.pdf").write_bytes(b"%PDF" + b"0" * (3 * 1024 * 1024))
    data = manifest(pack_dir)
    data["downloads"] = [{"title": f"Copy {n}", "file": "downloads/big.pdf"} for n in range(30)]
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match="add up to more than 60 MB"):
        load_pack(pack_dir)
    assert loads.count("downloads/big.pdf") == 1
    data["downloads"] = data["downloads"][:5]
    write_manifest(pack_dir, data)
    assert len(load_pack(pack_dir).downloads) == 5


def test_a_folder_pack_has_the_file_cap_of_a_zip(pack_dir, monkeypatch):
    monkeypatch.setattr(packs, "MAX_FILES", 3)
    with pytest.raises(PackError, match="uses more than 3 files"):
        load_pack(pack_dir)
    data = manifest(pack_dir)
    codes = [f"a{chr(97 + n // 26)}{chr(97 + n % 26)}" for n in range(packs.MAX_ITEMS + 1)]
    data["locales"] = dict.fromkeys(codes, "missing.json")
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match="locales has more than"):
        load_pack(pack_dir)


def test_only_the_files_of_the_pack_folder_count_in_a_zip(tmp_path):
    archive = tmp_path / "finder.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
        for path in sorted(EXAMPLE.rglob("*")):
            if path.is_file():
                name = "top/" + path.relative_to(EXAMPLE).as_posix()
                out.write(path, name)
                out.writestr("__MACOSX/" + name.rsplit("/", 1)[0] + "/._" + path.name, b"\0")
        out.writestr("top/._vigie-pack.json", b"\0")
        out.writestr("README", b"beside the pack")
        out.writestr("toppy.md", b"beside the pack too")
    pack = load_pack(archive)
    assert pack.describe() == load_pack(EXAMPLE).describe()
    files = packs._Zip(archive).files
    assert "ME" not in files and "y.md" not in files and "README" not in files
    assert not any(name.startswith(("__MACOSX", "._")) or "/._" in name for name in files)


def test_a_missing_file_is_not_called_invalid_json(pack_dir):
    data = manifest(pack_dir)
    data["theme"] = "theme/missing.json"
    write_manifest(pack_dir, data)
    with pytest.raises(PackError) as caught:
        load_pack(pack_dir)
    assert "no such file in the pack" in str(caught.value)
    assert "not valid JSON" not in str(caught.value)
    (pack_dir / "theme" / "deep.json").write_text("[" * 100_000 + "]" * 100_000)
    data["theme"] = "theme/deep.json"
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match="nested too deeply"):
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
    with pytest.raises(PackError, match="not a zip"):
        (tmp_path / "torn.zip").write_bytes(make("whole.zip", []).read_bytes()[:-8])
        load_pack(tmp_path / "torn.zip")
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
        ({"min_font_pt": 3}, "from 7 to 12"),
        ({"min_font_pt": 6}, "from 7 to 12"),
        ({"min_font_pt": 13}, "from 7 to 12"),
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
    with pytest.raises(ThemeError, match="not a PowerPoint file"):
        check_theme({"pptx": {"template": "t.pptx"}}, lambda path, limit: files[path])
    files = {"t.pptx": _package()}
    theme = check_theme(
        {"pptx": {"template": "t.pptx", "layout": "Title Only"}}, lambda p, n: files[p]
    )
    assert base64.b64decode(theme["pptx"]["template"]) == files["t.pptx"]
    assert theme["pptx"]["layout"] == "Title Only"
    assert default_theme()["pptx"]["template"] is None
    assert check_theme({"min_font_pt": 12}, lambda p, n: b"")["min_font_pt"] == 12


@pytest.mark.parametrize(
    ("template", "message"),
    [
        (
            _package(master=((REL + "image", "file://attacker.example/share/x.png", "External"),)),
            "links to 'file://attacker.example/share/x.png', outside the file",
        ),
        (
            _package(master=((REL + "hyperlink", "https://example.com/", "External"),)),
            "outside the file",
        ),
        (
            _package(
                master=((REL + "oleObject", "../embeddings/oleObject1.bin", ""),),
                parts={"ppt/embeddings/oleObject1.bin": "ole"},
            ),
            "uses oleObject",
        ),
        (
            _package(
                presentation=(
                    (
                        "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
                        "vbaProject.bin",
                        "",
                    ),
                ),
                parts={"ppt/vbaProject.bin": "vba"},
            ),
            "uses vbaProject",
        ),
        (
            _package(
                master=((REL + "image", "../embeddings/picture.png", ""),),
                parts={"ppt/embeddings/picture.png": "png"},
            ),
            "is an embedded object",
        ),
        (
            _package(
                parts={
                    "[Content_Types].xml": '<Types><Override ContentType="application/vnd.ms-'
                    'powerpoint.presentation.macroEnabled.main+xml"/></Types>'
                }
            ),
            "with macros",
        ),
    ],
)
def test_a_template_may_not_carry_links_objects_or_macros(template, message):
    files = {"t.pptx": template}
    with pytest.raises(ThemeError, match=re.escape(message)):
        check_theme({"pptx": {"template": "t.pptx"}}, lambda path, limit: files[path])


def test_what_a_template_drops_is_not_checked():
    # The template's own slides are left out of every report: a link there is no matter.
    template = _package(slide=((REL + "hyperlink", "https://example.com/", "External"),))
    theme = check_theme({"pptx": {"template": "t.pptx"}}, lambda path, limit: template)
    assert theme["pptx"]["template"]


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


@pytest.mark.parametrize(
    "intruder",
    [
        "<script>alert(1)</script>",
        '<SCRIPT type="text/javascript">alert(1)</SCRIPT>',
        '<script id="vigie-page">alert(1)</script>',  # a page script twice
        '<script id="vigie-boot" src="https://attacker.example/x.js"></script>',
        "<script>alert(1)",  # left open
    ],
)
def test_a_script_that_is_not_the_page_s_own_is_never_allowed(intruder):
    html = render_html(assess(q.generic()))
    own = re.findall(r'<script id="(vigie-[a-z]+)">', html)
    assert own == ["vigie-boot", "vigie-restitution", "vigie-page"]
    marked = html.replace(re.search(r"script-src ([^;]+);", html).group(1), CSP_MARK, 1)
    assert with_script_hashes(marked) == html
    tampered = marked.replace("<body>", "<body>" + intruder, 1)
    with pytest.raises(ValueError, match="script"):
        with_script_hashes(tampered)
    with pytest.raises(ValueError, match="script"):
        content_security_policy(tampered)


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


def _page_data(html: str) -> dict:
    return json.loads(html.split('id="vigie-data">')[1].split("</script>")[0])


def test_the_web_build_maps_a_pack_questionnaire_as_assess_does(tmp_path):
    pack = load_pack(EXAMPLE)
    preset = next(p for p in pack.presets if p.id == "ai-attacks")
    questionnaire = pack.questionnaire(preset.questionnaire).questionnaire
    site = build(tmp_path / "site", pack, questionnaire, preset)
    data = _page_data(site.index.read_text(encoding="utf-8"))
    expected, report = map_questionnaire(questionnaire, library=pack.library)
    assert [(c["mitigations"], c["techniques"]) for c in data["controls"]] == [
        (list(c.mitigations), list(c.techniques)) for c in expected.controls
    ]
    mapped = [c for c in data["controls"] if c["mitigations"] or c["techniques"]]
    assert len(mapped) == 10 == sum(1 for item in report if item.validated)
    assert data["controls"][0]["validated"]["by"] == "Security team"
    assert not any("maps to no MITRE" in w for w in data["warnings"])
    # Without a pack questionnaire the generic one is already mapped: nothing is proposed.
    plain = _page_data(build(tmp_path / "plain").index.read_text(encoding="utf-8"))
    assert not any("suggested" in c or "validated" in c for c in plain["controls"])


@pytest.mark.parametrize(
    ("sector", "key"),
    [("financial", "financial"), ("Healthcare", "healthcare"), (" health ", "healthcare")],
)
def test_a_preset_sector_is_read_as_its_key(pack_dir, sector, key):
    data = manifest(pack_dir)
    data["presets"][0]["sector"] = sector
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    assert pack.presets[0].sector == key
    assert pack.describe()["presets"][0]["sector"] == key


def test_a_preset_sector_attack_does_not_know_is_reported(pack_dir, capsys):
    data = manifest(pack_dir)
    data["presets"][0]["sector"] = "Mars"
    write_manifest(pack_dir, data)
    assert load_pack(pack_dir).presets[0].sector == "Mars"
    assert run("pack", "check", str(pack_dir), "--strict") == 1
    assert "unknown sector 'Mars'" in capsys.readouterr().out


API_HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const input = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const script = /<script id="vigie-page">\\r?\\n([\\s\\S]*?)<\\/script>/.exec(html)[1];
const window = { __vigieAssessTest: function (api) {
  process.stdout.write(JSON.stringify({
    normalized: (input.texts || []).map(api.normalizeText),
    profiles: (input.presets || []).map(api.presetProfile),
    cells: (input.cells || []).map(api.csvCell),
    read: input.rows
      ? api.fromRows(input.rows).controls.map(c => [c.title, c.domain, c.notes]) : null
  }));
} };
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""


def _page_api(tmp_path: Path, html: str, **inputs) -> dict:
    """What the page's own functions give for ``inputs``, run in Node."""
    page, harness, data = tmp_path / "api.html", tmp_path / "api.js", tmp_path / "api.json"
    page.write_text(html, encoding="utf-8")
    harness.write_text(API_HARNESS, encoding="utf-8")
    data.write_text(json.dumps(inputs), encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page), str(data)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(out.stdout)


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_a_preset_gives_the_page_the_profile_python_gives(tmp_path):
    presets = [
        {"sector": "financial", "groups": []},
        {"sector": "financial", "groups": ["APT29", " fin7 "]},
        {"sector": "", "groups": ["Cozy Bear", "G0016"]},
        {"sector": "", "groups": []},
    ]
    html = render_html(assess(q.generic()), pack=load_pack(EXAMPLE))
    got = _page_api(tmp_path, html, presets=presets)["profiles"]
    knowledge = default_knowledge()
    for preset, page in zip(presets, got, strict=True):
        if not (preset["sector"] or preset["groups"]):
            assert page is None
            continue
        profile = knowledge.profile(preset["sector"], preset["groups"])
        if profile.sector:
            assert page == {"sector": profile.sector, "groups": []}
        else:
            assert page == {"sector": None, "groups": sorted(profile.groups)}
    assert len(got[1]["groups"]) > len(knowledge.profile("financial").groups)


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_the_page_normalizes_wordings_as_python_does(tmp_path):
    texts = [
        "Sauvegardes hors-ligne testées",
        "Réseaux SÉGMENTÉS",
        "a\u20d7b",  # a combining mark beyond U+036F, between two letters
        "x\u1dc4y z\u0483w",
        "\uff26\uff55\uff4c\uff4c \ufb01 ligature",  # fullwidth letters, a ligature
        "İstanbul ǅ",
        "  multi-FACTOR authentications for remote access! ",
    ]
    html = render_html(assess(q.generic()))
    assert _page_api(tmp_path, html, texts=texts)["normalized"] == [normalize(t) for t in texts]


HOSTILE_CELLS = [
    '=HYPERLINK("http://attacker.example/","x")',
    "+1+cmd|' /C calc'!A0",
    "-2+3",
    "@SUM(1)",
    "\tTabbed",
    "\rReturn",
    "'=already quoted",
    "''+twice",
    "'not a formula",
    "Plain text",
    "a = b",
]


def test_csv_exports_never_start_a_cell_with_a_formula(tmp_path):
    controls = [
        q.Control(f"C{n}", text, domain=text, mitigations=("M1032",), notes=text)
        for n, text in enumerate(HOSTILE_CELLS)
    ]
    questionnaire = q.Questionnaire(controls, title="t")
    text = q.to_csv(questionnaire)
    cells = [cell for row in csv_rows(text) for cell in row]
    assert not [c for c in cells if c.startswith(q.FORMULA_START)]
    assert "'=HYPERLINK" in text and "'@SUM(1)" in text
    back = q.parse_csv(text)
    assert [c.title for c in back.controls] == [t.strip() for t in HOSTILE_CELLS]
    assert [c.notes for c in back.controls] == [t.strip() for t in HOSTILE_CELLS]
    # vigie assess --map writes questionnaire-mapped.csv the same way.
    answers = tmp_path / "answers.csv"
    answers.write_text(
        'id,control,maturity\nA,"=HYPERLINK(""http://x/"")",3\nB,MFA for remote access,2\n'
    )
    code = run("assess", str(answers), "--map", "-o", str(tmp_path / "out"), "--no-open")
    assert code == 0
    mapped = tmp_path / "out" / "questionnaire-mapped.csv"
    first = csv_rows(mapped.read_text(encoding="utf-8-sig"))[1]
    assert first[2] == '\'=HYPERLINK("http://x/")'
    assert q.load(mapped).controls[0].title == '=HYPERLINK("http://x/")'


def test_a_library_reads_back_the_cells_the_page_exports():
    library = parse_library(
        "control,mitigations,notes\n'=cmd|' /C calc'!A0,M1032,'@note\n", "lib.csv"
    )
    entry = next(iter(library.entries.values()))
    assert entry.control == "=cmd|' /C calc'!A0" and entry.notes == "@note"


def csv_rows(text: str) -> list[list[str]]:
    import csv

    return list(csv.reader(io.StringIO(text)))


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_the_page_writes_and_reads_csv_cells_as_python_does(tmp_path):
    html = render_html(assess(q.generic()))
    plain = [cell for cell in HOSTILE_CELLS if not set(cell) & set(',";\n\r')]
    rows = [["id", "domain", "control", "notes", "mitigations"]]
    rows += [
        [f"C{n}", q.csv_cell(t), q.csv_cell(t), q.csv_cell(t), "M1032"]
        for n, t in enumerate(HOSTILE_CELLS)
    ]
    got = _page_api(tmp_path, html, cells=plain, rows=rows)
    assert got["cells"] == [q.csv_cell(cell) for cell in plain]
    python = q.from_rows(rows)
    assert got["read"] == [[c.title, c.domain, c.notes] for c in python.controls]
    assert got["read"][0][0] == HOSTILE_CELLS[0]


def test_only_an_export_of_the_answers_marks_them_saved():
    script = (ROOT / "src" / "vigie" / "report" / "templates" / "_assess.js.j2").read_text()
    download = script.split("function download(", 1)[1].split("\n  }\n", 1)[0]
    assert "dirty" not in download  # a pack's file, a report or a library keeps the answers unsaved
    export_csv = script.split("function exportCsv(", 1)[1].split("\n  }\n", 1)[0]
    assert "state.dirty = false" in export_csv
    json_export = next(line for line in script.splitlines() if 'kind === "json"' in line)
    assert "state.dirty = false" in json_export
    for name in ("exportLibrary", "exportMarkdown", "exportReport"):
        body = script.split(f"function {name}(", 1)[1].split("\n  }\n", 1)[0]
        assert "dirty" not in body, name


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
const script = /<script id="vigie-page">\\r?\\n([\\s\\S]*?)<\\/script>/.exec(html)[1];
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
