"""Maturity questionnaires: what controls exist, what they cover, how mature each one is.

A questionnaire is a table with one row per control (a point of control, a
requirement, a security measure) and these columns, in any order:

* ``id``: the control's reference (made up from the row number when missing);
* ``control``: what the control is, in words;
* ``domain`` (optional): a group of controls, such as "Identity and access";
* ``description`` (optional): more detail on the control;
* ``mitigations``: the MITRE mitigations the control implements, ATT&CK
  (``M1032``) or ATLAS (``AML.M0020``), separated by commas or spaces;
* ``techniques`` (optional): MITRE techniques the control counters directly
  (``T1078``, ``AML.T0051``), for mappings made technique by technique;
* ``maturity``: how mature the control is, from 0 (absent) to the top of the
  scale (5 by default); empty when it was not assessed. An audit's rating in
  words is read too: "Insuffisamment maîtrisée" or "Insufficient" is a fifth of
  the scale (1 on 0-5), "À renforcer" or "Needs improvement" three fifths (3),
  "Maîtrisée" or "Effective" four fifths (4), the level from which a technique
  counts as hindered;
* ``notes`` (optional): evidence, comments.

Column names are matched loosely (``Maturity level``, ``Niveau``, ``MITRE``,
``Appréciation``...). CSV, Excel (.xlsx) and JSON files are read with the
standard library only; in a workbook, the sheet that reads best as a
questionnaire is used (the one with the most controls rated). Vigie ships a
generic questionnaire built on the MITRE mitigations themselves (``vigie assess
--template``); a mapping of an organization's own controls to MITRE mitigations
works the same way.
"""

from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

DEFAULT_SCALE = 5
MAX_SCALE = 100
MAX_CONTROLS = 5000
MAX_FILE_BYTES = 20 * 1024 * 1024
LEVEL_NAMES_5 = (
    "Absent",
    "Initial",
    "Partial",
    "Defined",
    "Managed",
    "Optimized",
)
MITIGATION_ID = re.compile(r"\b(AML\.M\d{4}|M\d{4})\b", re.IGNORECASE)
TECHNIQUE_ID = re.compile(r"\b(AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
# What zipfile raises on a damaged archive besides BadZipFile: an unknown compression, a
# stream that does not decompress, a truncated entry, a name that does not decode.
ZIP_ERRORS: tuple[type[Exception], ...] = (
    zipfile.BadZipFile,
    NotImplementedError,
    RuntimeError,
    EOFError,
    OSError,
    ValueError,
    zlib.error,
)
try:
    import lzma

    ZIP_ERRORS += (lzma.LZMAError,)
except ImportError:  # a Python built without lzma cannot open such entries at all
    pass
# A cell that starts like this is a formula to a spreadsheet (CSV injection).
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
NOT_ASSESSED = {
    "",
    "-",
    "n/a",
    "na",
    "n.a.",
    "none",
    "?",
    "nc",
    "n/c",
    "not assessed",
    "nan",
    "not applicable",
    "not evaluated",
    "non applicable",
    "non évalué",
    "non evalue",
    "à évaluer",
    "a evaluer",
}

COLUMNS: dict[str, tuple[str, ...]] = {
    "id": ("id", "ref", "reference", "controlid", "control id", "#", "code", "identifiant"),
    "title": (
        "control",
        "title",
        "question",
        "name",
        "requirement",
        "measure",
        "label",
        "point de controle",
        "controle",
        "intitule",
        "exigence",
        "mesure",
    ),
    "domain": (
        "domain",
        "axis",
        "pillar",
        "axe",
        "pilier",
        "category",
        "theme",
        "family",
        "section",
        "domaine",
        "categorie",
        "thematique",
        "famille",
    ),
    "description": (
        "description",
        "details",
        "detail",
        "guidance",
        "objective",
        "objectif",
        "control question",
        "question de controle",
    ),
    "mitigations": (
        "mitigations",
        "mitigation",
        "mitre",
        "mitre mitigations",
        "mitre ids",
        "mapping",
        "mitre mapping",
        "mesures mitre",
    ),
    "techniques": ("techniques", "technique", "mitre techniques", "attack", "attack techniques"),
    "maturity": (
        "maturity",
        "maturity level",
        "level",
        "score",
        "current",
        "current level",
        "niveau",
        "niveau de maturite",
        "maturite",
        "note",
        "rating",
        "appreciation",
        "cotation",
    ),
    "notes": (
        "notes",
        "note de l'auditeur",
        "comment",
        "comments",
        "commentaire",
        "evidence",
        "findings",
        "constats",
        "constats factuels",
    ),
}


# An audit's rating in words, as a share of the scale. Matched on the whole cell,
# lowercase and without accents; the first pattern that matches wins.
RATINGS: tuple[tuple[str, float], ...] = (
    (r"(insuffisamment|non|pas|peu) maitrisee?s?", 0.2),
    (r"partiellement maitrisee?s?", 0.6),
    (r"a (renforcer|ameliorer|consolider)", 0.6),
    (r"maitrisee?s?", 0.8),
    (r"(non|pas) satisfaisante?s?|insatisfaisante?s?", 0.2),
    (r"partiellement satisfaisante?s?", 0.6),
    (r"satisfaisante?s?", 0.8),
    (r"insufficient|ineffective|unsatisfactory|inadequate|not controlled", 0.2),
    (r"needs? improvement|to be (strengthened|improved)|partially (effective|controlled)", 0.6),
    (r"partially satisfactory", 0.6),
    (r"effective|controlled|satisfactory|adequate", 0.8),
)


class QuestionnaireError(ValueError):
    """A questionnaire that cannot be read."""


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    domain: str = ""
    description: str = ""
    mitigations: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    maturity: float | None = None
    notes: str = ""

    @property
    def maps_to_something(self) -> bool:
        return bool(self.mitigations or self.techniques)


@dataclass
class Questionnaire:
    controls: list[Control]
    scale: int = DEFAULT_SCALE
    title: str = ""
    source: str = ""
    warnings: list[str] = field(default_factory=list)
    ratings: dict[str, float] = field(default_factory=dict)  # a rating in words -> its level

    @property
    def answered(self) -> int:
        return sum(1 for control in self.controls if control.maturity is not None)

    def with_answers(self, answers: dict[str, float | None]) -> Questionnaire:
        """A copy with the maturity of some controls set (by id)."""
        controls = [
            replace(control, maturity=answers[control.id]) if control.id in answers else control
            for control in self.controls
        ]
        return Questionnaire(
            controls, self.scale, self.title, self.source, list(self.warnings), dict(self.ratings)
        )


def level_names(scale: int) -> tuple[str, ...]:
    """Names of the levels 0..scale; the 0-5 names on a 0-5 scale, numbers otherwise."""
    if scale == DEFAULT_SCALE:
        return LEVEL_NAMES_5
    return tuple(str(level) for level in range(scale + 1))


def generic() -> Questionnaire:
    """The questionnaire shipped with Vigie: one control per MITRE mitigation."""
    text = (resources.files("vigie.assess") / "data" / "questionnaire.csv").read_text(
        encoding="utf-8"
    )
    questionnaire = parse_csv(text, source="generic")
    questionnaire.title = "Generic questionnaire on the MITRE ATT&CK and ATLAS mitigations"
    return questionnaire


def load(path: str | Path, scale: int | None = None, unmapped_ok: bool = False) -> Questionnaire:
    """Read a questionnaire from a CSV, Excel (.xlsx) or JSON file.

    With ``unmapped_ok``, a table without any MITRE column is accepted: its controls
    are then mapped from their wording (``vigie.assess.suggest``).
    """
    path = Path(path)
    if not path.is_file():
        raise QuestionnaireError(f"{path}: no such file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise QuestionnaireError(f"{path.name}: the file is larger than 20 MB")
    check_suffix(path.name)
    return parse_bytes(path.read_bytes(), path.name, scale=scale, unmapped_ok=unmapped_ok)


SUFFIXES = (".xlsx", ".xlsm", ".json", ".csv", ".tsv", ".txt")


def check_suffix(name: str) -> None:
    """Refuse a file name whose extension is not one of a questionnaire."""
    suffix = Path(name).suffix.lower()
    if suffix not in SUFFIXES:
        raise QuestionnaireError(
            f"{name}: use a .csv, .xlsx or .json file (this one is {suffix or 'unknown'})"
        )


def parse_bytes(
    data: bytes, name: str, scale: int | None = None, unmapped_ok: bool = False
) -> Questionnaire:
    """Read a questionnaire from the bytes of a file called ``name`` (its extension decides)."""
    check_suffix(name)
    if len(data) > MAX_FILE_BYTES:
        raise QuestionnaireError(f"{name}: the file is larger than 20 MB")
    suffix = Path(name).suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        rows = best_sheet(read_xlsx_sheets(data))
        questionnaire = from_rows(rows, scale=scale, source=name, unmapped_ok=unmapped_ok)
    elif suffix == ".json":
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise QuestionnaireError(f"{name}: a JSON file must be UTF-8") from exc
        questionnaire = parse_json(text, scale, name, unmapped_ok=unmapped_ok)
    else:
        questionnaire = parse_csv(_decode(data), scale=scale, source=name, unmapped_ok=unmapped_ok)
    if not questionnaire.title:
        questionnaire.title = Path(name).stem
    return questionnaire


def parse_csv(
    text: str, scale: int | None = None, source: str = "", unmapped_ok: bool = False
) -> Questionnaire:
    sample = text[:4096]
    try:
        dialect: Any = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = [row for row in csv.reader(io.StringIO(text), dialect)]
    return from_rows(rows, scale=scale, source=source, unmapped_ok=unmapped_ok)


def parse_json(
    text: str, scale: int | None = None, source: str = "", unmapped_ok: bool = False
) -> Questionnaire:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise QuestionnaireError(f"{source or 'JSON'}: not valid JSON ({exc.msg})") from exc
    title = ""
    if isinstance(data, dict):
        title = str(data.get("title", ""))
        if scale is None and data.get("scale") is not None:
            scale = _scale(data["scale"])
        items = data.get("controls")
    else:
        items = data
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise QuestionnaireError(
            f'{source or "JSON"}: expected a list of controls, or an object with a "controls" list'
        )
    keys: list[str] = []
    for item in items:
        for key in item:
            if key not in keys:
                keys.append(key)
    rows: list[list[str]] = [keys]
    for item in items:
        rows.append([_cell(item.get(key)) for key in keys])
    questionnaire = from_rows(rows, scale=scale, source=source, unmapped_ok=unmapped_ok)
    questionnaire.title = title
    return questionnaire


def from_rows(
    rows: list[list[str]],
    scale: int | None = None,
    source: str = "",
    unmapped_ok: bool = False,
) -> Questionnaire:
    """Build a questionnaire from table rows, the first recognizable one being the header."""
    rows = [[read_cell(cell) for cell in row] for row in rows]
    header_index, columns = _find_header(rows)
    extra = _more_descriptions(rows[header_index] if rows else [], columns)
    if "title" not in columns and "id" not in columns:
        raise QuestionnaireError(
            f"{source or 'the table'}: no column names a control (expected a column such as "
            '"control" or "id")'
        )
    mapped_columns = "mitigations" in columns or "techniques" in columns
    if not mapped_columns and not unmapped_ok:
        raise QuestionnaireError(
            f"{source or 'the table'}: no column maps the controls to MITRE (expected a "
            '"mitigations" column, such as M1032 or AML.M0020, or a "techniques" column)'
        )
    warnings: list[str] = []
    raw: list[dict[str, str]] = []
    for number, row in enumerate(rows[header_index + 1 :], start=header_index + 2):
        if not any(row):
            continue
        values = {key: row[index] if index < len(row) else "" for key, index in columns.items()}
        if extra:
            parts = [values.get("description", ""), *(row[i] for i in extra if i < len(row))]
            values["description"] = " ".join(part for part in parts if part)
        values["_row"] = str(number)
        raw.append(values)
        if len(raw) > MAX_CONTROLS:
            raise QuestionnaireError(f"{source}: more than {MAX_CONTROLS} controls")

    values_seen = [_number(item.get("maturity", "")) for item in raw]
    highest = max((value for value in values_seen if value is not None), default=0)
    if scale is None:
        scale = DEFAULT_SCALE
        if highest > DEFAULT_SCALE:
            raise QuestionnaireError(
                f"{source}: maturity levels go up to {highest:g}, above the default 0-5 scale; "
                "give the top of your scale (--scale)"
            )
    controls: list[Control] = []
    ratings: dict[str, float] = {}
    seen_ids: set[str] = set()
    for item in raw:
        row = item["_row"]
        control_id = item.get("id") or f"C{len(controls) + 1}"
        if control_id in seen_ids:
            warnings.append(f"row {row}: control id {control_id} appears twice, renamed")
            control_id = f"{control_id}-{row}"
        seen_ids.add(control_id)
        maturity = _number(item.get("maturity", ""))
        text = item.get("maturity", "").strip()
        notes = item.get("notes", "")
        share = None if maturity is not None else rating(text)
        if share is not None:
            maturity = _rounded(share * scale)
            ratings.setdefault(text, maturity)
            notes = notes or text
        elif maturity is None and text.lower() not in NOT_ASSESSED:
            warnings.append(
                f"row {row}: maturity {text!r} is neither a number nor a known rating, "
                "left unassessed"
            )
        if maturity is not None and not 0 <= maturity <= scale:
            warnings.append(
                f"row {row}: maturity {maturity:g} is outside 0-{scale}, left unassessed"
            )
            maturity = None
        mitigations = _ids(MITIGATION_ID, item.get("mitigations", ""))
        techniques = _ids(TECHNIQUE_ID, item.get("techniques", ""))
        control = Control(
            id=control_id,
            title=item.get("title") or item.get("description") or control_id,
            domain=item.get("domain", ""),
            description=item.get("description", ""),
            mitigations=mitigations,
            techniques=techniques,
            maturity=maturity,
            notes=notes,
        )
        if not control.maps_to_something and mapped_columns:
            warnings.append(
                f"row {row}: control {control_id} maps to no MITRE mitigation or technique, "
                "it does not count"
            )
        controls.append(control)
    if not controls:
        raise QuestionnaireError(f"{source or 'the table'}: no control found under the header")
    return Questionnaire(
        controls=controls, scale=scale, source=source, warnings=warnings, ratings=ratings
    )


def to_rows(questionnaire: Questionnaire) -> list[list[str]]:
    header = ["id", "domain", "control", "description", "mitigations", "techniques"]
    header += ["maturity", "notes"]
    rows = [header]
    for control in questionnaire.controls:
        rows.append(
            [
                control.id,
                control.domain,
                control.title,
                control.description,
                " ".join(control.mitigations),
                " ".join(control.techniques),
                "" if control.maturity is None else f"{control.maturity:g}",
                control.notes,
            ]
        )
    return rows


def to_csv(questionnaire: Questionnaire) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerows([[csv_cell(cell) for cell in row] for row in to_rows(questionnaire)])
    return buffer.getvalue()


def csv_cell(value: object) -> str:
    """``value`` as a CSV cell a spreadsheet shows as text, never runs as a formula.

    A cell that starts with = + - @, a tab or a carriage return gets an apostrophe
    first, as Excel writes text that looks like a formula; :func:`read_cell` drops it
    again, so a questionnaire written and read back keeps its values (a cell that
    already starts with apostrophes before such a character gets one more).
    """
    text = str(value)
    return "'" + text if text.lstrip("'").startswith(FORMULA_START) else text


def read_cell(value: object) -> str:
    """The text of a cell read from a table: the apostrophe of :func:`csv_cell` dropped."""
    text = str(value)
    if text[:1] == "'" and text.lstrip("'").startswith(FORMULA_START):
        text = text[1:]
    return text.strip()


def read_xlsx(data: bytes) -> list[list[str]]:
    """The cells of the first sheet of an .xlsx workbook, as rows of text."""
    return read_xlsx_sheets(data, first_only=True)[0][1]


def best_sheet(sheets: list[tuple[str, list[list[str]]]]) -> list[list[str]]:
    """The rows of the sheet that reads best as a questionnaire.

    Each sheet is read like a questionnaire, and counts the rows under its header
    that carry a maturity (a number or a rating in words) or MITRE ids: the sheet
    with the most wins, the first one on a tie or when none has any.
    """
    best, best_count = sheets[0][1], 0
    for _name, rows in sheets:
        clean = [[read_cell(cell) for cell in row] for row in rows]
        index, columns = _find_header(clean)
        if "id" not in columns and "title" not in columns:
            continue
        count = sum(1 for row in clean[index + 1 :] if _carries_answer(row, columns))
        if count > best_count:
            best, best_count = rows, count
    return best


def _carries_answer(row: list[str], columns: dict[str, int]) -> bool:
    """Whether a row gives a maturity (a number or a rating in words) or MITRE ids."""

    def cell(key: str) -> str:
        return row[columns[key]] if key in columns and columns[key] < len(row) else ""

    maturity = cell("maturity")
    return bool(
        _number(maturity) is not None
        or rating(maturity) is not None
        or _ids(MITIGATION_ID, cell("mitigations"))
        or _ids(TECHNIQUE_ID, cell("techniques"))
    )


def read_xlsx_sheets(data: bytes, first_only: bool = False) -> list[tuple[str, list[list[str]]]]:
    """The sheets of an .xlsx workbook, in order, as (name, rows of text)."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        raise QuestionnaireError("not an Excel .xlsx file") from exc
    try:
        return _read_sheets(archive, first_only)
    except QuestionnaireError:
        raise
    except (*ZIP_ERRORS, ElementTree.ParseError) as exc:
        # A damaged workbook: a part that does not decompress, XML that does not parse.
        raise QuestionnaireError("the Excel workbook is damaged") from exc
    finally:
        archive.close()


def _read_sheets(archive: zipfile.ZipFile, first_only: bool) -> list[tuple[str, list[list[str]]]]:
    names = set(archive.namelist())
    ns = {
        "m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
        "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
        "p": "http://schemas.openxmlformats.org/package/2006/relationships",
    }
    paths: list[tuple[str, str]] = []
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        workbook = _xml(archive, "xl/workbook.xml")
        rels = _xml(archive, "xl/_rels/workbook.xml.rels")
        targets = {
            rel.get("Id"): rel.get("Target", "").lstrip("/")
            for rel in rels.findall("p:Relationship", ns)
        }
        for sheet in workbook.findall("m:sheets/m:sheet", ns):
            target = targets.get(sheet.get(f"{{{ns['r']}}}id"), "")
            if target:
                path = target if target.startswith("xl/") else f"xl/{target}"
                paths.append((sheet.get("name", ""), path))
    paths = [(name, path) for name, path in paths if path in names]
    if not paths and "xl/worksheets/sheet1.xml" in names:
        paths = [("", "xl/worksheets/sheet1.xml")]
    if not paths:
        raise QuestionnaireError("the workbook has no readable sheet")
    if first_only:
        paths = paths[:1]
    shared: list[str] = []
    if "xl/sharedStrings.xml" in names:
        for item in _xml(archive, "xl/sharedStrings.xml").findall("m:si", ns):
            shared.append("".join(text.text or "" for text in item.iter(f"{{{ns['m']}}}t")))
    return [(name, _sheet_rows(_xml(archive, path), shared, ns)) for name, path in paths]


def _sheet_rows(
    sheet: ElementTree.Element, shared: list[str], ns: dict[str, str]
) -> list[list[str]]:
    rows: list[list[str]] = []
    for row in sheet.iter(f"{{{ns['m']}}}row"):
        cells: dict[int, str] = {}
        for cell in row.findall("m:c", ns):
            column = _column_index(cell.get("r", ""), len(cells))
            kind = cell.get("t", "")
            value = cell.find("m:v", ns)
            if kind == "s" and value is not None and value.text is not None:
                index = int(value.text)
                text = shared[index] if 0 <= index < len(shared) else ""
            elif kind == "inlineStr":
                text = "".join(t.text or "" for t in cell.iter(f"{{{ns['m']}}}t"))
            elif value is not None and value.text is not None:
                text = value.text
                if kind in ("", "n") and re.fullmatch(r"-?\d+\.0+", text):
                    text = text.split(".")[0]
            else:
                text = ""
            cells[column] = text
        if cells:
            width = max(cells) + 1
            rows.append([cells.get(index, "") for index in range(width)])
    return rows


def _xml(archive: zipfile.ZipFile, name: str) -> ElementTree.Element:
    info = archive.getinfo(name)
    if info.file_size > MAX_FILE_BYTES * 5:
        raise QuestionnaireError("the workbook is too large")
    return ElementTree.fromstring(archive.read(name))


MAX_COLUMN = 16_384  # XFD, the last column of Excel


def _column_index(reference: str, fallback: int) -> int:
    letters = "".join(char for char in reference if char.isalpha())
    if not letters:
        return fallback
    index = 0
    for char in letters.upper()[:4]:
        index = index * 26 + (ord(char) - 64)
    if len(letters) > 3 or not 1 <= index <= MAX_COLUMN:
        # A forged reference such as ZZZZZZZZ1 would make rows millions of cells wide.
        raise QuestionnaireError(
            "a cell of the workbook lies beyond the last column of Excel (XFD)"
        )
    return index - 1


def _find_header(rows: list[list[str]]) -> tuple[int, dict[str, int]]:
    best = (0, {})
    for index, row in enumerate(rows[:30]):
        columns = _columns(row)
        if len(columns) > len(best[1]):
            best = (index, columns)
        if {"mitigations", "maturity"} <= columns.keys() or {"techniques", "maturity"} <= set(
            columns
        ):
            return index, columns
    return best


def _columns(header: list[str]) -> dict[str, int]:
    """Which column of a header row holds what: exact names first, then names that start
    with a known one ("Maturity level (0-5)")."""
    keys = [_normalize(name) for name in header]
    found: dict[str, int] = {}
    for exact in (True, False):
        for index, key in enumerate(keys):
            if not key or index in found.values():
                continue
            for column, aliases in COLUMNS.items():
                if column in found:
                    continue
                if (key in aliases) if exact else any(key.startswith(a + " ") for a in aliases):
                    found[column] = index
                    break
    return found


def _more_descriptions(header: list[str], columns: dict[str, int]) -> list[int]:
    """Other columns that describe the controls (a question and an objective): their
    text is added to the description."""
    if "description" not in columns:
        return []
    aliases = COLUMNS["description"]
    used = set(columns.values())
    extra = []
    for index, name in enumerate(header):
        key = _normalize(name)
        if not key or index in used:
            continue
        if key in aliases or any(key.startswith(alias + " ") for alias in aliases):
            extra.append(index)
    return extra


def _normalize(name: str) -> str:
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    text = re.sub(r"[_\-/()\[\]:.'\u2019]+", " ", text.lower())
    return " ".join(text.split())


def _ids(pattern: re.Pattern[str], text: str) -> tuple[str, ...]:
    found: list[str] = []
    for match in pattern.finditer(text):
        value = match.group(1).upper()
        if value not in found:
            found.append(value)
    return tuple(found)


def _number(text: str) -> float | None:
    value = text.strip().replace(",", ".")
    if value.lower() in NOT_ASSESSED:
        return None
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(?:/\s*\d+)?", value)
    if not match:
        return None
    return _rounded(float(match.group(1)))


def _rounded(number: float) -> float:
    number = round(number, 2)
    return int(number) if float(number).is_integer() else number


def rating(text: str) -> float | None:
    """The share of the scale an audit's rating in words stands for, or None."""
    value = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    value = " ".join(re.sub(r"[^a-z0-9]+", " ", value).split())
    for pattern, share in RATINGS:
        if re.fullmatch(pattern, value):
            return share
    return None


def _scale(value: Any) -> int:
    try:
        scale = int(value)
    except (TypeError, ValueError) as exc:
        # The value is not echoed: it comes from the file, which may not be the user's own.
        raise QuestionnaireError("the scale must be a whole number") from exc
    if not 1 <= scale <= MAX_SCALE:
        raise QuestionnaireError(f"the scale must be between 1 and {MAX_SCALE}")
    return scale


def check_scale(value: int) -> int:
    return _scale(value)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list | tuple):
        return " ".join(str(item) for item in value)
    return str(value)


def _decode(data: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")
