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

Other columns are kept for the explanation of the results, when the table has
them: the question asked (``Question de contrôle``, ``Control question``), the
rating as written, and the comments of the assessor (findings, limits,
justification of the rating). Each control also keeps where it was read (sheet
and row), and every MITRE id it maps to as a :class:`Link` that says who made
it: the questionnaire itself, an expert, a validated library, an official
mapping of a framework the control cites, or Vigie's reading of its wording
(see :mod:`vigie.assess.links`).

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
import json
import re
import unicodedata
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from vigie import safeio

DEFAULT_SCALE = 5
MAX_SCALE = 100
MAX_CONTROLS = 5000
MAX_FILE_BYTES = 20 * 1024 * 1024
# Limits on what a questionnaire file may hold once unpacked or parsed (see vigie.safeio).
MAX_JSON_DEPTH = 32
MAX_JSON_FIELDS = 1_000
MAX_XLSX_ENTRIES = 2_000  # files inside the workbook
MAX_XLSX_TOTAL = 256 * 1024 * 1024  # all of them unpacked, as the archive declares them
MAX_XLSX_PART = 64 * 1024 * 1024  # one XML part unpacked
MAX_SHARED_STRINGS = 1_000_000
MAX_XLSX_CELLS = 4_000_000  # cells of all the sheets read, empty ones inside a row included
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
        "mitre att&ck",
        "mitre atlas",
        "att&ck",
        "atlas",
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


# Aliases that name a column only when they are its whole header: "note" is a
# maturity column, "Note de l'auditeur" is not.
EXACT_ONLY = frozenset({"note"})


# Columns read for the explanation only (they do not change the results): the
# question asked, when the table has its own column for it, and the assessor's
# comments besides ``notes``. Matched like COLUMNS, exactly or as a prefix.
QUESTION_COLUMNS = ("question de controle", "control question", "question", "questions")
COMMENT_COLUMNS = (
    "limites insuffisances",
    "limites",
    "insuffisances",
    "points de maitrise",
    "points forts",
    "justification de l appreciation",
    "justification",
    "rationale",
    "observations",
    "observation",
    "remarques",
    "remarks",
    "gaps",
    "strengths",
    "weaknesses",
    "commentaires",
)
MAX_COMMENT = 2000  # characters kept per comment, for the page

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


# Who made a link between a control and a MITRE id, most trusted first.
LINK_SOURCES = ("questionnaire", "expert", "library", "reference", "wording")
# Links made by people: when a control has one, the automatic ones only stand by.
HUMAN_SOURCES = frozenset({"questionnaire", "expert", "library"})
LINK_ROLES = ("counter", "context")
LINK_STATUSES = ("proposed", "validated", "rejected")


@dataclass(frozen=True)
class Link:
    """A control implements a MITRE mitigation, or counters a technique directly.

    ``status`` says where the link stands in a review: *proposed* (to validate),
    *validated* or *rejected*; a rejected link does not count. ``confidence``
    (0 to 1) says how much the link can be trusted before anyone checks it, and
    ``basis`` why it was made, in words. ``role`` is *counter* for a link that
    counts, or *context* for an expert who relates the control to a threat without
    saying it prevents it: shown with the technique, never counted.
    """

    target: str  # M1017, AML.M0034, T1598 or AML.T0052
    source: str = "questionnaire"
    status: str = "validated"
    confidence: float = 1.0
    basis: str = ""
    ref: str = ""  # where it comes from: a file and row, a framework control, a conviction
    role: str = "counter"  # or "context"

    @property
    def kind(self) -> str:
        return "mitigation" if MITIGATION_ID.fullmatch(self.target) else "technique"

    @property
    def active(self) -> bool:
        """The link counts: a counter-measure nobody rejected."""
        return self.status != "rejected" and self.role == "counter"

    @property
    def relates(self) -> bool:
        """An expert relates the control to this threat, as context only."""
        return self.status != "rejected" and self.role == "context"

    @property
    def human(self) -> bool:
        return self.source in HUMAN_SOURCES

    @property
    def confidence_label(self) -> str:
        return confidence_label(self.confidence)


def confidence_label(value: float) -> str:
    """High from 0.75, medium from 0.5, low below."""
    if value >= 0.75:
        return "high"
    if value >= 0.5:
        return "medium"
    return "low"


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
    question: str = ""  # the question asked, when the table has its own column for it
    rating: str = ""  # the maturity as written: "Maîtrisée", "3/5"
    comments: tuple[tuple[str, str], ...] = ()  # (column name, text): findings, limits...
    location: str = ""  # where the control was read: "Consolidated, row 12"
    links: tuple[Link, ...] = ()  # every link to MITRE, rejected ones included
    named: tuple[str, ...] = ()  # MITRE techniques named in words, to resolve
    standby: tuple[Link, ...] = ()  # automatic links set aside by a human one

    def __post_init__(self) -> None:
        # The links are the source of truth; a control built from ids alone gets
        # links that say the questionnaire gave them.
        if not self.links and (self.mitigations or self.techniques):
            given = tuple(
                Link(target, "questionnaire", "validated", 1.0, "given with the control")
                for target in (*self.mitigations, *self.techniques)
            )
            object.__setattr__(self, "links", given)
        elif self.links:
            mitigations, techniques = _effective(self.links)
            object.__setattr__(self, "mitigations", mitigations)
            object.__setattr__(self, "techniques", techniques)

    @property
    def maps_to_something(self) -> bool:
        return bool(self.mitigations or self.techniques)

    def with_links(self, links: tuple[Link, ...] | list[Link]) -> Control:
        """A copy with these links (the mitigations and techniques follow them)."""
        mitigations, techniques = _effective(tuple(links))
        return replace(self, links=tuple(links), mitigations=mitigations, techniques=techniques)

    def link(self, target: str, role: str = "counter") -> Link | None:
        return next(
            (link for link in self.links if link.target == target and link.role == role), None
        )


def _effective(links: tuple[Link, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The mitigations and techniques of the links that count, in order, without repeats."""
    mitigations: list[str] = []
    techniques: list[str] = []
    for link in links:
        if not link.active:
            continue
        bucket = mitigations if link.kind == "mitigation" else techniques
        if link.target not in bucket:
            bucket.append(link.target)
    return tuple(mitigations), tuple(techniques)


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
    """Read a questionnaire from the bytes of a file called ``name`` (its extension decides),
    through the same hardened readers as :func:`load`."""
    check_suffix(name)
    if len(data) > MAX_FILE_BYTES:
        raise QuestionnaireError(f"{name}: the file is larger than 20 MB")
    suffix = Path(name).suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        sheet, rows = best_named_sheet(read_xlsx_sheets(data))
        questionnaire = from_rows(
            rows, scale=scale, source=name, unmapped_ok=unmapped_ok, sheet=sheet
        )
    elif suffix == ".json":
        questionnaire = parse_json(_decode(data), scale, name, unmapped_ok=unmapped_ok)
    else:
        questionnaire = parse_csv(_decode(data), scale=scale, source=name, unmapped_ok=unmapped_ok)
    if not questionnaire.title:
        questionnaire.title = Path(name).stem
    return questionnaire


def parse_csv(
    text: str, scale: int | None = None, source: str = "", unmapped_ok: bool = False
) -> Questionnaire:
    """A questionnaire from CSV text, read within :mod:`vigie.safeio` limits (field size,
    rows, columns); cells Vigie neutralized when it wrote them read back unchanged."""
    if len(text) > MAX_FILE_BYTES:
        raise QuestionnaireError(f"{source or 'the table'}: the file is larger than 20 MB")
    sample = text[:4096]
    try:
        dialect: Any = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    try:
        rows = safeio.read_csv(text, dialect)
    except safeio.LimitError as exc:
        raise QuestionnaireError(f"{source or 'the table'}: {exc}") from exc
    return from_rows(rows, scale=scale, source=source, unmapped_ok=unmapped_ok)


def parse_json(
    text: str, scale: int | None = None, source: str = "", unmapped_ok: bool = False
) -> Questionnaire:
    try:
        data = safeio.load_json(text, max_chars=MAX_FILE_BYTES, max_depth=MAX_JSON_DEPTH)
    except json.JSONDecodeError as exc:
        raise QuestionnaireError(f"{source or 'JSON'}: not valid JSON ({exc.msg})") from exc
    except safeio.LimitError as exc:
        raise QuestionnaireError(f"{source or 'JSON'}: {exc}") from exc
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
    if len(items) > MAX_CONTROLS:
        raise QuestionnaireError(f"{source or 'JSON'}: more than {MAX_CONTROLS} controls")
    found: dict[str, None] = {}  # in order of appearance; a dict, not a list: no quadratic search
    for item in items:
        found.update(dict.fromkeys(item))
        if len(found) > MAX_JSON_FIELDS:
            raise QuestionnaireError(
                f"{source or 'JSON'}: the controls use more than {MAX_JSON_FIELDS} different fields"
            )
    keys = list(found)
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
    sheet: str = "",
) -> Questionnaire:
    """Build a questionnaire from table rows, the first recognizable one being the header."""
    rows = [[read_cell(cell) for cell in row] for row in rows]
    header_index, columns = _find_header(rows)
    header = rows[header_index] if rows else []
    extra = _more_descriptions(header, columns)
    question_column = _question_column(header, columns)
    comment_columns = _comment_columns(header, columns)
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
    raw: list[dict[str, Any]] = []
    for number, row in enumerate(rows[header_index + 1 :], start=header_index + 2):
        if not any(row):
            continue
        values: dict[str, Any] = {
            key: row[index] if index < len(row) else "" for key, index in columns.items()
        }
        if extra:
            parts = [values.get("description", ""), *(row[i] for i in extra if i < len(row))]
            values["description"] = " ".join(part for part in parts if part)
        values["_row"] = str(number)
        if question_column is not None and question_column < len(row):
            values["_question"] = row[question_column]
        values["_comments"] = [
            (header[index], row[index][:MAX_COMMENT])
            for index in comment_columns
            if index < len(row) and row[index]
        ]
        raw.append(values)
        if len(raw) > MAX_CONTROLS:
            raise QuestionnaireError(f"{source}: more than {MAX_CONTROLS} controls")

    # Fractions ("4/10") give their own scale; only plain numbers can reveal another one.
    values_seen = [
        found[0]
        for item in raw
        if (found := _fraction(item.get("maturity", ""))) is not None and found[1] is None
    ]
    highest = max(values_seen, default=0)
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
        text = item.get("maturity", "").strip()
        fraction = _fraction(text)
        maturity = None if fraction is None else fraction[0]
        if fraction is not None and fraction[1] is not None and fraction[1] != scale:
            # "4/10" on a 0-5 scale is 2: the share of its own scale.
            maturity = _rounded(fraction[0] / fraction[1] * scale)
            ratings.setdefault(text, maturity)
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
        # Ids are read by their form, whatever MITRE column holds them: audits often
        # put technique ids in a "MITRE" column.
        cells = f"{item.get('mitigations', '')} {item.get('techniques', '')}"
        mitigations = _ids(MITIGATION_ID, cells)
        techniques = _ids(TECHNIQUE_ID, cells)
        location = f"{sheet}, row {row}" if sheet else f"row {row}"
        links = tuple(
            Link(target, "questionnaire", "validated", 1.0, "given in the questionnaire", location)
            for target in (*mitigations, *techniques)
        )
        comments = list(item.get("_comments", []))
        if item.get("notes"):
            notes_header = header[columns["notes"]] if "notes" in columns else "Notes"
            comments.insert(0, (notes_header, item["notes"][:MAX_COMMENT]))
        control = Control(
            id=control_id,
            title=item.get("title") or item.get("description") or control_id,
            domain=item.get("domain", ""),
            description=item.get("description", ""),
            mitigations=mitigations,
            techniques=techniques,
            maturity=maturity,
            notes=notes,
            question=item.get("_question", ""),
            rating=text,
            comments=tuple(comments),
            location=location,
            links=links,
            named=_names(item.get("techniques", "")) + _names(item.get("mitigations", "")),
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
    """The questionnaire as CSV, cells a spreadsheet would run as formulas neutralized."""
    from vigie import safeio

    return safeio.csv_text(to_rows(questionnaire))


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
    """The rows of the sheet that reads best as a questionnaire (see ``best_named_sheet``)."""
    return best_named_sheet(sheets)[1]


def best_named_sheet(
    sheets: list[tuple[str, list[list[str]]]],
) -> tuple[str, list[list[str]]]:
    """The name and rows of the sheet that reads best as a questionnaire.

    Each sheet is read like a questionnaire, and counts the rows under its header
    that carry a maturity (a number or a rating in words) or MITRE ids: the sheet
    with the most wins, the first one on a tie or when none has any.
    """
    best, best_count = sheets[0], 0
    for name, rows in sheets:
        clean = [[str(cell).strip() for cell in row] for row in rows]
        index, columns = _find_header(clean)
        if "id" not in columns and "title" not in columns:
            continue
        count = sum(1 for row in clean[index + 1 :] if _carries_answer(row, columns))
        if count > best_count:
            best, best_count = (name, rows), count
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
    """The sheets of an .xlsx workbook, in order, as (name, rows of text).

    :func:`read_xlsx_numbered` gives the Excel number of each row too.
    """
    return [(name, rows) for name, rows, _ in read_xlsx_numbered(data, first_only)]


def read_xlsx_numbered(
    data: bytes, first_only: bool = False
) -> list[tuple[str, list[list[str]], list[int]]]:
    """The sheets of an .xlsx workbook as (name, rows of text, Excel number of each row).

    Excel leaves empty rows out of the file, so the position of a row in the list is not
    its number on the sheet: the numbers come from the ``r`` attribute of each row.

    A workbook comes from someone else: the archive and each XML part are read within
    the limits above (entries, unpacked sizes, compression ratio, shared strings, rows,
    cells), XML parts are parsed as streams and refused if they declare a DOCTYPE, and
    formulas are never evaluated: a cell gives the value Excel saved with it. A damaged
    workbook (cut short, corrupted, not well-formed XML) is a :class:`QuestionnaireError`.
    """
    try:
        archive = safeio.open_zip(data, max_entries=MAX_XLSX_ENTRIES)
    except zipfile.BadZipFile as exc:
        raise QuestionnaireError("not an Excel .xlsx file") from exc
    except safeio.LimitError as exc:
        raise QuestionnaireError(f"the workbook is refused: {exc}") from exc
    with archive:
        try:
            return _read_sheets(archive, first_only)
        except safeio.DamagedError as exc:
            raise QuestionnaireError(f"the workbook is damaged: {exc}") from exc
        except safeio.LimitError as exc:
            raise QuestionnaireError(f"the workbook is refused: {exc}") from exc


def _read_sheets(
    archive: zipfile.ZipFile, first_only: bool
) -> list[tuple[str, list[list[str]], list[int]]]:
    infos = archive.infolist()
    if sum(info.file_size for info in infos) > MAX_XLSX_TOTAL:
        raise safeio.LimitError(f"its files unpack to more than {safeio.size_text(MAX_XLSX_TOTAL)}")
    names = {info.filename for info in infos}
    ns = {
        "m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
        "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
        "p": "http://schemas.openxmlformats.org/package/2006/relationships",
    }
    paths: list[tuple[str, str]] = []
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        targets = {
            rel.get("Id"): rel.get("Target", "").lstrip("/")
            for rel in _xml(archive, "xl/_rels/workbook.xml.rels", f"{{{ns['p']}}}Relationship")
        }
        for sheet in _xml(archive, "xl/workbook.xml", f"{{{ns['m']}}}sheet"):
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
        for item in _xml(archive, "xl/sharedStrings.xml", f"{{{ns['m']}}}si"):
            if len(shared) >= MAX_SHARED_STRINGS:
                raise safeio.LimitError(f"more than {MAX_SHARED_STRINGS:,} shared strings")
            shared.append("".join(text.text or "" for text in item.iter(f"{{{ns['m']}}}t")))
    sheets, budget = [], MAX_XLSX_CELLS
    for name, path in paths:
        rows, numbers = _sheet_rows(_xml(archive, path, f"{{{ns['m']}}}row"), shared, ns, budget)
        budget -= sum(len(row) for row in rows)
        sheets.append((name, rows, numbers))
    return sheets


MAX_ROW_NUMBER = 1_048_576  # the last row of Excel


def _sheet_rows(
    rows_xml: Iterable[ElementTree.Element],
    shared: list[str],
    ns: dict[str, str],
    budget: int = MAX_XLSX_CELLS,
) -> tuple[list[list[str]], list[int]]:
    """The rows of a sheet as text, and the Excel number of each, from its ``row``
    elements read one at a time.

    A row is as wide as its last cell holding text: empty cells styled far to the right
    do not widen it. Blank rows at the end are dropped, those between data rows are kept
    (empty); ``budget`` bounds the cells of all the rows.
    """
    rows: list[list[str]] = []
    numbers: list[int] = []
    blank: list[int] = []  # numbers of the blank rows since the last row with text
    empty: list[str] = []
    number = 0
    for row in rows_xml:
        reference = row.get("r", "").strip()
        given = int(reference) if reference.isdigit() and len(reference) <= 7 else 0
        number = given if number < given <= MAX_ROW_NUMBER else number + 1
        cells: dict[int, str] = {}
        for cell in row.findall("m:c", ns):
            column = _column_index(cell.get("r", ""), len(cells))
            kind = cell.get("t", "")
            value = cell.find("m:v", ns)
            if kind == "s" and value is not None and value.text is not None:
                index_text = value.text.strip()
                if not index_text.isdigit() or len(index_text) > 9:
                    raise safeio.DamagedError(
                        f"cell {cell.get('r', '?')[:20]} points to shared string "
                        f"{index_text[:20]!r}, which is not a number"
                    )
                index = int(index_text)
                text = shared[index] if index < len(shared) else ""
            elif kind == "inlineStr":
                text = "".join(t.text or "" for t in cell.iter(f"{{{ns['m']}}}t"))
            elif value is not None and value.text is not None:
                # The value Excel saved: a formula (<f>) is never read, let alone evaluated.
                text = value.text
                if kind in ("", "n") and re.fullmatch(r"-?\d+\.0+", text):
                    text = text.split(".")[0]
            else:
                text = ""
            if text:
                cells[column] = text
            else:
                cells.setdefault(column, "")
        filled = [column for column, text in cells.items() if text]
        if not filled:
            blank.append(number)
            if len(blank) > safeio.MAX_TABLE_ROWS:
                raise safeio.LimitError(f"a sheet has more than {safeio.MAX_TABLE_ROWS:,} rows")
            continue
        width = max(filled) + 1
        if len(rows) + len(blank) >= safeio.MAX_TABLE_ROWS:
            raise safeio.LimitError(f"a sheet has more than {safeio.MAX_TABLE_ROWS:,} rows")
        budget -= width
        if budget < 0:
            raise safeio.LimitError(f"the sheets hold more than {MAX_XLSX_CELLS:,} cells")
        rows.extend([empty] * len(blank))
        numbers.extend(blank)
        blank = []
        line = [""] * width
        for column, text in cells.items():
            if text:
                line[column] = text
        rows.append(line)
        numbers.append(number)
    return rows, numbers


def _xml(archive: zipfile.ZipFile, name: str, tag: str) -> Iterator[ElementTree.Element]:
    """The ``tag`` elements of an XML part of the workbook, streamed one at a time."""
    chunks = safeio.member_chunks(archive, name, MAX_XLSX_PART)
    return safeio.xml_records(chunks, tag)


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


def normalized_columns() -> dict[str, tuple[str, ...]]:
    """COLUMNS with each alias written as a header is compared: ``_normalize`` turns
    "note de l'auditeur" into "note de l auditeur"."""
    return {column: tuple(_normalize(a) for a in aliases) for column, aliases in COLUMNS.items()}


def _columns(header: list[str]) -> dict[str, int]:
    """Which column of a header row holds what: exact names first, then names that start
    with a known one ("Maturity level (0-5)"), the longest known name winning, so that
    "Note de l'auditeur" stays a notes column and never becomes the maturity one."""
    keys = [_normalize(name) for name in header]
    aliases = normalized_columns()
    found: dict[str, int] = {}
    for index, key in enumerate(keys):
        if not key:
            continue
        for column, names in aliases.items():
            if column not in found and key in names:
                found[column] = index
                break
    best: dict[str, tuple[int, int]] = {}  # column -> (alias length, index)
    for index, key in enumerate(keys):
        if not key or index in found.values():
            continue
        match = None
        for column, names in aliases.items():
            for name in names:
                if name in EXACT_ONLY or not key.startswith(name + " "):
                    continue
                if match is None or len(name) > match[1]:
                    match = (column, len(name))
        if match is None or match[0] in found:
            continue
        column, length = match
        if column not in best or length > best[column][0]:
            best[column] = (length, index)
    for column in COLUMNS:
        if column in best and best[column][1] not in found.values():
            found[column] = best[column][1]
    return found


def _more_descriptions(header: list[str], columns: dict[str, int]) -> list[int]:
    """Other columns that describe the controls (a question and an objective): their
    text is added to the description."""
    if "description" not in columns:
        return []
    aliases = normalized_columns()["description"]
    used = set(columns.values())
    extra = []
    for index, name in enumerate(header):
        key = _normalize(name)
        if not key or index in used:
            continue
        if key in aliases or any(key.startswith(alias + " ") for alias in aliases):
            extra.append(index)
    return extra


def _question_column(header: list[str], columns: dict[str, int]) -> int | None:
    """The column that holds the question asked, when it is not the control's own column."""
    used = {columns.get("title"), columns.get("id")}
    for exact in (True, False):
        for index, name in enumerate(header):
            key = _normalize(name)
            if not key or index in used:
                continue
            if (
                (key in QUESTION_COLUMNS)
                if exact
                else any(key.startswith(alias + " ") for alias in QUESTION_COLUMNS)
            ):
                return index
    return None


def _comment_columns(header: list[str], columns: dict[str, int]) -> list[int]:
    """The columns of the assessor's comments, besides ``notes``, in table order."""
    used = set(columns.values())
    found = []
    for index, name in enumerate(header):
        key = _normalize(name)
        if not key or index in used:
            continue
        if key in COMMENT_COLUMNS or any(key.startswith(alias + " ") for alias in COMMENT_COLUMNS):
            found.append(index)
    return found


def _names(text: str) -> tuple[str, ...]:
    """MITRE techniques or mitigations named in words in a mapping cell ("Phishing for
    Information; Valid Accounts"): they are resolved later against the MITRE data. A cell
    that gives ids names nothing more: words beside ids are their labels ("M1032
    Multi-factor Authentication")."""
    if TECHNIQUE_ID.search(text) or MITIGATION_ID.search(text):
        return ()
    rest = text
    found: list[str] = []
    for part in re.split(r"[;\n|]+", rest):
        name = " ".join(part.replace("\u2019", "'").split()).strip(" ,.-\u2013")
        if len(name) >= 4 and re.search(r"[A-Za-z]{3}", name) and name not in found:
            found.append(name)
    return tuple(found)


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
    """The number of a maturity cell; for a fraction ("3/5"), its numerator."""
    found = _fraction(text)
    return None if found is None else found[0]


def _fraction(text: str) -> tuple[float, float | None] | None:
    """A maturity cell as (number, denominator): "4/10" gives (4, 10), "3" gives (3, None)."""
    value = text.strip().replace(",", ".")
    if value.lower() in NOT_ASSESSED:
        return None
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(?:/\s*(\d+(?:\.\d+)?))?", value)
    if not match:
        return None
    denominator = float(match.group(2)) if match.group(2) else None
    if denominator is not None and denominator <= 0:
        return None
    return _rounded(float(match.group(1))), denominator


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
        if isinstance(value, bool):
            raise TypeError(value)
        if isinstance(value, float) and not value.is_integer():
            raise ValueError(value)  # 5.9 is no scale, rather than 5
        scale = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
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
    """UTF-8 (BOM or not), UTF-16 with a BOM (Excel's "Unicode text"), or Windows-1252,
    line by line when a file mixes them (:func:`vigie.safeio.decode_text`)."""
    return safeio.decode_text(data)
