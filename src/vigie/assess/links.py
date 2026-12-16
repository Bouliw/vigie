"""Links between controls and MITRE ids: who made them, how far to trust them, their review.

A control counts against a technique through links: it implements a MITRE
mitigation (``M1017``), or counters a technique directly (``T1598``). Each link
keeps who made it, most trusted first:

* ``questionnaire``: the questionnaire gives the id (or the name) in its own
  MITRE column;
* ``expert``: a person mapped the control, in a links file (``vigie assess
  --links``);
* ``library``: a decision of an earlier review, kept in a mapping library and
  applied again (``--links`` too: a library is a links file);
* ``reference``: the control cites a control of a security framework (NIST SP
  800-53, the CRI Profile...) and the official mapping of that framework to
  ATT&CK, by the Center for Threat-Informed Defense, gives the techniques;
* ``wording``: Vigie read the control's wording (``--map``, see
  :mod:`vigie.assess.suggest`).

People come first: a control with a link made by a person keeps the automatic
ones aside (``Control.standby``), shown next to it when they disagree, without
counting. A control with none counts its automatic links, as *proposed*, until
someone validates or rejects them in the page or in a links file. A rejected
link never counts.

The page exports the links and their review as a *mapping library* (JSON, or a
CSV that opens in Excel) that the next assessment reads back with ``--links``;
a decision follows a control by its id, or by its wording when the ids changed.
``accuracy`` measures, on a questionnaire, how often the automatic links were
kept by the review and how well they agree with the links people made.
"""

from __future__ import annotations

import csv
import json
import math
import re
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from vigie import safeio
from vigie.assess.knowledge import parent_id
from vigie.assess.questionnaire import (
    HUMAN_SOURCES,
    LINK_SOURCES,
    LINK_STATUSES,
    MITIGATION_ID,
    TECHNIQUE_ID,
    Control,
    Link,
    Questionnaire,
)

FORMAT = "vigie-links"
FORMAT_VERSION = 1
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_NOTES = 20  # review notes kept on one link
MAX_NOTE = 500  # characters of one note
SOURCE_NAMES = {
    "questionnaire": "given in the questionnaire",
    "expert": "an expert",
    "library": "a mapping library",
    "reference": "an official framework mapping",
    "wording": "read from the wording",
}
AUTOMATIC_SOURCES = ("reference", "wording")
# How much a link can be trusted before anyone checks it, by who made it.
CONFIDENCE = {
    "questionnaire": 1.0,
    "expert": 0.95,
    "library": 1.0,
    "named": 0.9,  # a technique named in words in the questionnaire, matched by name
    "reference": 0.8,
    "reference-base": 0.65,  # an enhancement (AC-2(1)) read as its base control (AC-2)
    "wording-likely": 0.6,
    "wording-possible": 0.35,
}
STATUS_WORDS = {
    "validated": (
        "validated",
        "valid",
        "validate",
        "ok",
        "yes",
        "y",
        "accepted",
        "accept",
        "confirmed",
        "kept",
        "keep",
        "valide",
        "validee",
        "oui",
        "conserver",
        "retenu",
        "retenir",
        "ajouter",
    ),
    "rejected": (
        "rejected",
        "reject",
        "no",
        "n",
        "ko",
        "refused",
        "removed",
        "discarded",
        "rejete",
        "rejetee",
        "non",
        "refuse",
        "ne pas retenir",
        "supprimer",
        "ecarte",
        "ecartee",
    ),
    "proposed": (
        "proposed",
        "to validate",
        "pending",
        "to review",
        "todo",
        "a valider",
        "a revoir",
        "propose",
        "proposee",
        "enrichir",
    ),
}
FIELDS = {
    "control": ("control", "control id", "id", "ref", "reference", "controle", "identifiant"),
    "target": (
        "target",
        "mitre",
        "mitre id",
        "technique",
        "mitigation",
        "mapping",
        "attack",
        "atlas",
        "mesure mitre",
        "technique mitre",
    ),
    "status": ("status", "decision", "review", "statut", "validation"),
    "role": ("role", "relation", "link type", "type de lien", "nature du lien"),
    "source": ("source", "made by", "origin", "origine"),
    "confidence": ("confidence", "confiance"),
    "basis": ("basis", "rationale", "justification", "why", "reason", "comment", "commentaire"),
    # "ref" names the control in many tables: it is read as the provenance only when a
    # column already names the control (as in a mapping library).
    "ref": ("ref", "where", "location", "provenance", "trace", "tracabilite"),
    "title": ("control title", "title", "wording", "intitule", "libelle"),
    "reviewer": ("reviewer", "validated by", "by", "relecteur", "valide par"),
    "date": ("date", "reviewed on", "on"),
    # More MITRE ids or names to link the control to, validated by whoever writes them.
    "add": (
        "add",
        "to add",
        "also",
        "other",
        "a ajouter",
        "ajouter",
        "mesure mitre a ajouter",
        "autre mesure mitre a ajouter",
        "autres mesures mitre",
        "mesures mitre a ajouter",
    ),
}


# A link that counts, or an expert's context that does not (see questionnaire.Link.role).
ROLE_WORDS = {
    "context": (
        "context",
        "threat context",
        "relates",
        "related",
        "relevant",
        "contexte",
        "contexte de menace",
        "menace",
        "pertinence",
    ),
    "counter": (
        "counter",
        "counters",
        "counter measure",
        "countermeasure",
        "mitigates",
        "prevents",
        "parade",
        "contre mesure",
    ),
}


def role_of(text: str) -> str | None:
    key = _normalize(text)
    return next((role for role, words in ROLE_WORDS.items() if key in words), None)


class LinksError(ValueError):
    """A links file that cannot be read."""


@dataclass(frozen=True)
class LinkRecord:
    """One line of a links file: a decision on the link of a control to a MITRE id."""

    control: str
    target: str
    status: str = "validated"
    source: str = "expert"
    confidence: float | None = None
    basis: str = ""
    ref: str = ""
    title: str = ""  # the control's wording, to find it in a questionnaire with other ids
    reviewer: str = ""
    date: str = ""
    role: str = "counter"


@dataclass
class Applied:
    """What applying links files did."""

    added: int = 0
    reviewed: int = 0  # existing links whose status a record set
    unmatched: list[str] = field(default_factory=list)  # records whose control was not found
    unknown: list[str] = field(default_factory=list)  # targets that are no MITRE id or name
    ignored: int = 0  # records that only review links, for a link this questionnaire lacks


# ------------------------------------------------------------------ reading


def read_links(path: str | Path) -> list[LinkRecord]:
    """The records of a links file or mapping library (.csv or .json)."""
    path = Path(path)
    if not path.is_file():
        raise LinksError(f"{path}: no such file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise LinksError(f"{path.name}: the file is larger than 20 MB")
    data = path.read_bytes()
    if path.suffix.lower() == ".json":
        try:
            parsed = safeio.load_json(data.decode("utf-8-sig"), max_chars=MAX_FILE_BYTES)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LinksError(f"{path.name}: not valid JSON") from exc
        except safeio.LimitError as exc:
            raise LinksError(f"{path.name}: {exc}") from exc
        return records_from_json(parsed, path.name)
    if path.suffix.lower() in (".xlsx", ".xlsm"):
        return records_from_workbook(data, path.name)
    text = _decode(data)
    return records_from_rows(_csv_rows(text), path.name)


def records_from_workbook(data: bytes, source: str = "") -> list[LinkRecord]:
    """The records of every sheet of a workbook that reads as a links table (a review
    workbook keeps its instructions and other tabs aside)."""
    from vigie.assess.questionnaire import QuestionnaireError, read_xlsx_sheets

    try:
        sheets = read_xlsx_sheets(data)
    except QuestionnaireError as exc:
        raise LinksError(f"{source}: {exc}") from exc
    records: list[LinkRecord] = []
    found = False
    for name, rows in sheets:
        try:
            records.extend(records_from_rows(rows, f"{source}, {name}"))
            found = True
        except LinksError:
            continue
    if not found:
        raise LinksError(f"{source}: no sheet has a column naming the control and the MITRE ids")
    return records


def records_from_json(data: Any, source: str = "") -> list[LinkRecord]:
    items = data.get("links") if isinstance(data, dict) else data
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise LinksError(f'{source or "JSON"}: expected a list of links, or an object with "links"')
    if len(items) > MAX_RECORDS:
        raise LinksError(f"{source}: more than {MAX_RECORDS} links")
    keys: list[str] = []
    for item in items:
        for key in item:
            if key not in keys:
                keys.append(key)
    rows = [keys] + [[_text(item.get(key)) for key in keys] for item in items]
    return records_from_rows(rows, source)


def _header_columns(row: list[str]) -> dict[str, int]:
    header = [_normalize(name) for name in row]
    columns: dict[str, int] = {}
    for key, aliases in FIELDS.items():
        for index, name in enumerate(header):
            if name in aliases and index not in columns.values():
                columns[key] = index
                break
    return columns


def records_from_rows(rows: list[list[str]], source: str = "") -> list[LinkRecord]:
    """The records of a table whose header (among its first 30 rows) names the control and
    the MITRE ids, or the ids to add."""
    if not rows:
        raise LinksError(f"{source or 'the table'}: empty")
    header_index, columns = 0, _header_columns(rows[0])
    for index, row in enumerate(rows[:30]):
        found = _header_columns(row)
        if ("control" in found or "title" in found) and ("target" in found or "add" in found):
            header_index, columns = index, found
            break
    if "control" not in columns and "title" not in columns:
        raise LinksError(f"{source or 'the table'}: no column names the control")
    if "target" not in columns and "add" not in columns:
        raise LinksError(f"{source or 'the table'}: no column gives the MITRE id or name")
    records: list[LinkRecord] = []
    for row in rows[header_index + 1 :]:
        if len(records) >= MAX_RECORDS:
            raise LinksError(f"{source}: more than {MAX_RECORDS} links")

        def cell(key: str, row: list[str] = row) -> str:
            index = columns.get(key)
            return row[index].strip() if index is not None and index < len(row) else ""

        control, title, targets = cell("control"), cell("title"), cell("target")
        if not (control or title):
            continue
        status = status_of(cell("status")) or "validated"
        made_by = cell("source").lower()
        made_by = made_by if made_by in LINK_SOURCES else "expert"
        confidence = _confidence(cell("confidence"))
        role = role_of(cell("role")) or "counter"
        for target in split_targets(cell("add")):
            records.append(
                LinkRecord(
                    control=control,
                    target=target,
                    status="validated",
                    source="expert",
                    basis=cell("basis") or "added in a review",
                    ref=cell("ref"),
                    title=title,
                    reviewer=cell("reviewer"),
                    date=cell("date"),
                    role=role,
                )
            )
        for target in split_targets(targets) if targets else []:
            records.append(
                LinkRecord(
                    control=control,
                    target=target,
                    status=status,
                    source=made_by,
                    confidence=confidence,
                    basis=cell("basis"),
                    ref=cell("ref"),
                    title=title,
                    reviewer=cell("reviewer"),
                    date=cell("date"),
                    role=role,
                )
            )
    return records


def split_targets(text: str) -> list[str]:
    """The MITRE ids and names of a cell: ids anywhere, names separated by ; or new lines."""
    found = [m.group(1).upper() for m in MITIGATION_ID.finditer(text)]
    found += [m.group(1).upper() for m in TECHNIQUE_ID.finditer(text)]
    rest = TECHNIQUE_ID.sub(" ", MITIGATION_ID.sub(" ", text))
    for part in re.split(r"[;\n|]+", rest):
        name = " ".join(part.replace("\u2019", "'").split()).strip(" ,.-\u2013")
        if len(name) >= 4 and re.search(r"[A-Za-z]{3}", name):
            found.append(name)
    return list(dict.fromkeys(found))


def status_of(text: str) -> str | None:
    """``validated``, ``rejected`` or ``proposed`` for a review word, in English or French."""
    key = _normalize(text)
    if not key:
        return None
    for status, words in STATUS_WORDS.items():
        if key in words:
            return status
    return None


# ------------------------------------------------------------------ resolving names


@dataclass(frozen=True)
class Names:
    """MITRE names → ids, ATT&CK and ATLAS, for matching techniques named in words."""

    techniques: dict[str, tuple[str, ...]]  # normalized name -> ids (several on a clash)
    mitigations: dict[str, tuple[str, ...]]
    ids: frozenset[str] = frozenset()  # every known technique and mitigation id


def names_of(knowledge: Any) -> Names:
    techniques: dict[str, list[str]] = {}
    for framework in knowledge.frameworks:
        for technique in framework.techniques:
            techniques.setdefault(_normalize(technique.name), []).append(technique.id)
    for technique_id, name in getattr(knowledge, "subtechniques", {}).items():
        techniques.setdefault(_normalize(name), []).append(technique_id)
    mitigations: dict[str, list[str]] = {}
    for mitigation_id, mitigation in knowledge.mitigations.items():
        mitigations.setdefault(_normalize(mitigation.name), []).append(mitigation_id)
    ids = {t for ts in techniques.values() for t in ts} | set(knowledge.mitigations)
    return Names(
        {k: tuple(v) for k, v in techniques.items()},
        {k: tuple(v) for k, v in mitigations.items()},
        frozenset(ids),
    )


def resolve(target: str, names: Names, prefer: str = "attack") -> str | None:
    """The MITRE id of ``target``: an id as it is, a name by its exact MITRE name.

    A name that ATT&CK and ATLAS share ("Phishing", "Active Scanning") gives the id of
    the knowledge base ``prefer`` names ("attack" or "atlas").
    """
    if MITIGATION_ID.fullmatch(target) or TECHNIQUE_ID.fullmatch(target):
        upper = target.upper()
        if names.ids and upper not in names.ids and parent_id(upper) not in names.ids:
            return None
        return upper
    key = _normalize(target)
    ids = names.techniques.get(key) or names.mitigations.get(key)
    if not ids:
        return None
    atlas = [i for i in ids if i.startswith("AML.")]
    attack = [i for i in ids if not i.startswith("AML.")]
    ordered = (atlas + attack) if prefer == "atlas" else (attack + atlas)
    first = ordered[0]
    if parent_id(first) != first:
        # A sub-technique name several techniques share ("Local Account") says too little.
        same = atlas if first.startswith("AML.") else attack
        if len({parent_id(i) for i in same}) > 1:
            return None
    return first


def resolve_named(
    questionnaire: Questionnaire, knowledge: Any, prefer: str = "attack"
) -> Questionnaire:
    """Turn the techniques a questionnaire names in words into links."""
    names = names_of(knowledge)
    controls: list[Control] = []
    warnings = list(questionnaire.warnings)
    resolved_ids: set[str] = set()
    for control in questionnaire.controls:
        if not control.named:
            controls.append(control)
            continue
        links = list(control.links)
        for name in control.named:
            target = resolve(name, names, prefer)
            if target is None:
                warnings.append(f"control {control.id}: {name!r} is no MITRE technique name")
                continue
            if any(link.target == target for link in links):
                continue
            links.append(
                Link(
                    target,
                    "questionnaire",
                    "validated",
                    CONFIDENCE["named"],
                    f"named \u201c{name}\u201d in the questionnaire",
                    control.location,
                )
            )
        updated = replace(control.with_links(links), named=())
        if updated.maps_to_something:
            resolved_ids.add(control.id)
        controls.append(updated)
    warnings = [w for w in warnings if not _is_unmapped_warning(w, resolved_ids)]
    return replace(questionnaire, controls=controls, warnings=warnings)


# ------------------------------------------------------------------ applying


def apply(
    questionnaire: Questionnaire,
    records: Iterable[LinkRecord],
    knowledge: Any,
    prefer: str = "attack",
) -> tuple[Questionnaire, Applied]:
    """Apply links files: add the links people made, and set the status of existing ones."""
    names = names_of(knowledge)
    report = Applied()
    by_id = {control.id: index for index, control in enumerate(questionnaire.controls)}
    by_title = {
        _normalize(control.title): index for index, control in enumerate(questionnaire.controls)
    }
    links = [list(control.links) for control in questionnaire.controls]
    standby = [list(control.standby) for control in questionnaire.controls]
    for record in records:
        index = by_id.get(record.control)
        if index is None and record.title:
            index = by_title.get(_normalize(record.title))
        if index is None:
            report.unmatched.append(record.control or record.title)
            continue
        target = resolve(record.target, names, prefer)
        if target is None:
            report.unknown.append(record.target)
            continue
        if record.role == "context" and MITIGATION_ID.fullmatch(target):
            # Threat context relates a control to what an attacker does: a technique.
            report.unknown.append(f"{record.target} (threat context names a technique)")
            continue
        basis = record.basis
        if record.reviewer or record.date:
            who = " ".join(part for part in (record.reviewer, record.date) if part)
            basis = f"{basis} ({record.status} by {who})" if basis else f"{record.status} by {who}"
        existing = [
            i
            for i, link in enumerate(links[index])
            if link.target == target and link.role == record.role
        ]
        waiting = [
            i
            for i, link in enumerate(standby[index])
            if link.target == target and link.role == record.role
        ]
        if existing or waiting:
            report.reviewed += 1
            for i in existing:
                links[index][i] = _reviewed(links[index][i], record, basis)
            for i in sorted(waiting, reverse=True):
                links[index].append(_reviewed(standby[index].pop(i), record, basis))
            continue
        source = record.source if record.source in LINK_SOURCES else "expert"
        if source == "questionnaire" or source in AUTOMATIC_SOURCES:
            # A link the questionnaire or Vigie made, from another run: it reviews the same
            # link here, and never comes back on its own. One a person validated stays, as
            # theirs.
            if source == "questionnaire" or record.status != "validated":
                report.ignored += 1
                continue
            basis = basis or f"validated in an earlier review ({SOURCE_NAMES[source]})"
            source = "library"
        report.added += 1
        confidence = record.confidence
        if confidence is None:
            confidence = CONFIDENCE.get(source, CONFIDENCE["expert"])
        links[index].append(
            Link(
                target,
                source,
                record.status,
                confidence,
                basis,
                record.ref or "links file",
                record.role,
            )
        )
    controls = [
        replace(control.with_links(links[i]), standby=tuple(standby[i]))
        for i, control in enumerate(questionnaire.controls)
    ]
    mapped = {control.id for control in controls if control.maps_to_something}
    warnings = [w for w in questionnaire.warnings if not _is_unmapped_warning(w, mapped)]
    return replace(questionnaire, controls=controls, warnings=warnings), report


def _reviewed(link: Link, record: LinkRecord, basis: str) -> Link:
    note = basis or f"{record.status} in a review"
    notes = [part for part in link.basis.split("; ") if part] if link.basis else []
    if note not in notes and len(notes) < MAX_NOTES:
        notes.append(note[:MAX_NOTE])
    return replace(link, status=record.status, basis="; ".join(notes))


def add_automatic(questionnaire: Questionnaire, proposals: dict[str, list[Link]]) -> Questionnaire:
    """Add automatic links (control id -> links), then let people's links come first."""
    controls = []
    for control in questionnaire.controls:
        extra = [
            link
            for link in proposals.get(control.id, [])
            if control.link(link.target) is None
            and all(other.target != link.target for other in control.standby)
        ]
        controls.append(control.with_links([*control.links, *extra]) if extra else control)
    mapped = {control.id for control in controls if control.maps_to_something}
    warnings = [w for w in questionnaire.warnings if not _is_unmapped_warning(w, mapped)]
    return settle(replace(questionnaire, controls=controls, warnings=warnings))


def reference_links(questionnaire: Questionnaire) -> dict[str, list[Link]]:
    """The ATT&CK techniques that official mappings relate to the framework controls each
    control cites (NIST SP 800-53, CRI Profile, CIS, CCM), as links to validate."""
    from vigie.assess.references import find_references, resolve

    found: dict[str, list[Link]] = {}
    for control in questionnaire.controls:
        text = " ".join(
            part
            for part in (control.title, control.description, control.question, control.notes)
            if part
        )
        links: list[Link] = []
        seen: set[str] = set()
        for reference in find_references(text):
            resolution = resolve(reference)
            exact = resolution.status == "mapped"
            for technique in resolution.techniques:
                if technique.technique_id in seen:
                    continue
                seen.add(technique.technique_id)
                cited = reference.text.strip()
                basis = f"cites {cited}: official mapping, {technique.mapping_type}"
                if resolution.note:
                    basis += f" ({resolution.note})"
                links.append(
                    Link(
                        technique.technique_id,
                        "reference",
                        "proposed",
                        CONFIDENCE["reference" if exact else "reference-base"],
                        basis,
                        technique.source,
                    )
                )
        if links:
            found[control.id] = links
    return found


def settle(questionnaire: Questionnaire) -> Questionnaire:
    """Set aside the automatic links still to validate of the controls that people mapped,
    and bring them back where nobody decides any more (the page does the same after each
    review: ``settleControl`` in ``_assess.js.j2``).

    People's links settle one knowledge base at a time: an expert who links a control to
    ATLAS says nothing about its ATT&CK mitigations, whose automatic links stay. An
    expert's threat context on a technique sets aside an automatic link to that technique.
    """
    return replace(questionnaire, controls=[settle_control(c) for c in questionnaire.controls])


def settle_control(control: Control) -> Control:
    decided = {
        knowledge_base_of(link.target)
        for link in control.links
        if link.active and decided_by_people(link)
    }
    related = {link.target for link in control.links if link.relates and link.human}

    def aside(link: Link) -> bool:
        return (
            link.source in AUTOMATIC_SOURCES
            and link.status == "proposed"
            and link.role == "counter"
            and (knowledge_base_of(link.target) in decided or link.target in related)
        )

    everything = (*control.links, *control.standby)
    keep = [link for link in everything if not aside(link)]
    away = [link for link in everything if aside(link)]
    if keep == list(control.links) and away == list(control.standby):
        return control
    return replace(control.with_links(keep), standby=tuple(away))


def knowledge_base_of(target: str) -> str:
    """``atlas`` for an ATLAS id (AML.T0051, AML.M0020), ``attack`` otherwise."""
    return "atlas" if target.upper().startswith("AML.") else "attack"


def decided_by_people(link: Link) -> bool:
    return link.source in HUMAN_SOURCES or link.status == "validated"


def _is_unmapped_warning(warning: str, controls: set[str]) -> bool:
    return any(f"control {control_id} maps to no " in warning for control_id in controls)


# ------------------------------------------------------------------ library


def library(
    questionnaire: Questionnaire, generated_by: str = "", digest: str = ""
) -> dict[str, Any]:
    """The links of a questionnaire and their review, as a reusable mapping library."""
    rows = []
    for control in questionnaire.controls:
        for link, aside in [(link, False) for link in control.links] + [
            (link, True) for link in control.standby
        ]:
            rows.append(
                {
                    "control": control.id,
                    "title": control.title,
                    "target": link.target,
                    "status": link.status,
                    "source": link.source,
                    "confidence": link.confidence,
                    "basis": link.basis,
                    "ref": link.ref,
                    "role": link.role,
                    "counts": link.active and not aside,
                }
            )
    return {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "generated_by": generated_by,
        "questionnaire": questionnaire.title,
        "questionnaire_sha256": digest,
        "links": rows,
    }


LIBRARY_COLUMNS = (
    "control",
    "title",
    "target",
    "status",
    "source",
    "confidence",
    "basis",
    "ref",
    "role",
)


def library_csv(questionnaire: Questionnaire) -> str:
    """The library as CSV; cells a spreadsheet would run as formulas are neutralized, and
    read back unchanged (vigie.safeio)."""
    rows = [[row[key] for key in LIBRARY_COLUMNS] for row in library(questionnaire)["links"]]
    return safeio.csv_text([list(LIBRARY_COLUMNS), *rows])


# ------------------------------------------------------------------ accuracy


@dataclass(frozen=True)
class SourceAccuracy:
    source: str  # "wording" or "reference"
    proposed: int  # links this source made, counting or set aside
    reviewed: int  # of which validated or rejected
    kept: int  # of which validated

    @property
    def precision(self) -> float | None:
        return None if not self.reviewed else round(self.kept / self.reviewed, 4)


@dataclass(frozen=True)
class Agreement:
    """How the automatic links of the controls people mapped agree with them, technique by
    technique: a mitigation stands for the techniques MITRE lists it against."""

    controls: int  # controls with links by people and automatic proposals
    expected: int  # techniques people's links reach, summed over those controls
    found: int  # of which the automatic links reach too
    controls_with_one: int  # controls where the automatic links reach at least one of them

    @property
    def recall(self) -> float | None:
        return None if not self.expected else round(self.found / self.expected, 4)


@dataclass(frozen=True)
class Accuracy:
    sources: tuple[SourceAccuracy, ...]
    agreement: Agreement

    def to_dict(self) -> dict[str, Any]:
        return {
            "sources": [
                {
                    "source": s.source,
                    "proposed": s.proposed,
                    "reviewed": s.reviewed,
                    "kept": s.kept,
                    "precision": s.precision,
                }
                for s in self.sources
            ],
            "agreement": {
                "controls": self.agreement.controls,
                "expected": self.agreement.expected,
                "found": self.agreement.found,
                "controls_with_one": self.agreement.controls_with_one,
                "recall": self.agreement.recall,
            },
        }


def accuracy(questionnaire: Questionnaire, knowledge: Any) -> Accuracy:
    """How far the automatic links can be trusted on this questionnaire, from its review."""
    counts = {source: [0, 0, 0] for source in AUTOMATIC_SOURCES}
    for control in questionnaire.controls:
        for link in (*control.links, *control.standby):
            if link.source not in counts:
                continue
            tally = counts[link.source]
            tally[0] += 1
            if link.status in ("validated", "rejected"):
                tally[1] += 1
                tally[2] += link.status == "validated"
    reach = _reach(knowledge)
    controls = expected = found = with_one = 0
    for control in questionnaire.controls:
        # What people said, counter-measures and threat context alike.
        people = [
            link
            for link in control.links
            if (link.active or link.relates) and link.source in HUMAN_SOURCES
        ]
        automatic = [
            link for link in (*control.links, *control.standby) if link.source in AUTOMATIC_SOURCES
        ]
        if not people or not automatic:
            continue
        wanted = set().union(*(reach(link.target) for link in people))
        got = set().union(*(reach(link.target) for link in automatic))
        if not wanted:
            continue
        controls += 1
        expected += len(wanted)
        found += len(wanted & got)
        with_one += bool(wanted & got)
    return Accuracy(
        sources=tuple(SourceAccuracy(s, *counts[s]) for s in AUTOMATIC_SOURCES),
        agreement=Agreement(controls, expected, found, with_one),
    )


def _reach(knowledge: Any) -> Callable[[str], set[str]]:
    """target id -> the technique ids it counts against."""
    by_mitigation: dict[str, set[str]] = {}
    for framework in knowledge.frameworks:
        for technique in framework.techniques:
            for mitigation_id in technique.mitigations:
                by_mitigation.setdefault(mitigation_id, set()).add(technique.id)

    def reach(target: str) -> set[str]:
        if MITIGATION_ID.fullmatch(target):
            return by_mitigation.get(target, set())
        return {parent_id(target)}

    return reach


# ------------------------------------------------------------------ helpers


def _normalize(text: str) -> str:
    value = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.sub(r"[^a-z0-9]+", " ", value).split())


def _confidence(text: str) -> float | None:
    """A confidence from 0 to 1: a number from 0 to 1, a percentage (``80%``, ``80``), or
    a word. Anything else (``nan``, ``inf``, ``1,5``) is no confidence."""
    raw = text.strip()
    percent = raw.endswith("%")
    value = raw.rstrip("%").strip().replace(",", ".")
    if not value:
        return None
    lowered = _normalize(value)
    named = {"high": 0.9, "haute": 0.9, "elevee": 0.9, "medium": 0.6, "moyenne": 0.6, "low": 0.3}
    if lowered in named:
        return named[lowered]
    try:
        number = float(value)
    except ValueError:
        return None
    if not math.isfinite(number) or number < 0:
        return None
    if percent or (number > 1 and number.is_integer()):
        number /= 100
    return number if number <= 1 else None


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list | tuple):
        return "; ".join(str(item) for item in value)
    return str(value)


def _csv_rows(text: str) -> list[list[str]]:
    sample = text[:4096]
    try:
        dialect: Any = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    try:
        return safeio.read_csv(text, dialect)
    except safeio.LimitError as exc:
        raise LinksError(str(exc)) from exc


def _decode(data: bytes) -> str:
    return safeio.decode_text(data)


__all__ = [
    "CONFIDENCE",
    "FORMAT",
    "LINK_STATUSES",
    "Accuracy",
    "Applied",
    "LinkRecord",
    "LinksError",
    "accuracy",
    "add_automatic",
    "apply",
    "library",
    "library_csv",
    "read_links",
    "resolve",
    "resolve_named",
    "settle",
]
