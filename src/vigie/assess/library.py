"""A library of validated mappings: control wordings already linked to MITRE by a person.

Mapping a questionnaire from its wording (``vigie.assess.suggest``) is a reading aid
that someone has to check. Once checked, the mapping is worth keeping: the same
questionnaire comes back from one assessment to the next, and often from one
organization to the next. A library is a CSV table with one row per control
wording:

- ``control``: the wording of the control, as the questionnaire states it;
- ``mitigations`` and ``techniques``: the MITRE ids it maps to (one is enough);
- ``validated_by``, ``validated_on`` (YYYY-MM-DD), ``source`` and ``notes``: who
  checked the mapping, when, for which questionnaire, and why.

A control of a questionnaire that names no MITRE id takes the mapping of the row
whose wording matches its title, compared without case, accents, punctuation or
plural marks (``vigie.assess.suggest.normalize``). Only the controls the library
does not know are mapped from their words. The page exports the mappings of a
questionnaire in the same format (Export, Mapping library), so that a reviewed
questionnaire can be added to a library.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vigie.assess.questionnaire import (
    MAX_FILE_BYTES,
    MITIGATION_ID,
    TECHNIQUE_ID,
    QuestionnaireError,
    read_cell,
)
from vigie.assess.suggest import normalize

MAX_ENTRIES = 20000
MAX_TEXT = 2000
COLUMNS = (
    "control",
    "mitigations",
    "techniques",
    "validated_by",
    "validated_on",
    "source",
    "notes",
)
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class LibraryError(QuestionnaireError):
    """A mapping library that cannot be read."""


@dataclass(frozen=True)
class LibraryEntry:
    control: str
    mitigations: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    validated_by: str = ""
    validated_on: str = ""
    source: str = ""
    notes: str = ""

    @property
    def key(self) -> str:
        return normalize(self.control)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control": self.control,
            "key": self.key,
            "mitigations": list(self.mitigations),
            "techniques": list(self.techniques),
            "validated_by": self.validated_by,
            "validated_on": self.validated_on,
            "source": self.source,
            "notes": self.notes,
        }


@dataclass
class MappingLibrary:
    entries: dict[str, LibraryEntry] = field(default_factory=dict)  # normalized wording -> entry
    warnings: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.entries)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def lookup(self, text: str) -> LibraryEntry | None:
        """The entry whose wording matches ``text``, if any."""
        key = normalize(text)
        return self.entries.get(key) if key else None

    def add(self, entry: LibraryEntry, where: str = "") -> None:
        key = entry.key
        if not key:
            return
        if len(self.entries) >= MAX_ENTRIES and key not in self.entries:
            raise LibraryError(f"{where or 'the mapping library'}: more than {MAX_ENTRIES} rows")
        previous = self.entries.get(key)
        if previous is not None and (
            previous.mitigations != entry.mitigations or previous.techniques != entry.techniques
        ):
            self.warnings.append(
                f'{where}: "{entry.control[:80]}" is mapped twice; the later row wins'
            )
        self.entries[key] = entry

    def merged(self, other: MappingLibrary) -> MappingLibrary:
        """A library with the rows of both; ``other`` wins where both know a wording."""
        result = MappingLibrary(dict(self.entries), [*self.warnings, *other.warnings])
        for entry in other.entries.values():
            result.add(entry, "merged library")
        return result

    def to_list(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self.entries.values()]


def parse_library(text: str, source: str = "") -> MappingLibrary:
    """Read a library from CSV text (comma, semicolon or tab separated)."""
    text = text.lstrip("﻿")
    first = text.split("\n", 1)[0]
    delimiter = max((",", ";", "\t"), key=first.count)
    rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    if not rows:
        raise LibraryError(f"{source}: the mapping library is empty")
    header = [cell.strip().lower().replace(" ", "_") for cell in rows[0]]
    if "control" not in header:
        raise LibraryError(f'{source}: the mapping library has no "control" column')
    index = {name: header.index(name) for name in COLUMNS if name in header}
    if "mitigations" not in index and "techniques" not in index:
        raise LibraryError(
            f'{source}: the mapping library needs a "mitigations" or "techniques" column'
        )
    library = MappingLibrary()
    for number, row in enumerate(rows[1:], start=2):
        if not any(cell.strip() for cell in row):
            continue

        def cell(name: str, row: list[str] = row) -> str:
            position = index.get(name)
            if position is None or position >= len(row):
                return ""
            return read_cell(row[position])[:MAX_TEXT]

        control = cell("control")
        mitigations = _ids(MITIGATION_ID, cell("mitigations"))
        techniques = _ids(TECHNIQUE_ID, cell("techniques"))
        where = f"{source}, row {number}"
        if not control:
            library.warnings.append(f"{where}: no control wording, row skipped")
            continue
        if not mitigations and not techniques:
            library.warnings.append(f"{where}: no MITRE id, row skipped")
            continue
        validated_on = cell("validated_on")
        if validated_on and not DATE.match(validated_on):
            library.warnings.append(f'{where}: validated_on "{validated_on}" is not YYYY-MM-DD')
        library.add(
            LibraryEntry(
                control=control,
                mitigations=mitigations,
                techniques=techniques,
                validated_by=cell("validated_by"),
                validated_on=validated_on,
                source=cell("source"),
                notes=cell("notes"),
            ),
            where,
        )
    return library


def load_library(path: str | Path) -> MappingLibrary:
    path = Path(path)
    if not path.is_file():
        raise LibraryError(f"{path}: no such file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise LibraryError(f"{path.name}: the file is larger than 20 MB")
    return parse_library(_decode(path.read_bytes()), path.name)


def load_libraries(paths: Iterable[str | Path]) -> MappingLibrary:
    library = MappingLibrary()
    for path in paths:
        library = library.merged(load_library(path))
    return library


def to_csv(entries: Iterable[LibraryEntry]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    for entry in entries:
        writer.writerow(
            [
                entry.control,
                " ".join(entry.mitigations),
                " ".join(entry.techniques),
                entry.validated_by,
                entry.validated_on,
                entry.source,
                entry.notes,
            ]
        )
    return out.getvalue()


def _ids(pattern: re.Pattern[str], text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(match.upper() for match in pattern.findall(text or "")))


def _decode(data: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")
