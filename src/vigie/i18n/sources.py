"""French translations of the texts Vigie shows from MITRE ATT&CK, MITRE ATLAS and its rules.

MITRE publishes ATT&CK and ATLAS in English only, and the Sigma rules are written in English.
These translations were made for Vigie; the pages show the English originals unless the user
asks for the French ones (the language menu), and say which they are reading.

A text is named by a reference and a field:

=====================  ==========================================  =========================
Reference              What                                        Fields
=====================  ==========================================  =========================
``T1110``, ``TA0006``  ATT&CK technique, tactic                    ``name``, ``summary``
``M1032``              ATT&CK mitigation                           ``name``, ``summary``
``AML.T0051``          ATLAS technique                             ``name``, ``summary``,
                                                                   ``description``,
                                                                   ``note:AML.M0020``
``AML.TA0002``         ATLAS tactic                                ``name``, ``summary``
``AML.M0020``          ATLAS mitigation                            ``name``, ``summary``
``AML.CS0000``         ATLAS case study                            ``name``, ``summary``
``rule:<id>``          a detection rule                            ``title``, ``description``,
                                                                   ``fp:0``, ``fp:1``…
``domain:<name>``      a domain of the generic questionnaire       ``name``
``sector:<key>``       a sector of the threat profiles             ``name``
=====================  ==========================================  =========================
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

SOURCES_DIR = Path(__file__).parent / "sources"
_TOGETHER = re.compile(r"employed together in (\d+) case stud(?:y|ies)")
RELATED_FR = {
    "sub-technique": "sous-technique",
    "parent technique": "technique parente",
    "same parent technique": "même technique parente",
}


def _read(name: str) -> dict[str, Any]:
    path = SOURCES_DIR / f"{name}.fr.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def index() -> dict[str, dict[str, str]]:
    """Every French text, by reference: ``{"T1110": {"name": ..., "summary": ...}}``."""
    out: dict[str, dict[str, str]] = {}
    attack = _read("attack")
    for group in ("tactics", "techniques", "mitigations"):
        for ref, entry in attack.get(group, {}).items():
            out[ref] = {k: v for k, v in entry.items() if isinstance(v, str)}
    for key, label in attack.get("sectors", {}).items():
        out[f"sector:{key}"] = {"name": label}
    atlas = _read("atlas")
    for group in ("tactics", "techniques", "mitigations", "case_studies"):
        for ref, entry in atlas.get(group, {}).items():
            flat = {k: v for k, v in entry.items() if isinstance(v, str)}
            for mitigation, note in (entry.get("mitigation_notes") or {}).items():
                flat[f"note:{mitigation}"] = note
            out[ref] = flat
    for rule_id, entry in _read("rules").items():
        flat = {k: v for k, v in entry.items() if k in ("title", "description")}
        for i, item in enumerate(entry.get("falsepositives") or []):
            flat[f"fp:{i}"] = item
        out[f"rule:{rule_id}"] = flat
    for name, label in _read("questionnaire").get("domains", {}).items():
        out[f"domain:{name}"] = {"name": label}
    return out


def french(ref: str, field: str) -> str | None:
    """The French version of one text, or None when there is none."""
    return index().get(ref, {}).get(field)


def french_for(refs: Mapping[str, Iterable[str] | None]) -> dict[str, dict[str, str]]:
    """The French texts of ``refs``: all fields of a reference mapped to None, or those named."""
    known = index()
    out: dict[str, dict[str, str]] = {}
    for ref, fields in refs.items():
        entry = known.get(ref)
        if not entry:
            continue
        picked = dict(entry) if fields is None else {f: entry[f] for f in fields if f in entry}
        if picked:
            out[ref] = picked
    return out


def related_fr(label: str) -> str:
    """The French for how two ATLAS techniques relate ("employed together in 3 case studies")."""
    match = _TOGETHER.fullmatch(label)
    if match:
        n = int(match.group(1))
        return f"employées ensemble dans {n} étude{'s' if n > 1 else ''} de cas"
    return RELATED_FR.get(label, label)
