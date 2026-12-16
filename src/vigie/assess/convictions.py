"""Expert convictions: links between mitigations and techniques that MITRE does not make.

MITRE lists, for each technique, the mitigations that counter it. An expert can
hold that another one counts too: that training staff on what they disclose
narrows the reconnaissance an attacker does from public sources, which MITRE
deems out of reach of any control (it lists only *Pre-compromise* against it).
Such a conviction is not MITRE's, so Vigie keeps it apart:

* it lives in a file of its own, versioned (``"version"``), each conviction
  with an id, the mitigation, the techniques, why (``"rationale"``), who and
  when, and its sources;
* it counts only when asked for (``vigie assess --convictions FILE``, or
  ``--convictions default`` for the set shipped with Vigie), and the page can
  turn it off;
* everywhere it counts, the page and the reports mark it as a conviction, with
  its id and its rationale, never as MITRE's.

A conviction adds its mitigation to the techniques' own (``extra`` says which
ones came from convictions), and a technique MITRE gives no preventive
mitigation becomes preventable through it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from importlib import resources
from pathlib import Path
from typing import Any

from vigie import safeio
from vigie.assess.knowledge import KnowledgeBase, parent_id

FORMAT = "vigie-convictions"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_CONVICTIONS = 1000


class ConvictionError(ValueError):
    """A convictions file that cannot be read or names unknown MITRE ids."""


@dataclass(frozen=True)
class Conviction:
    id: str
    mitigation: str
    techniques: tuple[str, ...]
    rationale: str
    author: str = ""
    added: str = ""
    references: tuple[str, ...] = ()
    enabled: bool = True


@dataclass(frozen=True)
class Convictions:
    name: str
    version: str
    sha256: str  # of the file as read
    items: tuple[Conviction, ...]
    source: str = ""  # the file name, or "default"

    def for_pair(self, mitigation: str, technique: str) -> list[Conviction]:
        return [
            c
            for c in self.items
            if c.enabled and c.mitigation == mitigation and technique in c.techniques
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "sha256": self.sha256,
            "source": self.source,
            "items": [
                {
                    "id": c.id,
                    "mitigation": c.mitigation,
                    "techniques": list(c.techniques),
                    "rationale": c.rationale,
                    "author": c.author,
                    "added": c.added,
                    "references": list(c.references),
                    "enabled": c.enabled,
                }
                for c in self.items
            ],
        }


def default() -> Convictions:
    """The convictions shipped with Vigie (``data/convictions.json``)."""
    data = (resources.files("vigie.assess") / "data" / "convictions.json").read_bytes()
    return parse(data, "default")


def load(path: str | Path) -> Convictions:
    if str(path) == "default":
        return default()
    path = Path(path)
    if not path.is_file():
        raise ConvictionError(f"{path}: no such file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ConvictionError(f"{path.name}: the file is larger than 2 MB")
    return parse(path.read_bytes(), path.name)


def parse(data: bytes, source: str = "") -> Convictions:
    try:
        parsed = safeio.load_json(data.decode("utf-8-sig"), max_chars=MAX_FILE_BYTES)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConvictionError(f"{source}: not valid JSON") from exc
    except safeio.LimitError as exc:
        raise ConvictionError(f"{source}: {exc}") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("convictions"), list):
        raise ConvictionError(f'{source}: expected an object with a "convictions" list')
    if parsed.get("format", FORMAT) != FORMAT:
        raise ConvictionError(f'{source}: the format is not "{FORMAT}"')
    items = parsed["convictions"]
    if len(items) > MAX_CONVICTIONS:
        raise ConvictionError(f"{source}: more than {MAX_CONVICTIONS} convictions")
    convictions, seen = [], set()
    for number, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise ConvictionError(f"{source}: conviction {number} is not an object")
        ident = str(item.get("id") or f"C{number}")
        if ident in seen:
            raise ConvictionError(f"{source}: conviction id {ident} appears twice")
        seen.add(ident)
        mitigation = str(item.get("mitigation", "")).strip().upper()
        techniques = item.get("techniques") or []
        if not mitigation or not isinstance(techniques, list) or not techniques:
            raise ConvictionError(f"{source}: conviction {ident} needs a mitigation and techniques")
        rationale = str(item.get("rationale", "")).strip()
        if not rationale:
            raise ConvictionError(f"{source}: conviction {ident} gives no rationale")
        convictions.append(
            Conviction(
                id=ident,
                mitigation=mitigation,
                techniques=tuple(dict.fromkeys(parent_id(str(t)) for t in techniques)),
                rationale=rationale,
                author=str(item.get("author", "")),
                added=str(item.get("added", "")),
                references=_texts(item.get("references"), ident, source),
                enabled=_flag(item.get("enabled", True), ident, source),
            )
        )
    return Convictions(
        name=str(parsed.get("name", source)),
        version=str(parsed.get("version", "")),
        sha256=hashlib.sha256(data).hexdigest(),
        items=tuple(convictions),
        source=source,
    )


def _flag(value: Any, ident: str, source: str) -> bool:
    """``enabled``: a JSON boolean, or the words true and false."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise ConvictionError(f'{source}: {ident}: "enabled" must be true or false')


def _texts(value: Any, ident: str, source: str) -> tuple[str, ...]:
    """``references``: a list of texts (one text alone is a list of one)."""
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str | int | float) for item in value):
        return tuple(str(item) for item in value)
    raise ConvictionError(f'{source}: {ident}: "references" must be a list of texts')


def apply(knowledge: KnowledgeBase, convictions: Convictions) -> KnowledgeBase:
    """``knowledge`` with the mitigations of the enabled convictions added to their techniques."""
    known = {t.id for f in knowledge.frameworks for t in f.techniques}
    unknown = sorted(
        {c.mitigation for c in convictions.items if c.mitigation not in knowledge.mitigations}
        | {t for c in convictions.items for t in c.techniques if t not in known}
    )
    if unknown:
        raise ConvictionError(
            f"{convictions.source or 'convictions'}: ids unknown to the MITRE data: "
            + ", ".join(unknown)
        )
    added: dict[str, list[str]] = {}
    for conviction in convictions.items:
        if not conviction.enabled:
            continue
        for technique_id in conviction.techniques:
            added.setdefault(technique_id, [])
            if conviction.mitigation not in added[technique_id]:
                added[technique_id].append(conviction.mitigation)
    frameworks = []
    for framework in knowledge.frameworks:
        techniques = []
        for technique in framework.techniques:
            extra = [m for m in added.get(technique.id, []) if m not in technique.mitigations]
            if extra:
                technique = replace(
                    technique,
                    mitigations=(*technique.mitigations, *extra),
                    extra=(*technique.extra, *extra),
                    preventable=True,
                )
            techniques.append(technique)
        frameworks.append(replace(framework, techniques=tuple(techniques)))
    return replace(knowledge, frameworks=tuple(frameworks))
