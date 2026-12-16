"""What an assessment was made from, so that anyone can check it and make it again.

Every report of ``vigie assess`` starts with its trace: the version of Vigie and
of the MITRE data, a SHA-256 digest of each file read (the questionnaire, the
links files, the convictions) and of the rules applied (the wording rules of
``--map``, the profile of attacks augmented by AI, the official framework
mappings, the detection rules), the rule that sets a technique's level, the
threat profile, and the *fingerprint* of the results.

The fingerprint is a digest of the results themselves (the status and level of
every technique, the exposure indexes, the paths and the priorities), without
the date: the same files assessed the same way give the same fingerprint, on
any machine. Set ``SOURCE_DATE_EPOCH`` (seconds since 1970, as for reproducible
builds) to fix the date too: the whole report is then the same, byte for byte.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

from vigie.timeutils import UTC

SHORT = 12  # hex characters shown on the page for a digest


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_digest(*names: str) -> str:
    """The digest of data files of ``vigie.assess``, in the order given (missing ones skipped)."""
    digest = hashlib.sha256()
    for name in names:
        path = resources.files("vigie.assess") / "data" / name
        if path.is_file():
            digest.update(name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def rules_digest(rules: list[Any]) -> str:
    """The digest of detection rules, from their ids and titles, in a stable order."""
    digest = hashlib.sha256()
    for key in sorted(
        f"{getattr(r.meta, 'id', '')}\0{getattr(r.meta, 'title', '')}" for r in rules
    ):
        digest.update(key.encode("utf-8") + b"\n")
    return digest.hexdigest()


def generated_at() -> datetime:
    """Now, or the date of ``SOURCE_DATE_EPOCH`` when it is set (reproducible reports)."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), UTC)
    return datetime.now(UTC)


def fingerprint(results: dict[str, Any]) -> str:
    """The digest of results (a dict of plain JSON values), keys sorted, without dates."""
    text = json.dumps(results, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Input:
    role: str  # "questionnaire", "links", "convictions", "baseline", "logs"
    name: str
    sha256: str


@dataclass
class Trace:
    inputs: list[Input] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=dict)  # name -> digest or description

    def add_file(self, role: str, path: str | Path) -> None:
        path = Path(path)
        if path.is_file():
            self.inputs.append(Input(role, path.name, sha256_file(path)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "inputs": [{"role": i.role, "name": i.name, "sha256": i.sha256} for i in self.inputs],
            "rules": dict(self.rules),
        }
