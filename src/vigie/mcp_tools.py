"""The tools of ``vigie mcp``, without the MCP SDK: inputs, outputs, and what each one does.

``vigie.mcp_server`` serves them over MCP; this module only computes. Each tool takes
the arguments an agent sent (a JSON object), checks them against its input schema,
and returns a JSON-ready result that conforms to its output schema, with a one-paragraph
summary in plain text. A :class:`ToolError` is a mistake the agent can fix: it becomes a
tool result with ``isError`` set, whose message never quotes a file's content.

Arguments are untrusted: an agent can be steered by text it read elsewhere (prompt
injection), so every size is capped in the input schemas, files are read only through a
:class:`Sandbox`, and nothing is written, fetched or executed. See ``vigie.mcp_server``
for the whole security model.
"""

from __future__ import annotations

import copy
import os
import re
import stat
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from vigie.assess import questionnaire as questionnaires
from vigie.assess.engine import (
    FACILITATED_BELOW,
    HINDERED_FROM,
    STATUS_LABELS,
    STATUSES,
    Assessment,
    StageResult,
    TechniqueResult,
    assess,
    detection_of,
    status_of,
)
from vigie.assess.knowledge import (
    NOT_PREVENTIVE,
    AttackTechnique,
    KnowledgeBase,
    ProfileError,
    default_knowledge,
    parent_id,
)
from vigie.assess.links import LinkRecord, link_questionnaire, wording_suggestions
from vigie.assess.offense import ai_offense, is_ai_offense
from vigie.assess.questionnaire import Control, Questionnaire, QuestionnaireError
from vigie.assess.render import summary_dict, to_dict
from vigie.assess.suggest import normalize, suggest
from vigie.atlas import default_atlas_data
from vigie.attack import default_attack_data
from vigie.schemas import ASSESSMENT_FORMAT, ASSESSMENT_SUMMARY_FORMAT, schema

# Caps on what an agent may send: an argument larger than these is refused.
MAX_CONTROLS = 1000
MAX_ID = 64
MAX_TEXT = 2000
MAX_MAP_TEXT = 4000
MAX_PATH = 1024
MAX_GROUPS = 50
MAX_IDS_PER_CONTROL = 50
MAX_FILE_BYTES = questionnaires.MAX_FILE_BYTES  # as `vigie assess`: 20 MB
PAGE_LIMIT = 200
ERROR_LENGTH = 300  # characters of a validation message kept

MITIGATION_PATTERN = r"^([Aa][Mm][Ll]\.)?[Mm]\d{4}$"
TECHNIQUE_PATTERN = r"^([Aa][Mm][Ll]\.)?[Tt]\d{4}(\.\d{3})?$"
SUPPORTED_ID = re.compile(r"^(AML\.)?(T\d{4}(\.\d{3})?|M\d{4}|TA\d{4})$")
READING_AID = (
    "A reading aid, not a classification: each proposal rests on the words listed in its "
    "terms, matched in English and French without their meaning. Check every proposal with "
    "someone who knows the controls before relying on it."
)


class ToolError(Exception):
    """A request the agent can correct; the message is safe to show it (no file content)."""


# --- Files -----------------------------------------------------------------------------


class Sandbox:
    """Reads questionnaire files, only under the folders allowed with ``--allow-dir``.

    A path is resolved to its real location (links followed) before it is checked, so a
    link inside an allowed folder cannot lead outside it. Only regular files of a
    questionnaire's extension, up to 20 MB, are read, through a descriptor opened without
    following a link at its last step, whose identity is checked against the path's: a
    file swapped between the check and the read is refused. A folder on the way swapped
    for a link after the path was resolved (which takes write access to an allowed
    folder) is caught by asking the system where the open file really is, on Linux, macOS
    and Windows; elsewhere only the identity check applies. Nothing is ever written.
    """

    def __init__(self, folders: Sequence[str | Path] = ()) -> None:
        roots = []
        for folder in folders:
            real = Path(os.path.realpath(folder))
            if not real.is_dir():
                raise ValueError(f"{folder} is not a folder")
            roots.append(real)
        self.roots: tuple[Path, ...] = tuple(dict.fromkeys(roots))

    def describe(self) -> str:
        if not self.roots:
            return (
                "Reading files is off: the server was started without --allow-dir, so give "
                "the controls inline."
            )
        folders = ", ".join(str(root) for root in self.roots)
        return (
            f"Allowed folders: {folders}. A relative path is taken from {self.roots[0]}. Only "
            ".csv, .tsv, .txt, .xlsx, .xlsm and .json files up to 20 MB are read."
        )

    def read(self, value: str) -> tuple[str, bytes]:
        """The name and bytes of the file at ``value``, if it may be read."""
        shown = value if len(value) <= 120 else value[:119] + "…"
        if not self.roots:
            raise ToolError(
                "reading files is off: the server was started without --allow-dir; give the "
                "controls inline, or ask the user to add --allow-dir DIR to the server's command"
            )
        if "\x00" in value:
            raise ToolError("the path contains a NUL character")
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = self.roots[0] / candidate
        real = Path(os.path.realpath(candidate))
        if not any(_within(real, root) for root in self.roots):
            raise ToolError(
                f"{shown}: outside the folders allowed with --allow-dir (links are followed "
                "before the check)"
            )
        try:
            questionnaires.check_suffix(real.name)
        except QuestionnaireError as exc:
            raise ToolError(f"{shown}: use a .csv, .xlsx or .json questionnaire") from exc
        try:
            before = os.stat(real)
        except FileNotFoundError as exc:
            raise ToolError(f"{shown}: no such file") from exc
        except OSError as exc:
            raise ToolError(f"{shown}: cannot be read") from exc
        if not stat.S_ISREG(before.st_mode):
            raise ToolError(f"{shown}: not a regular file")
        if before.st_size > MAX_FILE_BYTES:
            raise ToolError(f"{shown}: the file is larger than 20 MB")
        flags = os.O_RDONLY
        for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY", "O_CLOEXEC"):
            flags |= getattr(os, name, 0)
        try:
            descriptor = os.open(real, flags)
        except OSError as exc:
            raise ToolError(f"{shown}: cannot be read") from exc
        with os.fdopen(descriptor, "rb") as handle:
            now = os.fstat(handle.fileno())
            if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (
                before.st_dev,
                before.st_ino,
            ):
                raise ToolError(f"{shown}: the file changed while it was opened")
            opened = _opened_path(handle.fileno())
            if opened is not None and not any(_within(Path(opened), r) for r in self.roots):
                raise ToolError(
                    f"{shown}: outside the folders allowed with --allow-dir once opened (a "
                    "folder on the way changed)"
                )
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ToolError(f"{shown}: the file is larger than 20 MB")
        return real.name, data


def _opened_path(descriptor: int) -> str | None:
    """Where the open file ``descriptor`` really is, links resolved; None when unknown."""
    try:
        if sys.platform.startswith("linux"):
            return os.readlink(f"/proc/self/fd/{descriptor}")
        if sys.platform == "darwin":
            import fcntl

            raw = fcntl.fcntl(descriptor, fcntl.F_GETPATH, bytes(1024))
            return os.fsdecode(raw.split(b"\0", 1)[0]) or None
        if os.name == "nt":
            return _windows_final_path(descriptor)
    except (OSError, AttributeError, ValueError):
        return None
    return None


def _windows_final_path(descriptor: int) -> str | None:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    final_path = ctypes.windll.kernel32.GetFinalPathNameByHandleW  # type: ignore[attr-defined]
    final_path.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    final_path.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    handle = msvcrt.get_osfhandle(descriptor)  # type: ignore[attr-defined]
    length = final_path(handle, buffer, len(buffer), 0)
    if not 0 < length < len(buffer):
        return None
    path = buffer.value
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    return path[4:] if path.startswith("\\\\?\\") else path


def _within(path: Path, root: Path) -> bool:
    path_text, root_text = os.path.normcase(str(path)), os.path.normcase(str(root))
    try:
        return os.path.commonpath([path_text, root_text]) == root_text
    except ValueError:  # another drive, on Windows
        return False


# --- Input schemas ---------------------------------------------------------------------


def _text(description: str, limit: int = MAX_TEXT) -> dict[str, Any]:
    return {"type": "string", "maxLength": limit, "description": description}


CONTROL_INPUT: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["title"],
    "description": "One control of the questionnaire.",
    "properties": {
        "id": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_ID,
            "description": "Reference of the control (C1, IAM-03); made up from its position "
            "when missing. Ids that appear twice are renamed, with a warning.",
        },
        "title": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_TEXT,
            "description": "What the control is, in words.",
        },
        "description": _text("More detail on the control; read too when map is true."),
        "domain": _text("A group of controls, such as Identity and access.", 200),
        "mitigations": {
            "type": "array",
            "maxItems": MAX_IDS_PER_CONTROL,
            "description": "MITRE mitigations the control implements: ATT&CK (M1032) or ATLAS "
            "(AML.M0020).",
            "items": {"type": "string", "pattern": MITIGATION_PATTERN, "description": "An id."},
        },
        "techniques": {
            "type": "array",
            "maxItems": MAX_IDS_PER_CONTROL,
            "description": "MITRE techniques the control counters directly (T1078, "
            "AML.T0051); sub-techniques count for their technique.",
            "items": {"type": "string", "pattern": TECHNIQUE_PATTERN, "description": "An id."},
        },
        "maturity": {
            "anyOf": [
                {"type": "number"},
                {"type": "string", "maxLength": 100},
                {"type": "null"},
            ],
            "description": "How mature the control is: a number from 0 (absent) to scale (5 "
            "by default), or an audit's rating in words, English or French (Insufficient = "
            "1, Needs improvement = 3, Effective = 4 on 0-5; Insuffisamment maîtrisée, À "
            "renforcer, Maîtrisée); null or Not assessed leaves it unassessed.",
        },
        "notes": _text("Evidence or comments; not used in the computation."),
    },
}

ASSESSMENT_INPUTS: dict[str, Any] = {
    "controls": {
        "type": "array",
        "minItems": 1,
        "maxItems": MAX_CONTROLS,
        "description": "The questionnaire, inline: one object per control. Give controls or "
        "path, not both.",
        "items": CONTROL_INPUT,
    },
    "path": {
        "type": "string",
        "minLength": 1,
        "maxLength": MAX_PATH,
        "description": "A questionnaire file (.csv, .xlsx or .json, as `vigie assess` reads "
        "them) inside a folder the user allowed with --allow-dir. Give controls or path.",
    },
    "title": _text("Title of the assessment (default: the file name).", 200),
    "rule": {
        "enum": ["strongest", "weakest"],
        "default": "strongest",
        "description": "How a technique's level follows from its mitigations: as hard as its "
        "strongest assessed mitigation (default), or its weakest, so that a mature control "
        "does not hide an immature one.",
    },
    "scale": {
        "type": "integer",
        "minimum": 1,
        "maximum": questionnaires.MAX_SCALE,
        "description": "Top of the maturity scale (default 5, or the scale of a JSON file).",
    },
    "sector": _text(
        "Threat profile: keep the ATT&CK techniques of the groups whose ATT&CK description "
        "names this sector (healthcare, financial, government...; see threat_profiles).",
        100,
    ),
    "groups": {
        "type": "array",
        "maxItems": MAX_GROUPS,
        "description": "Threat profile: keep the ATT&CK techniques of these groups, by id, "
        "name or alias (G0016, APT29, FIN7; see threat_profiles).",
        "items": {"type": "string", "minLength": 1, "maxLength": 100, "description": "A group."},
    },
    "ai_offense": {
        "type": "boolean",
        "default": False,
        "description": "For MITRE ATLAS, keep only the attacks where the adversary uses AI "
        "(autonomous reconnaissance, exploits written by an agent, deepfakes), countered "
        "through the ATT&CK techniques they speed up.",
    },
    "map": {
        "type": "boolean",
        "default": False,
        "description": "Propose up to three MITRE mitigations for each control that names none, "
        "from its title and description (English or French), and count them; the proposals "
        "are listed under `suggested`. A reading aid to check.",
    },
}


def _object(properties: dict[str, Any], required: Sequence[str] = ()) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        **({"required": list(required)} if required else {}),
    }


ASSESS_INPUT = _object(
    {
        **ASSESSMENT_INPUTS,
        "detail": {
            "enum": ["summary", "full"],
            "default": "summary",
            "description": "summary (default): every field but the status of each technique "
            "and the explanation of each step (format vigie-assessment-summary/1); full: the "
            "whole vigie-assessment/1 document, with every technique and explanation.",
        },
    }
)
EXPLAIN_INPUT = _object(
    {
        "id": {
            "type": "string",
            "minLength": 2,
            "maxLength": 32,
            "description": "A MITRE id: an ATT&CK technique (T1110), sub-technique "
            "(T1110.003), mitigation (M1032) or tactic (TA0001), or an ATLAS technique "
            "(AML.T0051), sub-technique (AML.T0051.001), mitigation (AML.M0020) or tactic "
            "(AML.TA0005).",
        },
        **ASSESSMENT_INPUTS,
    },
    required=["id"],
)
MAP_INPUT = _object(
    {
        "controls": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_CONTROLS,
            "description": "Control wordings, as strings or as {id, text}.",
            "items": {
                "anyOf": [
                    {"type": "string", "minLength": 1, "maxLength": MAX_MAP_TEXT},
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["text"],
                        "properties": {
                            "id": {"type": "string", "minLength": 1, "maxLength": MAX_ID},
                            "text": {"type": "string", "minLength": 1, "maxLength": MAX_MAP_TEXT},
                        },
                    },
                ],
                "description": "A control's wording (title and description together), with "
                "its id or without (then numbered C1, C2... by position).",
            },
        }
    },
    required=["controls"],
)
TEMPLATE_INPUT: dict[str, Any] = {"type": "object", "additionalProperties": False}
PROFILES_INPUT = _object(
    {
        "search": _text(
            "Keep the sectors and groups whose id, name, alias or sector contains this text, "
            "case ignored.",
            100,
        ),
        "offset": {
            "type": "integer",
            "minimum": 0,
            "default": 0,
            "description": "Index of the first group to return (the next_offset of the "
            "previous page).",
        },
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": PAGE_LIMIT,
            "default": 50,
            "description": f"Most groups to return (default 50, at most {PAGE_LIMIT}).",
        },
    }
)


# --- Output schemas --------------------------------------------------------------------


def assess_output_schema() -> dict[str, Any]:
    """Both outputs of assess: the summary, or the full document with every technique."""
    data = schema("assessment-1")
    data.pop("$id", None)
    data["title"] = "Vigie assessment (summary or full), version 1"
    data["properties"]["schema"] = {
        "enum": [ASSESSMENT_SUMMARY_FORMAT, ASSESSMENT_FORMAT],
        "description": "vigie-assessment-summary/1 for detail summary (no frameworks[]."
        "techniques nor frameworks[].path[].why), vigie-assessment/1 for detail full.",
    }
    framework = data["$defs"]["framework"]
    framework["required"] = [key for key in framework["required"] if key != "techniques"]
    step = data["$defs"]["step"]
    step["required"] = [key for key in step["required"] if key != "why"]
    full = {
        "required": ["techniques"],
        "properties": {"path": {"items": {"required": ["why"]}}},
    }
    data["allOf"] = [
        {
            "if": {"properties": {"schema": {"const": ASSESSMENT_FORMAT}}},
            "then": {"properties": {"frameworks": {"items": full}}},
        }
    ]
    return data


def _string(description: str) -> dict[str, Any]:
    return {"type": "string", "description": description}


def _list(items: dict[str, Any], description: str) -> dict[str, Any]:
    return {"type": "array", "items": items, "description": description}


def _fixed(properties: dict[str, Any], description: str) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": True,
        "required": list(properties),
        "properties": properties,
        "description": description,
    }


FRAMEWORK_KEY = {"enum": ["attack", "atlas"], "description": "attack: ATT&CK; atlas: ATLAS."}
STATUS = {
    "enum": list(STATUSES),
    "description": "facilitated, unpreventable (no preventive control), partial (partly "
    "hindered), hindered or unassessed, as in vigie-assessment/1.",
}
NULLABLE_LEVEL = {
    "type": ["number", "null"],
    "minimum": 0,
    "description": "A maturity level from 0 to scale; null when not assessed.",
}
REFERENCE = _fixed(
    {
        "id": _string("MITRE id."),
        "name": _string("Its name."),
        "url": _string("Its page on attack.mitre.org or atlas.mitre.org."),
    },
    "A MITRE object.",
)
STAGE = _fixed(
    {
        "id": _string("Tactic id: TA0001, AML.TA0004."),
        "shortname": _string("Tactic shortname: initial-access."),
        "name": _string("Tactic name: Initial Access."),
        "url": _string("Its page on attack.mitre.org or atlas.mitre.org."),
    },
    "A stage of an attack (a MITRE tactic).",
)
MITIGATION_REF = _fixed(
    {
        "id": _string("Mitigation id: M1032, AML.M0020."),
        "name": _string("Its name."),
        "url": _string("Its page."),
        "framework": FRAMEWORK_KEY,
        "note": _string(
            "For an ATLAS technique, what the mitigation does against it (ATLAS text); "
            "empty otherwise."
        ),
    },
    "A mitigation.",
)
CONTROL_REF = _fixed(
    {
        "id": _string("Control id."),
        "title": _string("Control title, from the questionnaire."),
        "maturity": NULLABLE_LEVEL,
        "mitigations": _list(
            _string("A mitigation id."), "The mitigations of this object the control implements."
        ),
        "direct": {
            "type": "boolean",
            "description": "True when the control counters the technique directly (it names "
            "the technique, not a mitigation).",
        },
    },
    "A control of the questionnaire that bears on this object.",
)
EXPLAIN_ASSESSMENT = {
    "type": ["object", "null"],
    "additionalProperties": True,
    "required": [
        "rule",
        "scale",
        "ai_offense",
        "profile",
        "in_scope",
        "status",
        "level",
        "controls",
        "mitigations",
        "techniques",
        "step",
        "blocked_at",
        "explanation",
    ],
    "description": "The object in the assessment of the controls given; null without "
    "controls or path.",
    "properties": {
        "rule": {"enum": ["strongest", "weakest"], "description": "The rule used."},
        "scale": {"type": "integer", "minimum": 1, "description": "Top of the maturity scale."},
        "ai_offense": {"type": "boolean", "description": "ATLAS narrowed to AI-augmented attacks."},
        "profile": {"type": ["string", "null"], "description": "The threat profile, in words."},
        "in_scope": {
            "type": "boolean",
            "description": "False when the threat profile or the AI-augmented attacks "
            "profile leaves the technique out.",
        },
        "status": {
            "anyOf": [STATUS, {"type": "null"}],
            "description": "Technique: its status; tactic: the status of its easiest "
            "technique; mitigation: the status its level alone would give. Null when out of "
            "scope.",
        },
        "level": NULLABLE_LEVEL,
        "controls": _list(CONTROL_REF, "Controls that implement its mitigations, or it."),
        "mitigations": _list(
            _fixed(
                {
                    "id": _string("Mitigation id."),
                    "name": _string("Its name."),
                    "level": NULLABLE_LEVEL,
                    "controls": _list(
                        _string("A control id."), "Answered controls that implement it."
                    ),
                },
                "A mitigation and the level it counts at: its most mature answered control.",
            ),
            "Technique: each of its mitigations with its level; mitigation: itself.",
        ),
        "techniques": _list(
            _fixed(
                {
                    "id": _string("Technique id."),
                    "name": _string("Its name."),
                    "status": STATUS,
                    "level": NULLABLE_LEVEL,
                },
                "A technique and its status.",
            ),
            "Mitigation: the techniques it counters; tactic: the techniques of the stage, "
            "easiest first; technique: empty.",
        ),
        "step": {
            "type": ["string", "null"],
            "description": "Tactic: the technique an attacker would find the easiest at "
            "this stage; null otherwise.",
        },
        "blocked_at": {
            "type": ["string", "null"],
            "description": "Shortname of the stage where the easiest path of this knowledge "
            "base is blocked, null when nothing blocks it.",
        },
        "explanation": _string(
            "Why it has this status under the rule, in plain words, built from the data "
            "(no language model)."
        ),
    },
}
EXPLAIN_OUTPUT: dict[str, Any] = {
    "type": "object",
    "additionalProperties": True,
    "required": [
        "id",
        "kind",
        "framework",
        "framework_version",
        "name",
        "url",
        "summary",
        "parent",
        "maturity",
        "prevalence",
        "preventable",
        "stages",
        "mitigations",
        "techniques",
        "notes",
        "assessment",
    ],
    "description": "What the MITRE data shipped with Vigie says about one id, and its "
    "place in an assessment.",
    "properties": {
        "id": _string("The id, as MITRE writes it (a revoked ATT&CK id gives its replacement)."),
        "kind": {
            "enum": ["technique", "sub-technique", "mitigation", "tactic"],
            "description": "What the id names.",
        },
        "framework": FRAMEWORK_KEY,
        "framework_version": _string("Release of the MITRE data (19.2, 2026.10)."),
        "name": _string("Its name (a sub-technique's includes its technique's)."),
        "url": _string("Its page on attack.mitre.org or atlas.mitre.org."),
        "summary": _string("The first sentences of MITRE's description."),
        "parent": {
            "anyOf": [REFERENCE, {"type": "null"}],
            "description": "The technique of a sub-technique; null otherwise.",
        },
        "maturity": _string(
            "ATLAS techniques: Feasible, Demonstrated or Realized; empty otherwise."
        ),
        "prevalence": _string(
            "Techniques: how common it is in real attacks, in words; empty otherwise."
        ),
        "preventable": {
            "type": ["boolean", "null"],
            "description": "Techniques: false when MITRE lists no preventive mitigation "
            "against it (detection is the defense); null otherwise.",
        },
        "stages": _list(STAGE, "Technique: its stages; tactic: itself; mitigation: empty."),
        "mitigations": _list(
            MITIGATION_REF,
            "Technique: the preventive mitigations the assessment counts against it (its "
            "sub-techniques' included); sub-technique: MITRE's own list for it; empty "
            "otherwise.",
        ),
        "techniques": _list(
            REFERENCE,
            "Mitigation: the techniques it counters; tactic: the techniques of the stage; "
            "empty otherwise.",
        ),
        "notes": _list(_string("A note."), "Remarks on the id (revoked, not preventive...)."),
        "assessment": EXPLAIN_ASSESSMENT,
    },
}
MAP_MITIGATION: dict[str, Any] = _fixed(
    {
        "id": _string("Mitigation id."),
        "name": _string("Its name."),
        "framework": FRAMEWORK_KEY,
        "score": {
            "type": "integer",
            "minimum": 0,
            "description": "0 for a validated mapping; otherwise one point per word of each "
            "phrase found, plus one.",
        },
        "confidence": {
            "enum": ["validated", "likely", "possible"],
            "description": "validated: taken from the library of mappings a person checked "
            "(score 0); otherwise likely from 4 points.",
        },
        "terms": _list(
            _string("A word or phrase."),
            "The words of the control the proposal rests on.",
        ),
    },
    "A proposed mitigation.",
)
MAP_TECHNIQUE: dict[str, Any] = _fixed(
    {
        "id": _string("Technique id: T1078, AML.T0051."),
        "name": _string("Its name (a sub-technique's includes its technique's)."),
        "framework": FRAMEWORK_KEY,
    },
    "A technique the control counters directly.",
)
MAP_VALIDATED: dict[str, Any] = _fixed(
    {
        "by": _string("Who validated the mapping."),
        "on": _string("When, YYYY-MM-DD; empty when not recorded."),
        "source": _string("Where the library row came from (its ref)."),
    },
    "Present only when the mapping comes from a mapping library (a pack's, or --mappings).",
)
MAP_CONTROL: dict[str, Any] = _fixed(
    {
        "id": _string("The control's id, or C1, C2... by position."),
        "mitigations": _list(
            MAP_MITIGATION,
            "Up to three proposals, best first, or the mitigations of a validated mapping; "
            "empty when no word matched.",
        ),
        "techniques": _list(
            MAP_TECHNIQUE,
            "The techniques of a validated mapping (a library may map a control technique "
            "by technique); empty for a proposal from words.",
        ),
    },
    "One control.",
)
MAP_CONTROL["properties"]["validated"] = MAP_VALIDATED  # optional: not in "required"
MAP_OUTPUT: dict[str, Any] = _fixed(
    {
        "note": _string("What the proposals are worth: a reading aid to check."),
        "mapped": {
            "type": "integer",
            "minimum": 0,
            "description": "Controls with a validated mapping or a proposal.",
        },
        "validated": {
            "type": "integer",
            "minimum": 0,
            "description": "Of the mapped controls, those that took a validated mapping.",
        },
        "unmapped": {"type": "integer", "minimum": 0, "description": "Controls without any."},
        "controls": _list(MAP_CONTROL, "The controls, in the order given."),
    },
    "Mitigations proposed from the wording of each control.",
)
TEMPLATE_OUTPUT: dict[str, Any] = _fixed(
    {
        "title": _string("Title of the questionnaire."),
        "scale": {"type": "integer", "description": "Top of the maturity scale: 5."},
        "levels": _list(_string("A level name."), "Names of the levels 0 to 5."),
        "instructions": _string("How to fill it and assess it."),
        "domains": _list(_string("A domain."), "The domains, in order."),
        "controls": _list(
            _fixed(
                {
                    "id": _string("Control id (the mitigation's id)."),
                    "domain": _string("Its domain."),
                    "title": _string("Its title."),
                    "description": _string("What it means, from MITRE's description."),
                    "mitigations": _list(_string("A mitigation id."), "What it implements."),
                    "techniques": _list(
                        _string("A technique id."),
                        "Techniques it counters directly (none in this questionnaire).",
                    ),
                    "maturity": {"type": "null", "description": "To fill in."},
                },
                "A control, unanswered.",
            ),
            "One control per MITRE mitigation that is a preventive control.",
        ),
    },
    "Vigie's generic questionnaire, to fill in and pass to assess.",
)
PROFILES_OUTPUT: dict[str, Any] = _fixed(
    {
        "attack_version": _string("Release of the ATT&CK data the groups come from."),
        "sectors": _list(
            _fixed(
                {
                    "key": _string("What to pass as sector."),
                    "label": _string("The sector in words."),
                    "groups": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Groups whose ATT&CK description names it.",
                    },
                },
                "A sector.",
            ),
            "Every sector that matches the search.",
        ),
        "groups": _list(
            _fixed(
                {
                    "id": _string("Group id, to pass in groups."),
                    "name": _string("Its name."),
                    "aliases": _list(_string("An alias."), "Other names, usable in groups."),
                    "sectors": _list(_string("A sector key."), "Sectors its description names."),
                    "techniques": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "ATT&CK techniques MITRE relates to it and its campaigns.",
                    },
                    "url": _string("Its page on attack.mitre.org."),
                },
                "An ATT&CK group.",
            ),
            "One page of the groups that match, by name.",
        ),
        "total_groups": {"type": "integer", "minimum": 0, "description": "Groups that match."},
        "offset": {"type": "integer", "minimum": 0, "description": "Index of the first group."},
        "next_offset": {
            "type": ["integer", "null"],
            "description": "offset of the next page, null on the last one.",
        },
    },
    "Sectors and ATT&CK groups usable as a threat profile.",
)


# --- The tools -------------------------------------------------------------------------


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    run: Callable[[dict[str, Any]], tuple[dict[str, Any], str]]  # (structured, summary)


@dataclass
class Toolbox:
    """The five tools, bound to the folders files may be read from."""

    sandbox: Sandbox = field(default_factory=Sandbox)
    # A team's mapping library and extra words (from a pack, or --mappings).
    library: tuple[LinkRecord, ...] = ()
    words: dict[str, Any] | None = None
    _tools: list[Tool] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._tools = self._build()

    def tools(self) -> list[Tool]:
        """The tools, in a fixed order (the specification asks for a deterministic list)."""
        return list(self._tools)

    def _build(self) -> list[Tool]:
        files = self.sandbox.describe()
        return [
            Tool(
                "assess",
                "Assess a maturity questionnaire",
                "Evaluate a security maturity questionnaire against MITRE ATT&CK and ATLAS: "
                "each control implements MITRE mitigations, and the techniques whose "
                "mitigations are immature are facilitated. Returns, per knowledge base, an "
                "exposure index (0 to 100), the techniques by status, the easiest path "
                "through the stages of an attack and where it is blocked, then the controls "
                "to raise first, blind spots no shipped detection rule covers, and warnings "
                "on the questionnaire. Give the controls inline (controls) or a file (path). "
                "Controls that name no MITRE id need map: true. Deterministic, offline. " + files,
                ASSESS_INPUT,
                assess_output_schema(),
                self.assess,
            ),
            Tool(
                "explain",
                "Explain a MITRE id",
                "Explain an ATT&CK or ATLAS technique, sub-technique, mitigation or tactic "
                "from the MITRE data shipped with Vigie: name, link, summary, stages, the "
                "mitigations of a technique or the techniques a mitigation counters. With "
                "controls or path, also its status in that assessment, which controls "
                "implement which mitigations at which level, and a plain explanation of why "
                "it has that status under the rule (built from the data, no language "
                "model). " + files,
                EXPLAIN_INPUT,
                EXPLAIN_OUTPUT,
                self.explain,
            ),
            Tool(
                "map_controls",
                "Propose MITRE mitigations for control wordings",
                "Propose up to three MITRE mitigations for each control wording (English or "
                "French), with the words each proposal rests on. A reading aid to be checked "
                "by someone who knows the controls, not a classification: it matches words, "
                'not meaning ("no MFA" points to MFA like "MFA").',
                MAP_INPUT,
                MAP_OUTPUT,
                self.map_controls,
            ),
            Tool(
                "questionnaire_template",
                "Get the generic questionnaire",
                "Return Vigie's generic questionnaire: one control per MITRE mitigation that "
                "is a preventive control, with its id, domain and mitigation, and maturity "
                "null. Fill each maturity from 0 (absent) to 5 (optimized), or leave it null "
                "when not assessed, then pass the controls to assess.",
                TEMPLATE_INPUT,
                TEMPLATE_OUTPUT,
                self.template,
            ),
            Tool(
                "threat_profiles",
                "List sectors and ATT&CK groups",
                "List the sectors and the MITRE ATT&CK groups usable as a threat profile in "
                "assess and explain (sector, groups): sector keys with how many groups "
                "target each, and groups with their aliases, sectors and number of "
                "techniques. Filter with search; groups come in pages (offset, limit).",
                PROFILES_INPUT,
                PROFILES_OUTPUT,
                self.threat_profiles,
            ),
        ]

    def tool(self, name: str) -> Tool | None:
        return next((tool for tool in self.tools() if tool.name == name), None)

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Run a tool: (structured result, text summary). Raises ToolError, KeyError."""
        tool = self.tool(name)
        if tool is None:
            raise KeyError(name)
        check(tool.input_schema, arguments)
        return tool.run(copy.deepcopy(arguments))

    # The tools themselves. Each returns (structured result, one-paragraph summary).

    def assess(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        assessment = self._assessment(args)
        full = args.get("detail", "summary") == "full"
        data = to_dict(assessment) if full else summary_dict(assessment)
        return data, _assessment_text(assessment)

    def explain(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        assessment = None
        if "controls" in args or "path" in args:
            assessment = self._assessment(args)
            knowledge = assessment.knowledge or default_knowledge()
        else:
            knowledge = _knowledge(args)
        data = _explain(args["id"], knowledge, assessment)
        text = (
            data["assessment"]["explanation"]
            if data["assessment"]
            else f"{data['id']} {data['name']} ({data['kind']}, {_label(data['framework'])} "
            f"{data['framework_version']}): {data['summary']}"
        )
        return data, text

    def _validated(self) -> tuple[dict[str, list[LinkRecord]], dict[str, list[LinkRecord]]]:
        """The library's validated counter-measures, by control id and by wording."""
        by_id: dict[str, list[LinkRecord]] = {}
        by_wording: dict[str, list[LinkRecord]] = {}
        for record in self.library:
            if record.status != "validated" or record.role != "counter":
                continue
            if record.control:
                by_id.setdefault(record.control, []).append(record)
            if record.title and normalize(record.title):
                by_wording.setdefault(normalize(record.title), []).append(record)
        return by_id, by_wording

    def map_controls(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        known = default_knowledge().mitigations
        results = []
        validated = 0
        by_id, by_wording = self._validated()
        for number, item in enumerate(args["controls"], start=1):
            control_id, text = (
                (f"C{number}", item) if isinstance(item, str) else (item.get("id"), item["text"])
            )
            control_id = control_id or f"C{number}"
            rows = (by_id.get(control_id) if isinstance(item, dict) else None) or by_wording.get(
                normalize(text), []
            )
            if rows:
                validated += 1
                targets = list(dict.fromkeys(row.target for row in rows))
                results.append(
                    {
                        "id": control_id,
                        "validated": {
                            "by": rows[0].reviewer,
                            "on": rows[0].date,
                            "source": rows[0].ref,
                        },
                        "mitigations": [
                            {
                                "id": m,
                                "name": known[m].name,
                                "framework": known[m].framework,
                                "score": 0,
                                "confidence": "validated",
                                "terms": [],
                            }
                            for m in targets
                            if m in known
                        ],
                        "techniques": _technique_refs(
                            tuple(t for t in targets if t not in known and not t.startswith("M"))
                        ),
                    }
                )
                continue
            results.append(
                {
                    "id": control_id,
                    "mitigations": [
                        {
                            "id": s.mitigation,
                            "name": known[s.mitigation].name,
                            "framework": known[s.mitigation].framework,
                            "score": s.score,
                            "confidence": s.confidence,
                            "terms": list(s.terms),
                        }
                        for s in suggest(text, set(known), self.words)
                    ],
                    "techniques": [],
                }
            )
        mapped = sum(1 for r in results if r["mitigations"] or r["techniques"] or "validated" in r)
        proposed = [r for r in results if "validated" not in r and r["mitigations"]]
        likely = sum(1 for r in proposed if r["mitigations"][0]["confidence"] == "likely")
        data = {
            "note": READING_AID,
            "mapped": mapped,
            "validated": validated,
            "unmapped": len(results) - mapped,
            "controls": results,
        }
        text = (
            (f"{validated} control(s) took a validated mapping; " if validated else "")
            + f"proposed mitigations for {len(proposed)} of {len(results) - validated} "
            f"control(s) ({likely} likely, {len(proposed) - likely} possible); "
            f"{len(results) - mapped} left without proposal. " + READING_AID
        )
        return data, text

    def template(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        generic = questionnaires.generic()
        domains = list(dict.fromkeys(control.domain for control in generic.controls))
        data = {
            "title": generic.title,
            "scale": generic.scale,
            "levels": list(questionnaires.level_names(generic.scale)),
            "instructions": "Set each control's maturity from 0 (absent) to 5 (optimized), or "
            "leave it null when it was not assessed; ratings in words (Insufficient, Needs "
            "improvement, Effective) are read too. Then call assess with these controls. A "
            "technique counts as hindered from level 4, facilitated below 2.",
            "domains": domains,
            "controls": [
                {
                    "id": control.id,
                    "domain": control.domain,
                    "title": control.title,
                    "description": control.description,
                    "mitigations": list(control.mitigations),
                    "techniques": list(control.techniques),
                    "maturity": None,
                }
                for control in generic.controls
            ],
        }
        text = (
            f"The generic questionnaire: {len(generic.controls)} controls in {len(domains)} "
            "domains, one per MITRE mitigation that is a preventive control. Rate each from 0 "
            "to 5 (null when not assessed), then pass them to assess."
        )
        return data, text

    def threat_profiles(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        knowledge = default_knowledge()
        wanted = args.get("search", "").strip().casefold()
        offset, limit = args.get("offset", 0), args.get("limit", 50)
        sectors = knowledge.sectors

        def sector_matches(key: str) -> bool:
            return not wanted or wanted in key.casefold() or wanted in sectors[key].casefold()

        groups = sorted(
            (
                group
                for group in knowledge.groups
                if not wanted
                or any(wanted in name.casefold() for name in (group.id, group.name, *group.aliases))
                or any(sector_matches(key) for key in group.sectors if key in sectors)
            ),
            key=lambda group: (group.name.casefold(), group.id),
        )
        page = groups[offset : offset + limit]
        next_offset = offset + limit if offset + limit < len(groups) else None
        listed = [
            {
                "key": key,
                "label": label,
                "groups": sum(1 for group in knowledge.groups if key in group.sectors),
            }
            for key, label in sectors.items()
            if sector_matches(key)
        ]
        data = {
            "attack_version": knowledge.framework("attack").version,
            "sectors": listed,
            "groups": [
                {
                    "id": group.id,
                    "name": group.name,
                    "aliases": list(group.aliases),
                    "sectors": list(group.sectors),
                    "techniques": len(group.techniques),
                    "url": group.url,
                }
                for group in page
            ],
            "total_groups": len(groups),
            "offset": offset,
            "next_offset": next_offset,
        }
        shown = f"groups {offset + 1} to {offset + len(page)}" if page else "no group"
        text = (
            f"{len(listed)} sector(s) and {len(groups)} ATT&CK group(s) match; {shown} listed"
            + (f", next page at offset {next_offset}." if next_offset is not None else ".")
        )
        return data, text

    # Shared by assess and explain.

    def _assessment(self, args: dict[str, Any]) -> Assessment:
        if ("controls" in args) == ("path" in args):
            raise ToolError("give the questionnaire as controls (inline) or as path, one of them")
        scale = args.get("scale")
        mapping = bool(args.get("map", False))
        # A control the mapping library knows needs no MITRE column either.
        unmapped_ok = mapping or bool(self.library)
        if "controls" in args:
            questionnaire = _inline(args["controls"], scale, unmapped_ok)
        else:
            name, data = self.sandbox.read(args["path"])
            try:
                questionnaire = questionnaires.parse_bytes(
                    data, name, scale, unmapped_ok=unmapped_ok
                )
            except QuestionnaireError as exc:
                hint = (
                    "; set map to true to propose mitigations from the wording"
                    if "no column maps the controls to MITRE" in str(exc)
                    else ""
                )
                raise ToolError(f"{exc}{hint}") from exc
        if args.get("title"):
            questionnaire.title = args["title"]
        knowledge = _knowledge(args)
        # As vigie assess links it: the library first, then, with map, the wording.
        questionnaire, _ = link_questionnaire(
            questionnaire,
            list(self.library),
            default_knowledge(),
            proposals=mapping,
            words=self.words,
        )
        suggested = wording_suggestions(questionnaire)
        if not any(control.maps_to_something for control in questionnaire.controls):
            raise ToolError(
                "no control names a MITRE mitigation or technique"
                + ("" if mapping else "; set map to true to propose them from the wording")
            )
        profile = None
        if args.get("sector") or args.get("groups"):
            try:
                profile = knowledge.profile(args.get("sector", ""), args.get("groups", []))
            except ProfileError as exc:
                raise ToolError(f"{exc} (threat_profiles lists them)") from exc
        detection, source = _detection()
        assessment = assess(
            questionnaire,
            knowledge,
            profile=profile,
            detection=detection,
            detection_source=source,
            rule=args.get("rule", "strongest"),
        )
        assessment.suggested = suggested
        return assessment


def check(input_schema: dict[str, Any], arguments: Any) -> None:
    """Refuse arguments that do not match ``input_schema``, saying where and why."""
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import best_match

    error = best_match(Draft202012Validator(input_schema).iter_errors(arguments))
    if error is None:
        return
    parts = list(error.absolute_path)  # from the root, even inside an anyOf
    where = (
        "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in parts)
        if parts
        else "the arguments"
    )
    raise ToolError(f"invalid arguments, at {where}: {_reason(error)}")


def _reason(error: Any) -> str:
    """Why a value was refused, without repeating the value (it may be long)."""
    kind, expected = error.validator, error.validator_value
    reasons = {
        "maxLength": f"longer than {expected} characters",
        "minLength": f"shorter than {expected} character(s)",
        "maxItems": f"more than {expected} items",
        "minItems": f"fewer than {expected} item(s)",
        "minimum": f"below the minimum, {expected}",
        "maximum": f"above the maximum, {expected}",
        "pattern": f"does not match {expected}",
        "type": f"must be of type {expected}",
        "enum": "must be one of the values listed in the input schema",
        "anyOf": "matches none of the accepted forms of the input schema",
        "oneOf": "matches none of the accepted forms of the input schema",
    }
    message = reasons.get(kind, error.message)
    return message if len(message) <= ERROR_LENGTH else message[: ERROR_LENGTH - 1] + "…"


INLINE_COLUMNS = ("id", "title", "domain", "description", "mitigations", "techniques")


def _inline(items: list[dict[str, Any]], scale: int | None, mapping: bool) -> Questionnaire:
    """A questionnaire from controls given inline, read as `vigie assess` reads a file."""
    header = [*INLINE_COLUMNS, "maturity", "notes"]
    rows = [header]
    for item in items:
        maturity = item.get("maturity")
        if isinstance(maturity, bool):  # the schema refuses it; never read True as 1
            raise ToolError("a maturity is a number or a rating in words, not true or false")
        rows.append(
            [
                item.get("id", ""),
                item["title"],
                item.get("domain", ""),
                item.get("description", ""),
                " ".join(item.get("mitigations", [])),
                " ".join(item.get("techniques", [])),
                "" if maturity is None else str(maturity),
                item.get("notes", ""),
            ]
        )
    try:
        return questionnaires.from_rows(rows, scale=scale, source="inline", unmapped_ok=mapping)
    except QuestionnaireError as exc:
        raise ToolError(str(exc)) from exc


def _knowledge(args: dict[str, Any]) -> KnowledgeBase:
    knowledge = default_knowledge()
    return ai_offense(knowledge) if args.get("ai_offense") else knowledge


@lru_cache(maxsize=1)
def _detection() -> tuple[dict[str, int], str]:
    """Rules per technique of the detection rules shipped with Vigie, loaded once."""
    from vigie.rules import RULES_DIR
    from vigie.sigma.loader import load_rules

    ruleset = load_rules(RULES_DIR)
    rules = [*ruleset.detections, *ruleset.correlations]
    counts = detection_of(rules, (default_attack_data(), default_atlas_data()))
    return counts, f"the {len(rules)} detection rules shipped with Vigie"


def _label(key: str) -> str:
    return "MITRE ATT&CK" if key == "attack" else "MITRE ATLAS"


def _assessment_text(assessment: Assessment) -> str:
    q = assessment.questionnaire
    parts = [
        f"{q.title or 'Assessment'}: {q.answered} of {len(q.controls)} controls answered, "
        f"rule {assessment.rule}"
        + (
            ", ATLAS narrowed to AI-augmented attacks"
            if is_ai_offense(assessment.knowledge)
            else ""
        )
        + (f", threat profile {assessment.profile.label}" if assessment.profile else "")
        + "."
    ]
    for result in assessment.frameworks:
        framework = result.framework
        if not result.assessed:
            parts.append(f"{framework.label}: nothing assessed.")
            continue
        blocked = framework.stage(result.blocked_at) if result.blocked_at else None
        parts.append(
            f"{framework.label}: exposure {result.exposure_index}/100, "
            f"{result.counts['facilitated']} facilitated, {result.counts['partial']} partly "
            f"hindered, {result.counts['hindered']} hindered; "
            + (
                f"the easiest path is blocked at {blocked.name}."
                if blocked
                else "nothing blocks the easiest path."
            )
        )
    if assessment.priorities:
        first = assessment.priorities[0]
        parts.append(
            f"First to raise: {first.control.id} to {first.target:g} "
            f"({len(first.relieved)} technique(s) no longer facilitated)."
        )
    if q.warnings or assessment.unknown_ids:
        parts.append(f"{len(q.warnings) + len(assessment.unknown_ids)} warning(s) listed.")
    return " ".join(parts)


# --- explain ---------------------------------------------------------------------------


def _explain(value: str, knowledge: KnowledgeBase, assessment: Assessment | None) -> dict[str, Any]:
    key = value.strip().upper()
    if not SUPPORTED_ID.match(key):
        raise ToolError(
            f"{value[:32]!r} is not a MITRE id: expected an ATT&CK technique (T1110), "
            "sub-technique (T1110.003), mitigation (M1032) or tactic (TA0001), or the same in "
            "ATLAS (AML.T0051, AML.T0051.001, AML.M0020, AML.TA0005)"
        )
    framework = "atlas" if key.startswith("AML.") else "attack"
    attack, atlas = default_attack_data(), default_atlas_data()
    data = atlas if framework == "atlas" else attack
    base: dict[str, Any] = {
        "id": key,
        "kind": "",
        "framework": framework,
        "framework_version": data.version,
        "name": "",
        "url": "",
        "summary": "",
        "parent": None,
        "maturity": "",
        "prevalence": "",
        "preventable": None,
        "stages": [],
        "mitigations": [],
        "techniques": [],
        "notes": [],
        "assessment": None,
    }
    short = key.removeprefix("AML.")
    if short.startswith("TA"):
        return _explain_tactic(base, key, data, knowledge, assessment)
    if short.startswith("M"):
        return _explain_mitigation(base, key, data, knowledge, assessment)
    return _explain_technique(base, key, data, knowledge, assessment)


def _unknown(key: str, framework: str, version: str) -> ToolError:
    return ToolError(f"{key} is not in {_label(framework)} {version}, the data shipped with Vigie")


def _stage_ref(tactic: Any) -> dict[str, Any]:
    return {"id": tactic.id, "shortname": tactic.shortname, "name": tactic.name, "url": tactic.url}


def _mitigation_ref(mitigation_id: str, knowledge: KnowledgeBase, note: str = "") -> dict[str, Any]:
    mitigation = knowledge.mitigations[mitigation_id]
    return {
        "id": mitigation_id,
        "name": mitigation.name,
        "url": mitigation.url,
        "framework": mitigation.framework,
        "note": note,
    }


def _technique_refs(ids: Sequence[str]) -> list[dict[str, Any]]:
    """The techniques ``ids`` names, as MITRE names them (ids MITRE does not know left out)."""
    found = []
    for technique_id in ids:
        framework = "atlas" if technique_id.upper().startswith("AML.") else "attack"
        data = default_atlas_data() if framework == "atlas" else default_attack_data()
        technique = data.technique(technique_id)
        if technique is not None:
            found.append(
                {"id": technique.id, "name": technique.display_name, "framework": framework}
            )
    return found


def _technique_ref(technique: AttackTechnique) -> dict[str, Any]:
    return {"id": technique.id, "name": technique.name, "url": technique.url}


def _explain_technique(
    base: dict[str, Any],
    key: str,
    data: Any,
    knowledge: KnowledgeBase,
    assessment: Assessment | None,
) -> dict[str, Any]:
    framework = base["framework"]
    technique = data.technique(key)
    if technique is None:
        raise _unknown(key, framework, data.version)
    if technique.id != key:
        base["notes"].append(f"{key} was revoked by MITRE and replaced by {technique.id}.")
    entry = data.entries[technique.id]
    parent = parent_id(technique.id)
    sub = technique.id != parent
    base.update(
        id=technique.id,
        kind="sub-technique" if sub else "technique",
        name=technique.display_name,
        url=technique.url,
        summary=data.summary(technique.id),
        maturity=entry.get("maturity", "") if framework == "atlas" else "",
        stages=[_stage_ref(t) for t in data.tactics if t.shortname in technique.tactics],
    )
    reference = default_knowledge().technique(parent)
    counted = knowledge.technique(parent)  # None when a profile of ATLAS leaves it out
    if sub:
        parent_entry = data.technique(parent)
        base["parent"] = {"id": parent, "name": parent_entry.name, "url": parent_entry.url}
        own = entry.get("mitigations") or ()
        base["mitigations"] = [
            _mitigation_ref(m, knowledge, own[m] if isinstance(own, dict) else "")
            for m in own
            if m in knowledge.mitigations
        ]
        base["notes"].append(
            f"Vigie assesses techniques: the mitigations of {technique.id} count for "
            f"{parent}, with those of its other sub-techniques."
        )
    else:
        notes = entry.get("mitigations") if isinstance(entry.get("mitigations"), dict) else {}
        listed = counted.mitigations if counted else reference.mitigations if reference else ()
        base["mitigations"] = [
            _mitigation_ref(m, knowledge, (notes or {}).get(m, "")) for m in listed
        ]
    if reference is not None:
        base["prevalence"] = reference.prevalence
        base["preventable"] = (counted or reference).preventable
    if assessment is not None:
        base["assessment"] = _technique_assessment(technique.id, parent, assessment, sub)
    return base


def _found(assessment: Assessment, technique_id: str) -> tuple[Any, TechniqueResult] | None:
    for result in assessment.frameworks:
        for stage in result.stages:
            for technique in stage.techniques:
                if technique.technique.id == technique_id:
                    return result, technique
    return None


def _levels(
    controls: list[Control], mitigation_ids: Sequence[str], technique_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The controls bearing on a technique, and each mitigation with its level."""
    bearing, mitigations = [], []
    for control in controls:
        implements = [m for m in control.mitigations if m in mitigation_ids]
        direct = any(parent_id(t) == technique_id for t in control.techniques)
        if implements or direct:
            bearing.append(
                {
                    "id": control.id,
                    "title": control.title,
                    "maturity": control.maturity,
                    "mitigations": implements,
                    "direct": direct,
                }
            )
    for mitigation_id in mitigation_ids:
        answered = [
            c for c in controls if mitigation_id in c.mitigations and c.maturity is not None
        ]
        mitigations.append(
            {
                "id": mitigation_id,
                "level": max((c.maturity for c in answered), default=None),
                "controls": [c.id for c in answered],
            }
        )
    return bearing, mitigations


def _rule_words(rule: str) -> str:
    return (
        "the weakest-link rule, a technique is as hard as the least mature of its assessed "
        "mitigations"
        if rule == "weakest"
        else "the strongest rule, a technique is as hard as the most mature of its assessed "
        "mitigations"
    )


def _thresholds(scale: int) -> str:
    return (
        f"below {FACILITATED_BELOW:.0%} of the scale ({FACILITATED_BELOW * scale:g} of {scale}) "
        f"it is facilitated, from {HINDERED_FROM:.0%} ({HINDERED_FROM * scale:g}) hindered, "
        "partly hindered in between"
    )


def _quote(text: str, limit: int = 80) -> str:
    text = " ".join(text.split())
    return f'"{text if len(text) <= limit else text[: limit - 1] + "…"}"'


def _scope_note(assessment: Assessment, technique_id: str) -> str:
    if technique_id.startswith("AML.") and is_ai_offense(assessment.knowledge):
        return (
            f"{technique_id} is left out of this assessment: with ai_offense, ATLAS keeps only "
            "the attacks where the adversary uses AI."
        )
    label = assessment.profile.label if assessment.profile else "the threat profile"
    return (
        f"{technique_id} is left out of this assessment: the threat profile ({label}) keeps "
        "only the ATT&CK techniques its groups use."
    )


def _common(assessment: Assessment, result: Any) -> dict[str, Any]:
    return {
        "rule": assessment.rule,
        "scale": assessment.scale,
        "ai_offense": is_ai_offense(assessment.knowledge),
        "profile": assessment.profile.label if assessment.profile else None,
        "blocked_at": result.blocked_at if result is not None else None,
    }


def _technique_assessment(
    technique_id: str, parent: str, assessment: Assessment, sub: bool
) -> dict[str, Any]:
    knowledge = assessment.knowledge or default_knowledge()
    found = _found(assessment, parent)
    framework_key = "atlas" if parent.startswith("AML.") else "attack"
    out: dict[str, Any] = {
        **_common(assessment, assessment.framework(framework_key)),
        "in_scope": found is not None,
        "status": None,
        "level": None,
        "controls": [],
        "mitigations": [],
        "techniques": [],
        "step": None,
        "explanation": "",
    }
    prefix = (
        f"{technique_id} is a sub-technique of {parent}, which the assessment judges "
        "with the mitigations of all its sub-techniques. "
        if sub
        else ""
    )
    if found is None:
        out["explanation"] = prefix + _scope_note(assessment, parent)
        return out
    result, technique = found
    scale = assessment.scale
    controls = assessment.questionnaire.controls
    bearing, mitigations = _levels(controls, technique.technique.mitigations, parent)
    for item in mitigations:
        item["name"] = knowledge.mitigations[item["id"]].name
    out.update(
        status=technique.status,
        level=technique.level,
        controls=bearing,
        mitigations=[{k: m[k] for k in ("id", "name", "level", "controls")} for m in mitigations],
    )
    name = f"{parent} {technique.technique.name}"
    words = []
    if technique.status == "unpreventable":
        words.append(
            f"MITRE lists no preventive mitigation against {name}, and no control counters it "
            "directly: no control can hinder it, so it counts as having no preventive "
            "control. Detection is the defense."
        )
    elif technique.status == "unassessed":
        listed = ", ".join(m["id"] for m in mitigations[:8]) + (
            f" and {len(mitigations) - 8} more" if len(mitigations) > 8 else ""
        )
        unanswered = [c["id"] for c in bearing if c["maturity"] is None]
        words.append(
            f"None of the {len(mitigations)} mitigations MITRE lists against {name} ({listed}) "
            "is implemented by an answered control, so it is not assessed"
            + (
                f"; {', '.join(unanswered[:5])} map to it but carry no maturity"
                if unanswered
                else ""
            )
            + "."
        )
    else:
        level = technique.level
        decisive = [m for m in mitigations if m["level"] == level]
        direct = [c for c in bearing if c["direct"] and c["maturity"] == level]
        if decisive:
            mitigation = decisive[0]
            owner = next(
                c for c in controls if c.id in mitigation["controls"] and c.maturity == level
            )
            source = (
                f"{mitigation['id']} {mitigation['name']}, implemented at {level:g} by "
                f"{owner.id} {_quote(owner.title)}"
            )
        else:
            control = direct[0] if direct else None
            source = (
                f"control {control['id']} {_quote(control['title'])}, which counters it "
                f"directly at {level:g}"
                if control
                else f"level {level:g}"
            )
        words.append(
            f"Under {_rule_words(assessment.rule)}. For {name} that is {source}: "
            f"{level / scale:.0%} of the 0-{scale} scale, and {_thresholds(scale)}. So it is "
            f"{STATUS_LABELS[technique.status].lower()}."
        )
        others = [m for m in mitigations if m["level"] is not None and m not in decisive[:1]]
        if others:
            words.append(
                "Its other assessed mitigations: "
                + ", ".join(f"{m['id']} at {m['level']:g}" for m in others[:8])
                + "."
            )
        missing = [m["id"] for m in mitigations if m["level"] is None]
        if missing:
            words.append(
                "Implemented by no answered control: "
                + ", ".join(missing[:8])
                + (f" and {len(missing) - 8} more" if len(missing) > 8 else "")
                + "."
            )
    raises = [p for p in assessment.priorities if parent in p.relieved]
    if raises:
        words.append(
            "Raising "
            + " or ".join(f"{p.control.id} to {p.target:g}" for p in raises[:3])
            + " would make it no longer facilitated."
        )
    on_path = [s.stage.name for s in result.path if s.step and s.step.technique.id == parent]
    if on_path:
        words.append(f"It is the easiest technique at {', '.join(on_path)} on the easiest path.")
    if assessment.detection is not None and technique.status in ("facilitated", "unpreventable"):
        words.append(
            f"{technique.detected} detection rule(s) shipped with Vigie are mapped to it."
            if technique.detected
            else "No detection rule shipped with Vigie is mapped to it: a blind spot."
        )
    out["explanation"] = prefix + " ".join(words)
    return out


def _explain_mitigation(
    base: dict[str, Any],
    key: str,
    data: Any,
    knowledge: KnowledgeBase,
    assessment: Assessment | None,
) -> dict[str, Any]:
    entry = data.mitigations.get(key)
    if entry is None:
        raise _unknown(key, base["framework"], data.version)
    countered = [
        technique
        for framework in knowledge.frameworks
        for technique in framework.techniques
        if key in technique.mitigations
    ]
    base.update(
        kind="mitigation",
        name=entry["name"],
        url=entry.get("url", ""),
        summary=entry.get("summary", ""),
        techniques=[_technique_ref(t) for t in countered],
    )
    if key in NOT_PREVENTIVE:
        base["notes"].append(
            f"MITRE's {entry['name']} is not a preventive control: Vigie counts it against "
            "no technique."
        )
    if assessment is None:
        return base
    controls = assessment.questionnaire.controls
    implementing = [c for c in controls if key in c.mitigations]
    answered = [c for c in implementing if c.maturity is not None]
    level = max((c.maturity for c in answered), default=None)
    scale = assessment.scale
    statuses = []
    for technique in countered:
        found = _found(assessment, technique.id)
        if found is not None:
            statuses.append(found[1])
    counts = {status: sum(1 for t in statuses if t.status == status) for status in STATUSES}
    out = {
        **_common(assessment, assessment.framework(base["framework"])),
        "in_scope": True,
        "status": None if level is None else status_of(level, scale),
        "level": level,
        "controls": [
            {
                "id": c.id,
                "title": c.title,
                "maturity": c.maturity,
                "mitigations": [key],
                "direct": False,
            }
            for c in implementing
        ],
        "mitigations": [
            {
                "id": key,
                "name": entry["name"],
                "level": level,
                "controls": [c.id for c in answered],
            }
        ],
        "techniques": [
            {"id": t.technique.id, "name": t.technique.name, "status": t.status, "level": t.level}
            for t in statuses
        ],
        "step": None,
        "blocked_at": None,
    }
    name = f"{key} {entry['name']}"
    if level is None:
        unanswered = [c.id for c in implementing]
        words = [
            f"No answered control implements {name}"
            + (f" ({', '.join(unanswered[:5])} map to it without a maturity)" if unanswered else "")
            + ": it counts for nothing, and the techniques it counters rely on their other "
            "mitigations."
        ]
    else:
        listed = ", ".join(f"{c.id} at {c.maturity:g}" for c in answered[:6])
        words = [
            f"{name} is implemented by {len(answered)} answered control(s) ({listed}). A "
            f"mitigation is as strong as its most mature control, so it counts at {level:g} "
            f"of {scale} ({level / scale:.0%}): alone, it would leave a technique "
            f"{STATUS_LABELS[status_of(level, scale)].lower()}."
        ]
    if statuses:
        summary = ", ".join(
            f"{counts[s]} {STATUS_LABELS[s].lower()}" for s in STATUSES if counts[s]
        )
        words.append(
            f"It counters {len(statuses)} technique(s) of this assessment, now {summary}. "
            f"Under {_rule_words(assessment.rule)}, so each one also depends on its other "
            "mitigations."
        )
    else:
        words.append("It counters no technique of this assessment.")
    out["explanation"] = " ".join(words)
    base["assessment"] = out
    return base


def _explain_tactic(
    base: dict[str, Any],
    key: str,
    data: Any,
    knowledge: KnowledgeBase,
    assessment: Assessment | None,
) -> dict[str, Any]:
    tactic = next((t for t in data.tactics if t.id == key), None)
    if tactic is None:
        raise _unknown(key, base["framework"], data.version)
    framework = knowledge.framework(base["framework"])
    members = [t for t in framework.techniques if tactic.shortname in t.stages]
    base.update(
        kind="tactic",
        name=tactic.name,
        url=tactic.url,
        summary=data.summary(tactic.id),
        stages=[_stage_ref(tactic)],
        techniques=[_technique_ref(t) for t in members],
    )
    if assessment is None:
        return base
    result = assessment.framework(base["framework"])
    stage: StageResult | None = next(
        (s for s in result.stages if s.stage.shortname == tactic.shortname), None
    )
    out: dict[str, Any] = {
        **_common(assessment, result),
        "in_scope": bool(stage and stage.techniques),
        "status": None,
        "level": None,
        "controls": [],
        "mitigations": [],
        "techniques": [],
        "step": None,
        "explanation": "",
    }
    if stage is None or not stage.techniques:
        out["explanation"] = f"No technique of this assessment serves {tactic.name}."
        base["assessment"] = out
        return base
    step = stage.step
    out.update(
        status=stage.status,
        level=step.level if step else None,
        step=step.technique.id if step else None,
        techniques=[
            {"id": t.technique.id, "name": t.technique.name, "status": t.status, "level": t.level}
            for t in stage.techniques
        ],
    )
    counts = ", ".join(
        f"{stage.counts[s]} {STATUS_LABELS[s].lower()}" for s in STATUSES if stage.counts[s]
    )
    words = [f"{len(stage.techniques)} technique(s) serve {tactic.name}: {counts}."]
    if step is not None:
        level = "" if step.level is None else f", level {step.level:g} of {assessment.scale}"
        words.append(
            f"The easiest for an attacker is {step.technique.id} {step.technique.name}, "
            f"{STATUS_LABELS[step.status].lower()}{level}: the path takes a facilitated "
            "technique first, then one no control prevents, then the least hindered."
        )
    path = [s.stage.shortname for s in result.path]
    if result.blocked_at == tactic.shortname:
        words.append("The easiest path is blocked here: even its easiest technique is hindered.")
    elif tactic.shortname in path:
        words.append("The easiest path goes through this stage.")
    elif result.blocked_at:
        blocked = framework.stage(result.blocked_at)
        words.append(
            "The easiest path is blocked earlier, at "
            f"{blocked.name if blocked else result.blocked_at}."
        )
    out["explanation"] = " ".join(words)
    base["assessment"] = out
    return base
