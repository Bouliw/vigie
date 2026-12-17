"""The JSON Schemas of Vigie's JSON outputs, version 1 (draft 2020-12).

Two formats are a stable contract, documented in ``docs/json-output.md``:

* ``vigie-assessment/1``: ``vigie assess --format json`` (``assessment-1.schema.json``);
* ``vigie-report/1``: ``vigie analyze --format json`` (``report-1.schema.json``).

Each document names its format in its top-level ``schema`` field, ``<format>/<major
version>``. Within a version fields are only added, never removed, renamed or retyped:
objects with fixed keys accept other keys, so a document written by a later 1.x Vigie
still validates against the schema a consumer pinned. ``vigie-assessment-summary/1`` is
the assessment without the per-technique map of each framework, which the MCP server
returns by default: ``assessment-summary-1.schema.json`` is derived from the
assessment's (``summary_schema``), and ``tools/build_schemas.py`` writes it again
after the assessment's changes.

Each schema's ``$id`` is ``BASE_ID`` followed by its file name: an identifier that
names the format's major version, not a branch or a release.
"""

from __future__ import annotations

import copy
import json
from functools import cache
from importlib import resources
from typing import Any

ASSESSMENT_FORMAT = "vigie-assessment/1"
ASSESSMENT_SUMMARY_FORMAT = "vigie-assessment-summary/1"
REPORT_FORMAT = "vigie-report/1"

# The schema of each format, by the name the MCP server serves it under.
FILES = {
    "assessment-1": "assessment-1.schema.json",
    "assessment-summary-1": "assessment-summary-1.schema.json",
    "report-1": "report-1.schema.json",
}
NAMES = ("assessment-1", "assessment-summary-1", "report-1")
BASE_ID = "https://bouliw.github.io/vigie/schemas/"


@cache
def _load(name: str) -> dict[str, Any]:
    if name not in FILES:
        raise KeyError(name)
    path = resources.files("vigie.schemas").joinpath(FILES[name])
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def schema(name: str) -> dict[str, Any]:
    """The JSON Schema ``name`` (one of ``NAMES``), as a new dict the caller may change."""
    return copy.deepcopy(_load(name))


def summary_schema(full: dict[str, Any]) -> dict[str, Any]:
    """The schema of the summary: the assessment's, without ``frameworks[].techniques`` and
    ``frameworks[].path[].why``."""
    data = copy.deepcopy(full)
    data["$id"] = BASE_ID + FILES["assessment-summary-1"]
    data["title"] = "Vigie assessment summary, version 1"
    data["description"] = (
        "The summary of a Vigie assessment: the vigie-assessment/1 document without the "
        "per-technique map of each framework (frameworks[].techniques) and without the "
        "explanation of each step of its path (frameworks[].path[].why). Returned by the "
        "assess tool of `vigie mcp` unless the full document is asked for. Derived from "
        "assessment-1.schema.json: every other field, and every rule on it, is the same."
    )
    data["properties"]["schema"] = {
        "const": ASSESSMENT_SUMMARY_FORMAT,
        "description": "The format of this document and its major version: always "
        f"{ASSESSMENT_SUMMARY_FORMAT} for a summary of version 1.",
    }
    framework = data["$defs"]["framework"]
    framework["required"] = [key for key in framework["required"] if key != "techniques"]
    step = data["$defs"]["step"]
    step["required"] = [key for key in step["required"] if key != "why"]
    del step["properties"]["why"]
    del framework["properties"]["techniques"]
    return data
