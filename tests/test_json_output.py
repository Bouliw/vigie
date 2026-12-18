"""The JSON outputs, version 1: every document validates against its shipped schema, and
no field of version 1 can disappear without a test failing."""

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from vigie import schemas
from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.render import summary_dict, to_dict
from vigie.cli import main
from vigie.demo import DEMO_ASSESSMENT, DEMO_LOGS, DEMO_YEAR

jsonschema = pytest.importorskip("jsonschema")
Draft202012Validator = jsonschema.Draft202012Validator

STATUSES = ("facilitated", "unpreventable", "partial", "hindered", "uncovered", "unassessed")

# Every path of version 1. A field may be added to the formats, never removed: removing one
# from the output or from the schema's `required` lists fails test_no_field_of_version_1_*.
# "[]" walks every item of a list, "{}" every value of a map.
ASSESSMENT_PATHS = [
    "schema",
    "title",
    "source",
    "scale",
    "generated_at",
    "generated_by",
    "trace.vigie",
    "trace.attack",
    "trace.atlas",
    "trace.rule",
    "trace.inputs",
    "trace.rules",
    "trace.fingerprint",
    "statuses",
    "accuracy.sources",
    "accuracy.agreement",
    "controls.total",
    "controls.answered",
    "ratings",
    "rule",
    "ai_offense",
    "frameworks[].key",
    "frameworks[].name",
    "frameworks[].scope",
    "frameworks[].version",
    "frameworks[].exposure_index",
    *(f"frameworks[].counts.{status}" for status in STATUSES),
    "frameworks[].blocked_at",
    "frameworks[].path[].stage",
    "frameworks[].path[].technique",
    "frameworks[].path[].name",
    "frameworks[].path[].status",
    "frameworks[].path[].stage_id",
    "frameworks[].path[].stage_shortname",
    "frameworks[].path[].why.stage",
    "frameworks[].path[].why.status",
    "frameworks[].path[].why.step",
    "frameworks[].path[].why.countered",
    "frameworks[].techniques{}.status",
    "frameworks[].techniques{}.level",
    "frameworks[].techniques{}.controls",
    "frameworks[].techniques{}.observed",
    "frameworks[].techniques{}.detected",
    "frameworks[].techniques{}.name",
    "priorities[].control",
    "priorities[].title",
    "priorities[].current",
    "priorities[].target",
    "priorities[].relieved",
    "priorities[].on_path",
    "priorities[].observed",
    "priorities[].gain",
    "observed",
    "observed_open",
    "warnings",
    "unknown_ids",
    "profile.label",
    "profile.sector",
    "profile.groups",
    "detection.source",
    "detection.blind_spots",
    "comparison.baseline",
    "comparison.frameworks[].key",
    "comparison.frameworks[].exposure_index",
    *(f"comparison.frameworks[].counts.{status}" for status in STATUSES),
    "comparison.frameworks[].blocked_at",
    "comparison.frameworks[].improved",
    "comparison.frameworks[].worsened",
    "comparison.frameworks[].newly_assessed",
    "comparison.frameworks[].no_longer_assessed",
    "comparison.controls[].control",
    "comparison.controls[].before",
    "comparison.controls[].after",
    "suggested{}[].mitigation",
    "suggested{}[].confidence",
    "suggested{}[].terms",
]
TACTIC = ("id", "shortname", "name", "url")
TECHNIQUE = ("id", "name", "tactics", "url", "parent_name")
RULE = (
    "id",
    "title",
    "level",
    "kind",
    "name",
    "description",
    "status",
    "author",
    "date",
    "references",
    "tags",
    "falsepositives",
    "license",
    "path",
)
EVENT = ("timestamp", "source", "event_id", "host", "origin", "summary", "alert_titles", "level")
REFERENCE = ("id", "name", "url", "note")
OWASP_ITEM = ("id", "name", "url", "list")
REPORT_PATHS = [
    "schema",
    "generated_at",
    "min_level",
    "vigie_version",
    "attack_version",
    "attack_copyright",
    "atlas_version",
    "atlas_copyright",
    "owasp_copyright",
    "event_count",
    "first_event",
    "last_event",
    "level_counts",
    "hidden_by_level",
    *(f"tactics[].tactic.{key}" for key in TACTIC),
    "tactics[].alert_count",
    *(f"tactics[].techniques[].{key}" for key in TECHNIQUE),
    *(f"atlas_tactics[].tactic.{key}" for key in TACTIC),
    "atlas_tactics[].alert_count",
    *(f"atlas_tactics[].techniques[].{key}" for key in TECHNIQUE),
    *(f"atlas_context[].technique.{key}" for key in TECHNIQUE),
    "atlas_context[].description",
    *(f"atlas_context[].tactics[].{key}" for key in TACTIC),
    "atlas_context[].maturity",
    *(f"atlas_context[].mitigations[].{key}" for key in REFERENCE),
    *(f"atlas_context[].related[].{key}" for key in REFERENCE),
    *(f"atlas_context[].case_studies[].{key}" for key in REFERENCE),
    "atlas_context[].case_study_count",
    "atlas_context[].mitigations_from",
    "atlas_context[].case_studies_from",
    "owasp[].list.key",
    "owasp[].list.title",
    "owasp[].list.edition",
    "owasp[].list.url",
    *(f"owasp[].list.items[].{key}" for key in OWASP_ITEM),
    *(f"owasp[].items[].item.{key}" for key in OWASP_ITEM),
    "owasp[].items[].alert_count",
    *(f"owasp[].items[].rules[].{key}" for key in RULE),
    *(f"rules[].rule.{key}" for key in RULE),
    "rules[].alert_count",
    "rules[].first_seen",
    "rules[].last_seen",
    *(f"alerts[].rule.{key}" for key in RULE),
    *(f"alerts[].{fw}.techniques[].{key}" for fw in ("attack", "atlas") for key in TECHNIQUE),
    *(f"alerts[].{fw}.tactics[].{key}" for fw in ("attack", "atlas") for key in TACTIC),
    *(f"alerts[].{fw}.{key}" for fw in ("attack", "atlas") for key in ("unknown", "revoked")),
    *(f"alerts[].owasp.items[].{key}" for key in OWASP_ITEM),
    "alerts[].owasp.unknown",
    "alerts[].first_seen",
    "alerts[].last_seen",
    "alerts[].hosts",
    "alerts[].group",
    "alerts[].event_count",
    *(f"alerts[].evidence[].{key}" for key in EVENT),
    *(f"timeline[].{key}" for key in EVENT),
    "full_timeline",
    "timeline_omitted",
    "timeline_head",
    "files[].path",
    "files[].format",
    "files[].events",
    "files[].warnings",
    "skipped",
    "rule_count",
    "rule_errors",
    "watch_started",
    "refresh",
    "alert_count",
]


def _validator(name: str) -> Any:
    return Draft202012Validator(
        schemas.schema(name), format_checker=Draft202012Validator.FORMAT_CHECKER
    )


def _errors(name: str, document: Any) -> list[str]:
    return [
        f"{error.json_path}: {error.message[:200]}"
        for error in _validator(name).iter_errors(document)
    ]


def _cli_json(tmp_path: Path, name: str, *args: str) -> dict[str, Any]:
    output = tmp_path / name
    code = main(["assess", *args, "-o", str(output), "--format", "json", "--no-open", "--plain"])
    assert code == 0
    return json.loads((output / "assessment.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def documents(tmp_path_factory) -> dict[str, dict[str, Any]]:
    """The JSON of the cases the contract must cover, written by the command line."""
    tmp = tmp_path_factory.mktemp("json")
    unmapped = tmp / "controls.csv"
    unmapped.write_text(
        "id,control,maturity\n"
        "A1,MFA on every remote access,2\n"
        "A2,Les sauvegardes hors ligne sont testées,Maîtrisée\n"
        "A3,Garde-fous sur les prompts des agents IA,1\n",
        encoding="utf-8",
    )
    previous = tmp / "previous.csv"
    previous.write_text(
        "id,control,maturity\nA1,MFA on every remote access,1\n"
        "A2,Les sauvegardes hors ligne sont testées,1\n",
        encoding="utf-8",
    )
    report = tmp / "report"
    code = main(
        [
            *("analyze", str(DEMO_LOGS), "-o", str(report), "--format", "json", "--plain"),
            *("--year", str(DEMO_YEAR), "--min-level", "informational"),
        ]
    )
    assert code == 0
    return {
        "demo": _cli_json(tmp, "demo", "--demo"),
        "mapped": _cli_json(tmp, "mapped", str(unmapped), "--map"),
        "baseline": _cli_json(
            tmp, "baseline", str(DEMO_ASSESSMENT), "--baseline", str(unmapped), "--map"
        ),
        "profile": _cli_json(tmp, "profile", str(DEMO_ASSESSMENT), "--sector", "healthcare"),
        "offense": _cli_json(
            tmp, "offense", str(DEMO_ASSESSMENT), "--ai-offense", "--rule", "weakest"
        ),
        # Everything at once, so that every optional object is filled in.
        "rich": _cli_json(
            tmp,
            "rich",
            str(unmapped),
            "--map",
            "--baseline",
            str(previous),
            "--group",
            "APT29,FIN7",
            "--logs",
            str(DEMO_LOGS),
        ),
        "report": json.loads((report / "report.json").read_text(encoding="utf-8")),
    }


def test_the_schemas_are_valid_draft_2020_12():
    shipped = Path(schemas.__file__).parent
    for name in schemas.NAMES:
        data = schemas.schema(name)
        Draft202012Validator.check_schema(data)
        assert data["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        # A stable identifier: the file's own name, under a base no branch or release moves.
        assert data["$id"] == schemas.BASE_ID + schemas.FILES[name]
        assert (shipped / schemas.FILES[name]).is_file()
    assert not re.search(r"/(main|master|refs|v\d[^/]*)/", schemas.BASE_ID)


def test_the_summary_schema_is_the_assessment_s_without_the_techniques():
    # tools/build_schemas.py writes it again after assessment-1.schema.json changes.
    expected = schemas.summary_schema(schemas.schema("assessment-1"))
    assert schemas.schema("assessment-summary-1") == expected
    shipped = Path(schemas.__file__).parent / schemas.FILES["assessment-summary-1"]
    text = json.dumps(expected, indent=2, ensure_ascii=False) + "\n"
    assert shipped.read_text(encoding="utf-8") == text


def _subschemas(node: Any, where: str = "#"):
    """(path, subschema) of every property, definition, item and map value, nested."""
    if not isinstance(node, dict):
        return
    for key in ("properties", "$defs"):
        for name, child in node.get(key, {}).items():
            yield f"{where}/{key}/{name}", child
            yield from _subschemas(child, f"{where}/{key}/{name}")
    for key in ("items", "additionalProperties", "propertyNames"):
        if isinstance(node.get(key), dict):
            yield f"{where}/{key}", node[key]
            yield from _subschemas(node[key], f"{where}/{key}")
    for key in ("anyOf", "oneOf", "allOf"):  # branches: only what they nest is checked
        for index, child in enumerate(node.get(key, [])):
            yield from _subschemas(child, f"{where}/{key}/{index}")


def test_every_property_is_described():
    for name in schemas.NAMES:
        data = schemas.schema(name)
        assert data["description"]
        missing = [
            path
            for path, child in _subschemas(data)
            # A bare reference is described where it points to.
            if "description" not in child and set(child) != {"$ref"}
        ]
        assert not missing, f"{name}: no description at {missing}"


def test_objects_accept_new_fields_and_the_closed_sets_say_so():
    for name in schemas.NAMES:
        for path, child in _subschemas(schemas.schema(name)):
            if isinstance(child, dict) and child.get("properties"):
                closed = child.get("additionalProperties") is False
                # Only the counts per status are closed: statuses are a closed set.
                assert closed == path.endswith(("/counts", "$defs/counts")), path


@pytest.mark.parametrize("case", ["demo", "mapped", "baseline", "profile", "offense", "rich"])
def test_assessments_validate(documents, case):
    document = documents[case]
    assert next(iter(document)) == "schema" and document["schema"] == "vigie-assessment/1"
    assert _errors("assessment-1", document) == []


def test_the_cases_cover_what_they_are_for(documents):
    assert documents["demo"]["observed"]
    assert documents["mapped"]["suggested"]["A2"][0]["mitigation"] == "M1053"
    assert documents["baseline"]["comparison"]["frameworks"]
    assert documents["profile"]["profile"]["sector"] == "healthcare"
    assert documents["offense"]["ai_offense"] and documents["offense"]["rule"] == "weakest"


def test_the_log_report_validates(documents):
    report = documents["report"]
    assert next(iter(report)) == "schema" and report["schema"] == "vigie-report/1"
    assert report["alerts"] and report["atlas_context"] and report["owasp"]
    assert _errors("report-1", report) == []


def test_the_fixture_reports_validate(tmp_path):
    fixtures = Path(__file__).parent / "fixtures"
    output = tmp_path / "report"
    main(["analyze", str(fixtures), "-o", str(output), "--format", "json", "--plain"])
    assert _errors("report-1", json.loads((output / "report.json").read_text("utf-8"))) == []


def test_the_summary_is_the_assessment_without_its_techniques(documents):
    result = assess(q.load(DEMO_ASSESSMENT))
    summary, full = summary_dict(result), to_dict(result)
    assert summary["schema"] == "vigie-assessment-summary/1"
    assert all("techniques" not in framework for framework in summary["frameworks"])
    assert _errors("assessment-summary-1", summary) == []
    assert _errors("assessment-1", summary)  # not a full document
    for framework in full["frameworks"]:
        del framework["techniques"]
        for step in framework["path"]:
            del step["why"]
    assert {**full, "schema": summary["schema"]} == summary


def test_a_later_1x_document_with_more_fields_still_validates(documents):
    document = json.loads(json.dumps(documents["rich"]))
    document["new_field"] = {"anything": 1}
    document["frameworks"][0]["new_field"] = []
    next(iter(document["frameworks"][0]["techniques"].values()))["new_field"] = "x"
    assert _errors("assessment-1", document) == []
    document["frameworks"][0]["counts"]["new_status"] = 1  # but not a new status
    assert _errors("assessment-1", document)


def _schema_at(schema: dict[str, Any], node: dict[str, Any], path: str) -> list[str]:
    """Walk ``path`` in the schema: each key must be required where it is."""
    problems = []
    for part in path.replace("[]", ".[]").replace("{}", ".{}").split("."):
        while "$ref" in node:
            node = schema["$defs"][node["$ref"].rsplit("/", 1)[1]]
        if part == "[]":
            node = node["items"]
        elif part == "{}":
            node = node["additionalProperties"]
        else:
            if part not in node.get("required", ()):
                problems.append(f"{path}: {part} is not required")
            node = node["properties"][part]
    return problems


def _values(document: Any, path: str) -> list[Any]:
    """The values at ``path``; fails when a key is missing, or when every list or map on the
    way is empty (the document would not show that the field is there)."""
    found = [document]
    for part in path.replace("[]", ".[]").replace("{}", ".{}").split("."):
        step = []
        for value in found:
            if part == "[]":
                step.extend(value)
            elif part == "{}":
                step.extend(value.values())
            else:
                assert value is not None, f"{path}: null before {part}"
                assert part in value, f"{path}: {part} is missing"
                step.append(value[part])
        assert step, f"{path}: nothing at {part}, the test case does not cover it"
        found = step
    return found


def test_no_field_of_version_1_is_removed_from_the_assessment(documents):
    schema = schemas.schema("assessment-1")
    problems = [p for path in ASSESSMENT_PATHS for p in _schema_at(schema, schema, path)]
    assert problems == []
    for path in ASSESSMENT_PATHS:
        _values(documents["rich"], path)


def test_no_field_of_version_1_is_removed_from_the_report(documents):
    schema = schemas.schema("report-1")
    problems = [p for path in REPORT_PATHS for p in _schema_at(schema, schema, path)]
    assert problems == []
    for path in REPORT_PATHS:
        _values(documents["report"], path)


def test_the_documented_example_is_valid():
    text = (Path(__file__).parents[1] / "docs" / "json-output.md").read_text(encoding="utf-8")
    block = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    example = json.loads(block)
    assert example["schema"] == "vigie-assessment/1"
    assert _errors("assessment-1", example) == []


def test_schemas_are_shipped_as_package_data():
    pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert '"vigie.schemas" = ["*.schema.json"]' in pyproject
    shipped = Path(schemas.__file__).parent
    assert {path.name for path in shipped.glob("*.schema.json")} == set(schemas.FILES.values())


def test_vigie_mcp_without_the_extra_says_how_to_install_it(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "mcp", None)
    monkeypatch.setitem(sys.modules, "mcp.server", None)
    assert main(["mcp"]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and 'pip install "mcp>=2.3,<3"' in err
