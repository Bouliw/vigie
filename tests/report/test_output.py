"""The report files: written as they are rendered, with the same text as the renderers."""

import dataclasses
import io
import json

import pytest

from vigie.analysis import analyze
from vigie.report.builder import AlertView, EventView, build_report
from vigie.report.render import (
    render_html,
    render_json,
    render_markdown,
    to_dict,
    write_html,
    write_json,
    write_markdown,
)

from .conftest import FIXTURES, GENERATED_AT


@pytest.mark.parametrize(("limit", "cards"), [(5000, 25), (7, 2), (7, None)])
def test_writers_match_the_renderers(brute_forces, limit, cards):
    report = build_report(
        brute_forces,
        generated_at=GENERATED_AT,
        full_timeline=True,
        timeline_limit=limit,
        cards_per_rule=cards,
    )
    for render, write in (
        (render_html, write_html),
        (render_markdown, write_markdown),
        (render_json, write_json),
    ):
        out = io.StringIO()
        write(report, out)
        assert out.getvalue() == render(report)
    # The HTML page in French, as the app and vigie analyze --lang fr write it.
    out = io.StringIO()
    write_html(report, out, lang="fr")
    assert out.getvalue() == render_html(report, lang="fr")
    assert 'lang="fr"' in out.getvalue()


def test_json_text_is_what_json_dumps_gives(analysis_of, atlas_rule):
    """The JSON is written one alert at a time, with the text of one json.dumps call."""
    for analysis in (
        analysis_of("authlog/auth.log", "evtx/DE_1102_security_log_cleared.evtx"),
        analyze(FIXTURES / "agentlog", year=2024),
        analyze(FIXTURES / "authlog" / "auth.log", rules=[atlas_rule], year=2024),
    ):
        report = build_report(analysis, generated_at=GENERATED_AT, full_timeline=True)
        expected = json.dumps(to_dict(report), indent=2, ensure_ascii=False) + "\n"
        assert render_json(report) == expected


def test_empty_report_json(analysis_of):
    report = build_report(analysis_of(), generated_at=GENERATED_AT)
    data = json.loads(render_json(report))
    assert data["alerts"] == [] and data["timeline"] == [] and data["alert_count"] == 0


def test_fast_json_conversion_covers_every_field(brute_forces):
    """AlertView and EventView are converted field by field: no field may be left out."""
    data = json.loads(render_json(build_report(brute_forces, generated_at=GENERATED_AT)))
    alert, event = data["alerts"][0], data["alerts"][0]["evidence"][0]
    assert list(alert) == [f.name for f in dataclasses.fields(AlertView)]
    assert list(event) == [f.name for f in dataclasses.fields(EventView)]
