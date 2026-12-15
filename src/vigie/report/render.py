"""Render a report model as Markdown, self-contained HTML, or JSON.

Log content is attacker-controlled (user names, command lines, task XML), so
every value coming from an event is escaped: HTML with Jinja2's autoescaping,
Markdown with :func:`md`, which neutralizes table and formatting characters.
Every value printed by the HTML and Markdown templates also goes through
:func:`vigie.safeio.visible`: control characters, and characters that hide or
reorder text (a right-to-left override in a command line, zero-width
characters), are shown as ``\x1b`` or ``<U+202E>`` instead of acting.

The HTML report is one file that works offline: its styles and script are
inlined, and it stays readable with JavaScript disabled (everything expanded,
no toolbar). :func:`html_view` adds what only the page needs (stable alert
anchors, technique descriptions, coverage strips) without touching the report
model, so the JSON output does not change.

The HTML page is written in English or in French and switches language in the
browser (:mod:`vigie.i18n`); the Markdown and JSON outputs stay in English.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from vigie.atlas import default_atlas_data
from vigie.attack import AttackMapping, default_attack_data
from vigie.i18n import Texts, format_number, lookup
from vigie.i18n.sources import related_fr
from vigie.models import LEVELS, RuleMeta
from vigie.packs import Pack, template_values
from vigie.report.builder import AlertView, Report
from vigie.rules import RULES_DIR
from vigie.safeio import visible

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#])")


def md(value: Any) -> str:
    """Escape a value for a single Markdown line or table cell, every character visible."""
    text = visible(" ".join(str(value).split()), one_line=True)
    return _MD_SPECIAL.sub(r"\\\1", text)


def _shown(value: Any) -> Any:
    """What a template prints: text with every character visible (see the module).

    Markup is left alone: it is the output of a macro or of ``tojson``, built from
    values that went through here already or from Vigie's own data.
    """
    if isinstance(value, str) and not isinstance(value, Markup):
        return visible(value)
    return value


def timestamp(value: datetime | None) -> str:
    """UTC time as ``2024-03-10 09:05:42Z`` (microseconds dropped for readability)."""
    if value is None:
        return "-"
    return value.strftime("%Y-%m-%d %H:%M:%SZ")


def number(value: int) -> str:
    """``1429`` as ``1,429``."""
    return f"{value:,}"


def duration_parts(first: datetime | None, last: datetime | None) -> tuple[str, int] | None:
    """How long the logs cover, as a unit and a count: ``("day", 3)``, ``("year", 6)``."""
    if first is None or last is None:
        return None
    seconds = int((last - first).total_seconds())
    units = (("year", 365 * 86400), ("month", 30 * 86400), ("day", 86400), ("hour", 3600))
    for name, size in units:
        if seconds >= size:
            return name, round(seconds / size)
    if seconds >= 60:
        return "minute", round(seconds / 60)
    return "second", seconds


def duration(first: datetime | None, last: datetime | None) -> str:
    """How long the logs cover, roughly: ``3 days``, ``about 6 years``."""
    parts = duration_parts(first, last)
    if parts is None:
        return ""
    name, count = parts
    text = f"{count} {name}{'s' if count != 1 else ''}"
    return f"about {text}" if name in ("year", "month") else text


def _environment(autoescape: bool, lang: str = "en") -> Environment:
    env = Environment(
        loader=PackageLoader("vigie.report", "templates"),
        # Explicit: select_autoescape() goes by file extension, and ".html.j2" is not ".html".
        autoescape=autoescape,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        finalize=_shown,
    )
    env.filters["md"] = md
    env.filters["ts"] = timestamp
    env.filters["num"] = number if lang == "en" else lambda value: format_number(value, lang)
    env.filters["duration"] = duration
    env.globals["duration_parts"] = duration_parts
    env.globals["LEVELS"] = LEVELS
    env.globals["rule_path"] = rule_path
    env.globals["safe_url"] = safe_url
    return env


def render_markdown(report: Report) -> str:
    return _environment(autoescape=False).get_template("report.md.j2").render(report=report)


def render_html(report: Report, *, lang: str = "en", pack: Pack | None = None) -> str:
    """The interactive report, written in ``lang`` ("en" or "fr"); it switches in the page.
    ``pack`` dresses it in an organization's colors, font and logo."""
    texts = Texts(lang, ("common", "glossary", "report"))
    view = html_view(report)
    # The popovers show these names and summaries: embed their French for the page's script.
    for technique in view["data"]["techniques"].values():
        texts.use_source(technique["id"], "name")
        texts.use_source(technique["id"], "summary")
        if technique["parent"]:
            texts.use_source(technique["parent"], "name")
        for tactic_id, _ in technique["tactics"]:
            texts.use_source(tactic_id, "name")
    for tactic in view["data"]["tactics"].values():
        texts.use_source(tactic["id"], "name")
        texts.use_source(tactic["id"], "summary")
    attack, atlas = default_attack_data(), default_atlas_data()
    template = _environment(autoescape=True, lang=texts.lang).get_template("report.html.j2")
    return template.render(
        report=report,
        view=view,
        tr=_late_texts(texts),
        has_text=_has_text,
        technique=lambda object_id: atlas.technique(object_id) or attack.technique(object_id),
        related_fr=related_fr,
        **template_values(pack),
        **texts.globals(),
    )


def _has_text(key: str) -> bool:
    """Whether the catalog names ``key`` (a Sigma status or an ATLAS label it may not know)."""
    try:
        lookup(key)
    except KeyError:
        return False
    return True


def _late_texts(texts: Texts) -> Callable[..., Markup]:
    """``tr()`` for the template: a text whose arguments are texts of the catalog too.

    ``tr("report.verdict.all", n=3, level="@common.level.high")`` writes "3 alerts to review,
    all rated high"; an argument ``["report.count.events", {"n": 9}]`` is a text with its own
    arguments. The page's script writes it again in the other language (``data-rt``).
    """

    def resolve(value: Any) -> Any:
        if isinstance(value, str) and value.startswith("@"):
            return texts.tx(value[1:])
        if isinstance(value, (list, tuple)) and len(value) == 2 and isinstance(value[1], Mapping):
            return texts.tx(value[0], **value[1])
        return value

    def tr(key: str, **args: Any) -> Markup:
        body = texts.tx(key, **{name: resolve(value) for name, value in args.items()})
        inner = Markup(body) if key.endswith("_html") else escape(body)
        spec = json.dumps([key, args], ensure_ascii=False, separators=(",", ":"))
        return Markup(f'<span data-rt="{escape(spec)}">') + inner + Markup("</span>")

    return tr


def html_view(report: Report) -> dict[str, Any]:
    """What the HTML page needs on top of the report model."""
    attack, atlas = default_attack_data(), default_atlas_data()
    frameworks = [
        ("attack", "MITRE ATT&CK", attack, report.tactics, lambda a: a.attack),
        ("atlas", "MITRE ATLAS", atlas, report.atlas_tactics, lambda a: a.atlas),
    ]
    techniques: dict[str, dict[str, Any]] = {}
    tactics: dict[str, dict[str, Any]] = {}
    strips = []
    for key, label, data, seen, pick in frameworks:
        for alert in report.alerts:
            mapping: AttackMapping = pick(alert)
            for technique in mapping.techniques:
                techniques.setdefault(
                    technique.id,
                    {
                        "id": technique.id,
                        "name": technique.display_name,
                        # Its own name and its parent's, for the French of each part.
                        "own": technique.name,
                        "parent": technique.id.rsplit(".", 1)[0] if technique.parent_name else "",
                        "parent_name": technique.parent_name or "",
                        "summary": data.summary(technique.id),
                        "tactics": [
                            [t.id, t.name] for t in data.tactics if t.shortname in technique.tactics
                        ],
                        "url": technique.url,
                        "source": label,
                        "fw": key,
                    },
                )
        show = bool(seen) if key == "atlas" else bool(seen) or not report.atlas_tactics
        if not show:
            continue
        counts = {view.tactic.id: view.alert_count for view in seen}
        peak = max(counts.values(), default=0)
        first_seen: dict[str, datetime] = {}
        for alert in report.alerts:
            for tactic in pick(alert).tactics:
                if tactic.id not in first_seen or alert.first_seen < first_seen[tactic.id]:
                    first_seen[tactic.id] = alert.first_seen
        cells = []
        for tactic in data.tactics:
            count = counts.get(tactic.id, 0)
            tactics[tactic.id] = {
                "id": tactic.id,
                "name": tactic.name,
                "summary": data.summary(tactic.id),
                "url": tactic.url,
                "source": label,
                "fw": key,
                "count": count,
            }
            cells.append(
                {
                    "tactic": tactic,
                    "count": count,
                    "heat": _heat(count, peak),
                    "first_seen": first_seen.get(tactic.id),
                }
            )
        reached = [cell for cell in cells if cell["count"]]
        strips.append(
            {
                "key": key,
                "label": label,
                "cells": cells,
                "reached": reached,
                "furthest": reached[-1]["tactic"] if reached else None,
                # The stages in the order the attack reached them, for "how it unfolded".
                "story": sorted(
                    (cell for cell in reached if cell["first_seen"]),
                    key=lambda cell: cell["first_seen"],
                ),
            }
        )

    cards = [
        {
            "anchor": anchor,
            "techniques": " ".join(
                t.id for t in (*alert.attack.techniques, *alert.atlas.techniques)
            ),
            "tactics": " ".join(t.id for t in (*alert.attack.tactics, *alert.atlas.tactics)),
            "frameworks": " ".join(
                name
                for name, mapping in (("attack", alert.attack), ("atlas", alert.atlas))
                if mapping.techniques or mapping.tactics
            ),
        }
        for anchor, alert in zip(alert_anchors(report.alerts), report.alerts, strict=True)
    ]
    return {
        "cards": cards,
        "strips": strips,
        "summary": lambda object_id: attack.summary(object_id) or atlas.summary(object_id),
        "context": {context.technique.id: context for context in report.atlas_context},
        # Type, date and summary of the case studies the ATLAS context shows.
        "studies": {
            study.id: atlas.case_studies.get(study.id, {})
            for context in report.atlas_context
            for study in context.case_studies
        },
        # The rule behind each title of the timeline, for its French title.
        "rule_ids": {summary.rule.title: summary.rule.id for summary in report.rules},
        "correlations": any(summary.rule.kind == "correlation" for summary in report.rules),
        "data": {"techniques": techniques, "tactics": tactics},
        "both": bool(report.tactics) and bool(report.atlas_tactics),
    }


def _heat(count: int, peak: int) -> int:
    """0 (nothing) to 4 (the busiest tactic), for the coverage strip."""
    if not count or not peak:
        return 0
    return max(1, min(4, round(4 * count / peak)))


def alert_anchors(alerts: list[AlertView]) -> list[str]:
    """An id per alert that stays the same when ``vigie watch`` rewrites the page."""
    anchors, seen = [], set()
    for alert in alerts:
        key = "|".join(
            [
                alert.rule.id,
                alert.first_seen.isoformat(),
                json.dumps(alert.group, sort_keys=True),
                alert.evidence[0].origin if alert.evidence else "",
            ]
        )
        digest = hashlib.sha1(key.encode("utf-8", "backslashreplace"), usedforsecurity=False)
        anchor = "a-" + digest.hexdigest()[:12]
        unique, n = anchor, 2
        while unique in seen:
            unique, n = f"{anchor}-{n}", n + 1
        seen.add(unique)
        anchors.append(unique)
    return anchors


def agent_facts(report: Report) -> dict[str, dict[str, Any]]:
    """What the agent mode is told about each alert that maps to ATLAS, by alert anchor.

    The app keeps it next to the report it serves, so a question asked from the page
    names an alert and never carries the events itself.
    """
    return {
        anchor: {
            "title": alert.rule.title,
            "level": alert.rule.level,
            "description": alert.rule.description,
            "techniques": [t.id for t in alert.atlas.techniques],
            "events": [event.summary for event in alert.evidence],
        }
        for anchor, alert in zip(alert_anchors(report.alerts), report.alerts, strict=True)
        if alert.atlas.techniques
    }


def safe_url(value: str) -> str | None:
    """A rule reference as a link only when it is a web address (no ``javascript:``)."""
    return value if re.match(r"^https?://[^\s\"'<>]+$", value) else None


def render_json(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, ensure_ascii=False) + "\n"


def to_dict(report: Report) -> dict[str, Any]:
    """A plain, JSON-ready view of the report (datetimes as ISO 8601 UTC strings)."""
    data = _plain(report)
    data["alert_count"] = report.alert_count
    return data


@functools.lru_cache(maxsize=4096)
def rule_path(path: str) -> str:
    """Where a rule comes from, without the absolute path of the install or home folder.

    Shipped rules become ``vigie/rules/<folder>/<file>``, other rules their file name.
    Cached: thousands of alerts share a few dozen rules, and resolving a path costs
    several system calls.
    """
    if not path:
        return ""
    try:
        return "vigie/rules/" + Path(path).resolve().relative_to(RULES_DIR.resolve()).as_posix()
    except ValueError:
        return Path(path).name


def _plain(value: Any) -> Any:
    if isinstance(value, RuleMeta):
        return {**_fields(value), "path": rule_path(value.path)}
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _fields(value)
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _fields(value: Any) -> dict[str, Any]:
    return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
