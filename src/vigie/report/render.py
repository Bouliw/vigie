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
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, TextIO

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from vigie.atlas import default_atlas_data
from vigie.attack import AttackMapping, default_attack_data
from vigie.i18n import Texts, format_number, lookup
from vigie.i18n.sources import related_fr
from vigie.models import LEVELS, RuleMeta
from vigie.owasp import OwaspMapping
from vigie.packs import Pack, template_values, texts_of
from vigie.report.builder import (
    ROWS_PER_RULE,
    SOURCES_PER_RULE,
    AlertCard,
    AlertView,
    CardKey,
    EventView,
    GroupedRule,
    Report,
)
from vigie.rules import RULES_DIR
from vigie.safeio import visible
from vigie.schemas import REPORT_FORMAT

# "&" too: a Markdown viewer reads "&ZeroWidthSpace;" as the invisible character it names.
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#&])")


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
    env.globals["sources_per_rule"] = SOURCES_PER_RULE
    env.globals["rows_per_rule"] = ROWS_PER_RULE
    return env


def render_markdown(report: Report) -> str:
    return "".join(_markdown_chunks(report))


def render_html(report: Report, *, lang: str = "en", pack: Pack | None = None) -> str:
    """The interactive report, written in ``lang`` ("en" or "fr"); it switches in the page.
    ``pack`` dresses it in an organization's colors, font and logo."""
    return "".join(_html_chunks(report, lang=lang, pack=pack))


def write_markdown(report: Report, out: TextIO) -> None:
    """Write the Markdown report to ``out`` as it is rendered, without holding it all."""
    _write_chunks(_markdown_chunks(report), out)


def write_html(report: Report, out: TextIO, *, lang: str = "en", pack: Pack | None = None) -> None:
    """Write the HTML report to ``out`` as it is rendered, without holding it all
    (the text of :func:`render_html`)."""
    _write_chunks(_html_chunks(report, lang=lang, pack=pack), out)


def _markdown_chunks(report: Report) -> Iterator[str]:
    return _environment(autoescape=False).get_template("report.md.j2").generate(report=report)


def _html_chunks(report: Report, *, lang: str, pack: Pack | None) -> Iterator[str]:
    texts = Texts(lang, ("common", "glossary", "report"), **texts_of(pack))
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
    return template.generate(
        report=report,
        view=view,
        tr=_late_texts(texts),
        has_text=_has_text,
        technique=lambda object_id: atlas.technique(object_id) or attack.technique(object_id),
        related_fr=related_fr,
        **template_values(pack),
        **texts.globals(),
    )


def _write_chunks(chunks: Iterable[str], out: TextIO, size: int = 1 << 16) -> None:
    # Templates yield many small strings: write them in batches.
    batch: list[str] = []
    for chunk in chunks:
        batch.append(chunk)
        if len(batch) >= size:
            out.write("".join(batch))
            batch.clear()
    out.write("".join(batch))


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
    # Alerts per technique, for its popover: every alert, as the tactics count them, not
    # only those of the cards shown (a source without a card has alerts too).
    first_cards: dict[str, AlertCard] = {}
    for card in report.cards:
        first_cards.setdefault(card.rule.id, card)
    technique_counts: Counter[str] = Counter()
    for summary in report.rules:
        if (first := first_cards.get(summary.rule.id)) is not None:
            for technique in (*first.attack.techniques, *first.atlas.techniques):
                technique_counts[technique.id] += summary.alert_count
    for key, label, data, seen, pick in frameworks:
        # Every rule that fired has a card, and its techniques are those of the rule.
        for card in report.cards:
            mapping: AttackMapping = pick(card)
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
                        "count": technique_counts[technique.id],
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

    grouped = {group.rule.id for group in report.grouped_rules}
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
            # An id per line of a card that lists its alerts, which stays the same when
            # vigie watch rewrites the page, and that of the card's first alert: the
            # line it gets when its card lists its alerts.
            "row_ids": line_ids(list(alert.rows)),
            "line": line_ids([alert.alert])[0],
            # What its alerts share, which a line of the card does not repeat: the search
            # box finds a line by it too.
            "key": " ".join(f"{name} = {value}" for name, value in alert.key),
            # For a card of a grouped rule, the id of its source's row in the rule's list
            # of sources: a live page tells by its count whether its lines can be new.
            "source": source_id(alert.rule.id, alert.key) if alert.rule.id in grouped else "",
        }
        for anchor, alert in zip(card_anchors(report.cards), report.cards, strict=True)
    ]
    # The card that lists every source of a grouped rule goes before the rule's first card.
    links = {card.number: view["anchor"] for card, view in zip(report.cards, cards, strict=True)}
    first = {card.number: view for card, view in zip(report.cards, cards, strict=True)}
    sources = {}
    for group in report.grouped_rules:
        row_ids = source_row_ids(group)
        # The lines of the alerts of the sources without a card, source by source.
        lined = [
            (source, row_id)
            for source, row_id in zip(group.sources, row_ids, strict=True)
            if source.lined
        ]
        ids = iter(line_ids([alert for source, _ in lined for alert in source.rows]))
        sources[group.first_card] = {
            **first[group.first_card],
            "group": group,
            "anchor": source_anchor(group),
            "links": links,
            "row_ids": row_ids,
            "lines": [
                {"source": source, "id": row_id, "line_ids": [next(ids) for _ in source.rows]}
                for source, row_id in lined
            ],
        }
    return {
        "cards": cards,
        "sources": sources,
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


def card_anchors(cards: list[AlertCard]) -> list[str]:
    """The anchor of each card: that of its (first) alert."""
    return alert_anchors([card.alert for card in cards])


def source_anchor(group: GroupedRule) -> str:
    """The anchor of the card that lists the sources of a grouped rule: one per rule."""
    return "s-" + _digest(group.rule.id, 12)


def _digest(text: str, size: int) -> str:
    """The first ``size`` hex digits of the SHA-1 of ``text``: an id, no security use."""
    digest = hashlib.sha1(text.encode("utf-8", "backslashreplace"), usedforsecurity=False)
    return digest.hexdigest()[:size]


def _unique(bases: Iterable[str]) -> list[str]:
    """``bases`` made unique: the second ``x`` becomes ``x-2``, the third ``x-3``...

    A counter per base keeps it linear, however many alerts share one (whoever writes
    the logs chooses what an id is made of). A base is a prefix and bare hex digits, so a
    suffixed id never equals another base."""
    counts: Counter[str] = Counter()
    unique = []
    for base in bases:
        n = counts[base]
        counts[base] += 1
        unique.append(f"{base}-{n + 1}" if n else base)
    return unique


def source_row_ids(group: GroupedRule) -> list[str]:
    """An id per row of the list of a grouped rule's sources, which stays the same when
    ``vigie watch`` rewrites the page, so a row that appears can be marked as new. Long
    enough (80 bits) that whoever writes the logs cannot make a new source take the id
    of one already on the page."""
    return [source_id(group.rule.id, source.key) for source in group.sources]


def source_id(rule_id: str, key: CardKey) -> str:
    """The id of the source of ``key`` of a grouped rule (see :func:`source_row_ids`)."""
    return _digest(json.dumps([rule_id, key], ensure_ascii=False), 20)


def alert_anchors(alerts: list[AlertView]) -> list[str]:
    """An id per alert that stays the same when ``vigie watch`` rewrites the page: the
    anchor of its card."""
    return _unique(
        "a-"
        + _digest(
            "|".join(
                [
                    alert.rule.id,
                    alert.first_seen.isoformat(),
                    json.dumps(alert.group, sort_keys=True),
                    alert.evidence[0].origin if alert.evidence else "",
                ]
            ),
            12,
        )
        for alert in alerts
    )


def line_ids(alerts: list[AlertView]) -> list[str]:
    """An id per line of a list of alerts (one per alert), which stays the same when
    ``vigie watch`` rewrites the page, so a line that appears can be marked as new.

    It covers what the line shows (its time, hosts, place in the logs and event), and is
    long enough (80 bits) that whoever writes the logs cannot make a new alert take the
    id of one already on the page; a card's anchor stays as it was."""
    return _unique(
        "l-"
        + _digest(
            json.dumps(
                [
                    alert.rule.id,
                    alert.first_seen.isoformat(),
                    alert.group,
                    alert.hosts,
                    alert.evidence[0].origin if alert.evidence else "",
                    alert.evidence[0].summary if alert.evidence else "",
                ],
                ensure_ascii=False,
                sort_keys=True,
            ),
            20,
        )
        for alert in alerts
    )


def agent_facts(report: Report) -> dict[str, dict[str, Any]]:
    """What the agent mode is told about each card that maps to ATLAS, by card anchor.

    The app keeps it next to the report it serves, so a question asked from the page
    names a card and never carries the events itself. A card of several alerts gives
    the evidence of the alerts it shows.
    """
    return {
        anchor: {
            "title": card.rule.title,
            "level": card.rule.level,
            "description": card.rule.description,
            "techniques": [t.id for t in card.atlas.techniques],
            "events": [
                event.summary
                for alert in (card.examples or (card.alert,))
                for event in alert.evidence
            ],
        }
        for anchor, card in zip(card_anchors(report.cards), report.cards, strict=True)
        if card.atlas.techniques
    }


def safe_url(value: str) -> str | None:
    """A rule reference as a link only when it is a web address (no ``javascript:``)."""
    return value if re.match(r"^https?://[^\s\"'<>]+$", value) else None


# Report fields only the HTML and Markdown reports use: the JSON output lists every alert.
JSON_EXCLUDED = frozenset({"cards", "cards_per_rule", "grouped_rules", "elsewhere"})
# Lists written one item at a time, so a large report is never held as one string.
_STREAMED = frozenset({"alerts", "timeline"})


def render_json(report: Report) -> str:
    return "".join(_json_chunks(report))


def write_json(report: Report, out: TextIO) -> None:
    """Write the JSON report to ``out`` piece by piece: the text of :func:`render_json`."""
    for chunk in _json_chunks(report):
        out.write(chunk)


def _json_fields(report: Report) -> Iterator[tuple[str, Any]]:
    """The fields of the JSON report, in order. Version 1 of the format, documented in
    docs/json-output.md: within version 1 fields are only added, and
    ``src/vigie/schemas/report-1.schema.json`` validates every report."""
    yield "schema", REPORT_FORMAT
    for f in dataclasses.fields(report):
        if f.name not in JSON_EXCLUDED:
            yield f.name, getattr(report, f.name)
    yield "alert_count", report.alert_count


def _json_chunks(report: Report) -> Iterator[str]:
    """The report as ``json.dumps(..., indent=2)`` of its plain form (datetimes as ISO 8601
    UTC strings) would give it, produced one top-level item at a time.

    Each piece goes through the fast one-shot encoder, re-indented for its depth: JSON
    text has no raw line break inside a string, so shifting every line is safe.
    """
    plain = _Plain()
    yield "{"
    for index, (name, value) in enumerate(_json_fields(report)):
        yield ("," if index else "") + "\n  " + _dumps(name) + ": "
        if name in _STREAMED and value:
            yield "["
            for position, item in enumerate(value):
                text = _dumps(plain.convert(item)).replace("\n", "\n    ")
                yield ("," if position else "") + "\n    " + text
            yield "\n  ]"
        else:
            yield _dumps(plain.convert(value)).replace("\n", "\n  ")
    yield "\n}\n"


def _dumps(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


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


class _Plain:
    """Turns report values into JSON-ready ones: dataclasses into dicts, datetimes into text.

    Alerts and events, the bulk of a large report, are converted field by field; a
    rule and its framework mappings are shared by every alert of the rule, so each
    is converted once.
    """

    _SHARED = (RuleMeta, AttackMapping, OwaspMapping)
    _names: ClassVar[dict[type, tuple[str, ...]]] = {}

    def __init__(self) -> None:
        self._shared: dict[int, Any] = {}

    def convert(self, value: Any) -> Any:
        if value is None or isinstance(value, (str, int, float)):
            return value
        if isinstance(value, datetime):
            return _iso(value)
        if isinstance(value, EventView):
            return self._event(value)
        if isinstance(value, AlertView):
            return self._alert(value)
        if isinstance(value, self._SHARED):
            found = self._shared.get(id(value))
            if found is None:
                found = self._shared[id(value)] = self._dataclass(value)
                if isinstance(value, RuleMeta):
                    found["path"] = rule_path(value.path)
            return found
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return self._dataclass(value)
        if isinstance(value, dict):
            return {str(key): self.convert(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.convert(item) for item in value]
        return value

    def _dataclass(self, value: Any) -> dict[str, Any]:
        names = self._names.get(type(value))
        if names is None:
            names = self._names[type(value)] = tuple(f.name for f in dataclasses.fields(value))
        return {name: self.convert(getattr(value, name)) for name in names}

    def _event(self, event: EventView) -> dict[str, Any]:
        # The fields of EventView, in order (a test checks they stay in step).
        return {
            "timestamp": _iso(event.timestamp),
            "source": event.source,
            "event_id": event.event_id,
            "host": event.host,
            "origin": event.origin,
            "summary": event.summary,
            "alert_titles": list(event.alert_titles),
            "level": event.level,
        }

    def _alert(self, alert: AlertView) -> dict[str, Any]:
        # The fields of AlertView, in order (a test checks they stay in step).
        return {
            "rule": self.convert(alert.rule),
            "attack": self.convert(alert.attack),
            "atlas": self.convert(alert.atlas),
            "owasp": self.convert(alert.owasp),
            "first_seen": _iso(alert.first_seen),
            "last_seen": _iso(alert.last_seen),
            "hosts": list(alert.hosts),
            "group": {str(key): self.convert(item) for key, item in alert.group.items()},
            "event_count": alert.event_count,
            "evidence": [self._event(event) for event in alert.evidence],
        }


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")
