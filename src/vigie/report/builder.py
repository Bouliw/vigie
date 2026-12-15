"""Turn an analysis into a report model that the Markdown, HTML and JSON outputs share.

The model holds only what the reader needs, already sorted and filtered:

* a summary (events read, alerts per severity, time range);
* the ATT&CK tactics and techniques seen, in matrix order, and likewise the
  MITRE ATLAS ones for the rules about AI systems, with the ATLAS context of
  each technique seen (description, maturity, mitigations, related techniques,
  case studies);
* the entries of the OWASP Top 10 lists for LLM and agentic applications the
  AI alerts map to, in published order, with the rules behind them;
* the alerts, most severe first, each with its rule, ATT&CK, ATLAS and OWASP
  mapping, author (the Detection Rule License requires crediting rule authors
  in alerts) and the events that triggered it;
* the cards the HTML and Markdown reports show for them: one per alert, except
  for a rule that raised more alerts than ``cards_per_rule``, whose alerts are
  grouped by key and of which only the busiest groups are shown (the JSON
  output keeps every alert);
* a timeline of the events behind the shown alerts, or of every event: the
  first and the last ones when there are more than ``timeline_limit``;
* what was read, skipped, or rejected (files, parser warnings, rule errors).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from vigie import __version__
from vigie.analysis import Analysis
from vigie.atlas import AtlasData, default_atlas_data
from vigie.atlas.context import TechniqueContext, technique_context
from vigie.attack import AttackData, AttackMapping, Tactic, Technique, default_attack_data
from vigie.collect import FileReport
from vigie.models import LEVELS, Alert, Event, RuleMeta
from vigie.owasp import OwaspData, OwaspItem, OwaspList, OwaspMapping, default_owasp_data

# Fields worth showing in a one-line event summary, in order of interest.
SUMMARY_FIELDS = (
    "CommandLine",
    "Image",
    "NewProcessName",
    "ParentImage",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "ServiceName",
    "ImagePath",
    "TaskName",
    "SubjectUserName",
    "TargetUserName",
    "IpAddress",
    "WorkstationName",
    "Status",
    "SubStatus",
)
SUMMARY_LENGTH = 240
EVIDENCE_LIMIT = 10
# Most cards the HTML and Markdown reports show per rule. Beyond it, the alerts of the
# rule are grouped by key, so a brute force of 10,000 bursts from one address is one
# card; ``None`` shows one card per alert, however many.
CARDS_PER_RULE = 25
EXAMPLES = 3  # alerts whose evidence a grouped card shows: the first ones and the last one
CardKey = tuple[tuple[str, str], ...]
# Unicode tag characters: invisible, but read by language models. The parser decodes
# them into the hidden_text field, which the summary shows; the report never carries
# the invisible text itself to its readers.
_TAG_CHARACTERS = re.compile("[\U000e0000-\U000e007f]")


@dataclass(frozen=True)
class EventView:
    timestamp: datetime
    source: str
    event_id: int | None
    host: str | None
    origin: str
    summary: str
    alert_titles: tuple[str, ...] = ()
    level: str | None = None  # most severe alert this event belongs to


@dataclass(frozen=True)
class AlertView:
    rule: RuleMeta
    attack: AttackMapping
    atlas: AttackMapping  # MITRE ATLAS techniques and tactics, for rules about AI systems
    owasp: OwaspMapping  # OWASP Top 10 entries, for rules about AI systems
    first_seen: datetime
    last_seen: datetime
    hosts: tuple[str, ...]
    group: dict[str, str]
    event_count: int
    # At most EVIDENCE_LIMIT events: the first ones and always the last one, which
    # for an ordered correlation is the decisive step (the login after the failures).
    evidence: tuple[EventView, ...]


@dataclass(frozen=True)
class AlertCard:
    """One card of the HTML and Markdown reports.

    A card shows one alert, or several alerts of one rule that share a key (see
    :func:`card_key`). ``alert`` is the first of them; the card's times, hosts and
    event count cover them all, and ``examples`` holds the alerts whose evidence it
    shows.
    """

    alert: AlertView
    number: int  # position of ``alert`` in Report.alerts, from 1
    first_seen: datetime
    last_seen: datetime
    hosts: tuple[str, ...]
    event_count: int
    alert_count: int = 1
    examples: tuple[AlertView, ...] = ()  # only for a card of several alerts
    key: tuple[tuple[str, str], ...] = ()  # what they share, as (name, value) pairs

    @classmethod
    def single(cls, alert: AlertView, number: int) -> AlertCard:
        return cls(alert, number, alert.first_seen, alert.last_seen, alert.hosts, alert.event_count)

    @property
    def grouped(self) -> bool:
        return self.alert_count > 1

    # What the templates read on a card, as on an alert.
    @property
    def rule(self) -> RuleMeta:
        return self.alert.rule

    @property
    def attack(self) -> AttackMapping:
        return self.alert.attack

    @property
    def atlas(self) -> AttackMapping:
        return self.alert.atlas

    @property
    def owasp(self) -> OwaspMapping:
        return self.alert.owasp

    @property
    def group(self) -> dict[str, str]:
        return self.alert.group

    @property
    def evidence(self) -> tuple[EventView, ...]:
        return self.alert.evidence


@dataclass(frozen=True)
class GroupedRule:
    """A rule whose alerts the report grouped, or left out beyond ``cards_per_rule``."""

    rule: RuleMeta
    alert_count: int  # alerts of the rule
    group_count: int  # cards they make once grouped
    card_count: int  # cards shown
    shown_alerts: int  # alerts behind the cards shown

    @property
    def omitted_alerts(self) -> int:
        return self.alert_count - self.shown_alerts

    @property
    def omitted_cards(self) -> int:
        return self.group_count - self.card_count


@dataclass(frozen=True)
class RuleSummary:
    rule: RuleMeta
    alert_count: int
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True)
class TacticView:
    tactic: Tactic
    alert_count: int
    techniques: tuple[Technique, ...]


@dataclass(frozen=True)
class OwaspItemView:
    item: OwaspItem
    alert_count: int
    rules: tuple[RuleMeta, ...]  # the rules behind those alerts, most severe first


@dataclass(frozen=True)
class OwaspListView:
    list: OwaspList
    items: tuple[OwaspItemView, ...]  # only the entries some alert maps to


@dataclass
class Report:
    generated_at: datetime
    min_level: str
    vigie_version: str = __version__
    attack_version: str = ""
    attack_copyright: str = ""
    atlas_version: str = ""
    atlas_copyright: str = ""
    owasp_copyright: str = ""
    event_count: int = 0
    first_event: datetime | None = None
    last_event: datetime | None = None
    level_counts: dict[str, int] = field(default_factory=dict)  # shown alerts per level
    hidden_by_level: dict[str, int] = field(default_factory=dict)  # alerts below min_level
    tactics: list[TacticView] = field(default_factory=list)
    atlas_tactics: list[TacticView] = field(default_factory=list)  # empty without AI alerts
    # One entry per ATLAS technique of the shown alerts, by id.
    atlas_context: list[TechniqueContext] = field(default_factory=list)
    owasp: list[OwaspListView] = field(default_factory=list)  # empty without AI alerts
    rules: list[RuleSummary] = field(default_factory=list)  # one line per rule that fired
    alerts: list[AlertView] = field(default_factory=list)
    # What the HTML and Markdown reports show of the alerts (not in the JSON output).
    cards: list[AlertCard] = field(default_factory=list)
    cards_per_rule: int | None = CARDS_PER_RULE
    grouped_rules: list[GroupedRule] = field(default_factory=list)
    timeline: list[EventView] = field(default_factory=list)
    full_timeline: bool = False
    timeline_omitted: int = 0  # events left out of the timeline, between its head and its tail
    timeline_head: int = 0  # timeline events before the ones left out (all of them if none)
    files: list[FileReport] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    rule_count: int = 0
    rule_errors: list[str] = field(default_factory=list)
    # Set by `vigie watch`: when it started, and how often the live page reloads (0 once stopped).
    watch_started: datetime | None = None
    refresh: int = 0

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @property
    def omitted_alerts(self) -> int:
        """Alerts behind no card: in the JSON output only."""
        return sum(rule.omitted_alerts for rule in self.grouped_rules)


def build_report(
    analysis: Analysis,
    *,
    generated_at: datetime,
    min_level: str = "low",
    full_timeline: bool = False,
    timeline_limit: int = 5000,
    cards_per_rule: int | None = CARDS_PER_RULE,
    attack: AttackData | None = None,
    atlas: AtlasData | None = None,
    owasp: OwaspData | None = None,
) -> Report:
    """Build the report model. Alerts below ``min_level`` are counted but not shown.

    ``cards_per_rule`` bounds the cards of the HTML and Markdown reports (see
    :func:`alert_cards`); ``None`` gives every alert its own card.
    """
    if min_level not in LEVELS:
        raise ValueError(f"unknown level {min_level!r}, expected one of {', '.join(LEVELS)}")
    if cards_per_rule is not None and cards_per_rule < 1:
        raise ValueError(f"cards_per_rule must be at least 1, got {cards_per_rule}")
    attack = attack or default_attack_data()
    atlas = atlas or default_atlas_data()
    owasp = owasp or default_owasp_data()
    threshold = LEVELS.index(min_level)
    all_alerts = analysis.evaluation.alerts
    shown = [alert for alert in all_alerts if alert.rule.severity >= threshold]
    hidden = Counter(alert.rule.level for alert in all_alerts if alert.rule.severity < threshold)

    events = analysis.collection.events
    ruleset = analysis.ruleset
    report = Report(
        generated_at=generated_at,
        min_level=min_level,
        attack_version=attack.version,
        attack_copyright=attack.copyright,
        atlas_version=atlas.version,
        atlas_copyright=atlas.copyright,
        owasp_copyright=owasp.copyright,
        event_count=len(events),
        first_event=events[0].timestamp if events else None,
        last_event=events[-1].timestamp if events else None,
        level_counts={level: 0 for level in reversed(LEVELS[threshold:])},
        hidden_by_level={level: hidden[level] for level in LEVELS if hidden[level]},
        full_timeline=full_timeline,
        cards_per_rule=cards_per_rule,
        files=list(analysis.collection.files),
        skipped=list(analysis.collection.skipped),
        rule_count=len(ruleset.detections) + len(ruleset.correlations),
        rule_errors=list(ruleset.errors),
    )

    # Which shown alerts each event belongs to, for the timeline.
    links: dict[int, list[Alert]] = {}
    for alert in shown:
        report.level_counts[alert.rule.level] += 1
        for event in alert.events:
            links.setdefault(id(event), []).append(alert)

    mappings = {alert.rule.id: attack.map_tags(alert.rule.tags) for alert in shown}
    atlas_mappings = {alert.rule.id: atlas.map_tags(alert.rule.tags) for alert in shown}
    owasp_mappings = {alert.rule.id: owasp.map_tags(alert.rule.tags) for alert in shown}
    report.alerts = [
        _alert_view(
            alert,
            mappings[alert.rule.id],
            atlas_mappings[alert.rule.id],
            owasp_mappings[alert.rule.id],
            links,
        )
        for alert in shown
    ]
    report.cards, report.grouped_rules = alert_cards(
        report.alerts, [card_key(alert) for alert in shown], cards_per_rule
    )
    report.tactics = _tactic_views(shown, mappings, attack)
    report.atlas_tactics = _tactic_views(shown, atlas_mappings, atlas)
    seen = {t.id for mapping in atlas_mappings.values() for t in mapping.techniques}
    report.atlas_context = [
        context for key in sorted(seen) if (context := technique_context(atlas, key)) is not None
    ]
    report.rules = _rule_summaries(shown)
    report.owasp = _owasp_views(report.rules, owasp_mappings, owasp)

    # The timeline shows the events behind the shown alerts, or every event on request.
    # Over the limit, it keeps the first and the last ones: the end of an attack (the
    # login after a brute force) matters as much as its start.
    selected = events if full_timeline else [event for event in events if id(event) in links]
    report.timeline_omitted = max(0, len(selected) - timeline_limit)
    head = len(selected)
    if report.timeline_omitted:
        head, tail = timeline_limit - timeline_limit // 2, timeline_limit // 2
        selected = selected[:head] + selected[len(selected) - tail :]
    report.timeline_head = head
    report.timeline = [_event_view(event, links) for event in selected]
    return report


def alert_cards(
    alerts: list[AlertView], keys: list[CardKey], per_rule: int | None
) -> tuple[list[AlertCard], list[GroupedRule]]:
    """The cards for ``alerts`` (sorted as in a report), and the rules that were grouped.

    ``keys`` holds the :func:`card_key` of each alert. A rule with at most ``per_rule``
    alerts gets a card per alert. Beyond that, its alerts are grouped by key, and the
    ``per_rule`` groups with the most alerts are shown. Cards keep the order of their
    first alert: most severe first, then by time.
    """
    if per_rule is None:
        return [AlertCard.single(alert, number) for number, alert in enumerate(alerts, 1)], []
    by_rule: dict[str, list[tuple[int, AlertView, CardKey]]] = {}
    for number, (alert, key) in enumerate(zip(alerts, keys, strict=True), 1):
        by_rule.setdefault(alert.rule.id, []).append((number, alert, key))
    cards: list[AlertCard] = []
    grouped: list[GroupedRule] = []
    for numbered in by_rule.values():
        if len(numbered) <= per_rule:
            cards.extend(AlertCard.single(alert, number) for number, alert, _ in numbered)
            continue
        groups: dict[CardKey, list[tuple[int, AlertView]]] = {}
        for number, alert, key in numbered:
            groups.setdefault(key, []).append((number, alert))
        made = [_card(members, key) for key, members in groups.items()]
        kept = sorted(made, key=lambda c: (-c.alert_count, -c.event_count, c.number))[:per_rule]
        cards.extend(kept)
        grouped.append(
            GroupedRule(
                rule=numbered[0][1].rule,
                alert_count=len(numbered),
                group_count=len(made),
                card_count=len(kept),
                shown_alerts=sum(card.alert_count for card in kept),
            )
        )
    cards.sort(key=lambda card: card.number)
    grouped.sort(key=lambda rule: (-rule.rule.severity, -rule.alert_count, rule.rule.title))
    return cards, grouped


def card_key(alert: Alert) -> CardKey:
    """What the alerts of a grouped card share, as (name, value) pairs.

    For a correlation, the values it groups by (one source address). For an alert on
    one event, its host, and the user of an AI agent record (whose host is the app).
    """
    if alert.rule.kind == "correlation":
        return tuple(alert.group.items())
    event = alert.events[0]
    key: CardKey = (("host", event.host),) if event.host else ()
    actor = event.get("actor")
    return (*key, ("actor", actor)) if isinstance(actor, str) and actor else key


def _card(members: list[tuple[int, AlertView]], key: CardKey) -> AlertCard:
    number, first = members[0]
    if len(members) == 1:
        return AlertCard.single(first, number)
    alerts = [alert for _, alert in members]
    examples = alerts if len(alerts) <= EXAMPLES else [*alerts[: EXAMPLES - 1], alerts[-1]]
    return AlertCard(
        alert=first,
        number=number,
        first_seen=min(alert.first_seen for alert in alerts),
        last_seen=max(alert.last_seen for alert in alerts),
        hosts=tuple(sorted({host for alert in alerts for host in alert.hosts})),
        event_count=sum(alert.event_count for alert in alerts),
        alert_count=len(alerts),
        examples=tuple(examples),
        key=key,
    )


def summarize(event: Event) -> str:
    """One readable line for an event: its log message, or the key Windows fields."""
    if event.source == "agentlog":
        text = _agent_summary(event)
    elif event.source == "auth":
        text = str(event.get("message") or event.raw)
    elif event.source == "unifiedlog":
        message = event.get("message")
        if event.get("action") == "launch_item_added":
            # The Background Task Management line buries the plist path under item details.
            where = event.get("item_path") or event.get("item_url")
            message = (
                f"new {event.get('item_type')} {event.get('item_identifier')} "
                f"({event.get('item_name')}): {where}"
            )
        elif event.get("action") == "xprotect_behavior":
            signatures = ", ".join(event.get("signature") or ())
            message = f"XProtect behavioral detection {signatures} ({event.get('bastion_mask')})"
        text = f"{event.get('process')}: {message}"
    else:
        parts = [
            f"{name}={_flat(event.get(name))}"
            for name in SUMMARY_FIELDS
            if event.get(name) not in (None, "")
        ]
        text = " ".join(parts) if parts else event.raw
    text = " ".join(text.split())  # one line, even for multi-line command lines
    return text if len(text) <= SUMMARY_LENGTH else text[: SUMMARY_LENGTH - 1] + "…"


def _agent_summary(event: Event) -> str:
    """``tool_call run_shell (alice, session s-7): {"command": "id"}`` for an AI agent record."""
    kind = str(event.get("type"))
    subject = {
        "tool_call": event.get("tool"),
        "tool_result": event.get("tool"),
        "tool_definition": event.get("tool"),
        "retrieval": event.get("document"),
        "response": event.get("model"),
    }.get(kind)
    if kind == "tool_definition" and event.get("server"):
        # Which server offered the tool matters as much as its name.
        subject = f"{subject or ''} from {event.get('server')}".strip()
    who = [str(event.get("actor") or "")]
    if event.get("session_id"):
        who.append(f"session {event.get('session_id')}")
    who = [part for part in who if part]
    head = kind + (f" {subject}" if subject else "") + (f" ({', '.join(who)})" if who else "")
    # Hidden text first: the end of a long line is cut.
    if event.get("hidden_text"):
        head += f" [hidden text: {event.get('hidden_text')}]"
    body = event.get("arguments") if kind == "tool_call" else event.get("content")
    return f"{head}: {_TAG_CHARACTERS.sub('', str(body or ''))}"


def _flat(value: object) -> str:
    return ", ".join(value) if isinstance(value, tuple) else str(value)


def _event_view(event: Event, links: dict[int, list[Alert]]) -> EventView:
    alerts = links.get(id(event), [])
    top = max(alerts, key=lambda alert: alert.rule.severity) if alerts else None
    return EventView(
        timestamp=event.timestamp,
        source=event.source,
        event_id=event.event_id,
        host=event.host,
        origin=event.origin,
        summary=summarize(event),
        alert_titles=tuple(dict.fromkeys(alert.rule.title for alert in alerts)),
        level=top.rule.level if top else None,
    )


def _alert_view(
    alert: Alert,
    mapping: AttackMapping,
    atlas: AttackMapping,
    owasp: OwaspMapping,
    links: dict[int, list[Alert]],
) -> AlertView:
    hosts = tuple(sorted({event.host for event in alert.events if event.host}))
    return AlertView(
        rule=alert.rule,
        attack=mapping,
        atlas=atlas,
        owasp=owasp,
        first_seen=alert.timestamp,
        last_seen=alert.last_seen,
        hosts=hosts,
        group=dict(alert.group),
        event_count=len(alert.events),
        evidence=tuple(_event_view(event, links) for event in _evidence(alert.events)),
    )


def _evidence(events: tuple[Event, ...]) -> tuple[Event, ...]:
    if len(events) <= EVIDENCE_LIMIT:
        return events
    return (*events[: EVIDENCE_LIMIT - 1], events[-1])


def _tactic_views(
    alerts: list[Alert], mappings: dict[str, AttackMapping], framework: AttackData | AtlasData
) -> list[TacticView]:
    """The tactics of ``framework`` (ATT&CK or ATLAS) the alerts map to, in matrix order."""
    counts: Counter[str] = Counter()
    techniques: dict[str, dict[str, Technique]] = {}
    for alert in alerts:
        mapping = mappings[alert.rule.id]
        for tactic in mapping.tactics:
            counts[tactic.shortname] += 1
            for technique in mapping.techniques:
                if tactic.shortname in technique.tactics:
                    techniques.setdefault(tactic.shortname, {})[technique.id] = technique
    return [
        TacticView(
            tactic=tactic,
            alert_count=counts[tactic.shortname],
            techniques=tuple(
                sorted(techniques.get(tactic.shortname, {}).values(), key=lambda t: t.id)
            ),
        )
        for tactic in framework.tactics
        if counts[tactic.shortname]
    ]


def _owasp_views(
    rules: list[RuleSummary], mappings: dict[str, OwaspMapping], owasp: OwaspData
) -> list[OwaspListView]:
    """The OWASP entries the alerts map to, list by list, in published order."""
    counts: Counter[str] = Counter()
    behind: dict[str, list[RuleMeta]] = {}
    for summary in rules:  # most severe rule first
        for item in mappings[summary.rule.id].items:
            counts[item.id] += summary.alert_count
            behind.setdefault(item.id, []).append(summary.rule)
    views = [
        OwaspListView(
            list=owasp_list,
            items=tuple(
                OwaspItemView(item=item, alert_count=counts[item.id], rules=tuple(behind[item.id]))
                for item in owasp_list.items
                if counts[item.id]
            ),
        )
        for owasp_list in owasp.lists
    ]
    return [view for view in views if view.items]


def _rule_summaries(alerts: list[Alert]) -> list[RuleSummary]:
    by_rule: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_rule.setdefault(alert.rule.id, []).append(alert)
    summaries = [
        RuleSummary(
            rule=group[0].rule,
            alert_count=len(group),
            first_seen=min(alert.timestamp for alert in group),
            last_seen=max(alert.last_seen for alert in group),
        )
        for group in by_rule.values()
    ]
    return sorted(summaries, key=lambda s: (-s.rule.severity, -s.alert_count, s.rule.title))
