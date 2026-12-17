"""Sigma correlation rules (Sigma v2): patterns across several events.

A correlation rule references other rules by ``name`` or ``id`` and fires
when their matches form a pattern within a ``timespan``, per ``group-by``
value (e.g. per source IP)::

    title: SSH brute force
    correlation:
      type: event_count
      rules: [ssh_failed_password]
      group-by: [src_ip]
      timespan: 5m
      condition: {gte: 10}
    level: high

Supported types:

* ``event_count``: at least N matching events in the window;
* ``value_count``: at least N distinct values of ``condition.field``
  (e.g. one IP trying many user names: password spraying);
* ``temporal``: every referenced rule matched in the window, in any order;
* ``temporal_ordered``: every referenced rule matched, in the listed order.

A correlation may reference another correlation ("a successful login right
after a brute force"): the referenced correlation's alerts are then its
input events, timestamped when the pattern completed.

When a pattern fires, its window is cleared, so a long brute force yields one
alert per burst of N attempts rather than one alert per attempt.

Evaluation is incremental (:class:`Correlator`): the same code serves a whole
folder of logs, sorted by time, and logs followed live by ``vigie watch``.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from operator import itemgetter
from types import MappingProxyType
from typing import Any

from vigie.models import Alert, Event, RuleMeta
from vigie.sigma.matcher import SigmaError
from vigie.timeutils import UTC

TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
_TIMESPAN = re.compile(r"^(\d+)([smhdw])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


@dataclass(frozen=True)
class CorrelationRule:
    """A compiled Sigma correlation rule."""

    meta: RuleMeta
    type: str
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    timespan: timedelta
    threshold: int = 0  # minimum count, for event_count and value_count
    value_field: str | None = None  # counted field, for value_count
    aliases: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    generate: bool = False

    def field_for(self, name: str, ref: str) -> str:
        """Field holding group-by ``name`` in events of rule ``ref`` (after aliases)."""
        return self.aliases.get(name, {}).get(ref, name)


@dataclass(frozen=True)
class Occurrence:
    """One input of a correlation: an event matched by a rule, or an alert of a correlation."""

    timestamp: datetime
    events: tuple[Event, ...]
    values: Mapping[str, Any]

    @classmethod
    def from_event(cls, event: Event) -> Occurrence:
        return cls(event.timestamp, (event,), event.fields)

    @classmethod
    def from_alert(cls, alert: Alert) -> Occurrence:
        return cls(alert.last_seen, alert.events, alert.group)

    def value(self, name: str) -> str | None:
        value = self.values.get(name)
        # A multi-valued field cannot identify a single group.
        return value if isinstance(value, str) else None


def parse_correlation(document: Mapping[str, Any], meta: RuleMeta) -> CorrelationRule:
    """Validate and compile the ``correlation`` section of a rule."""
    section = document.get("correlation")
    if not isinstance(section, Mapping):
        raise SigmaError("correlation must be a mapping")

    kind = section.get("type")
    if kind not in TYPES:
        raise SigmaError(f"correlation type must be one of {', '.join(TYPES)}")
    rules = _string_list(section.get("rules"), "correlation rules")
    if not rules:
        raise SigmaError("correlation rules must not be empty")
    if kind.startswith("temporal") and len(rules) < 2:
        raise SigmaError(f"{kind} needs at least two rules")
    group_by = _string_list(section.get("group-by", []), "group-by")
    timespan = parse_timespan(section.get("timespan"))
    aliases = _aliases(section.get("aliases", {}), rules)
    generate = section.get("generate", False)
    if not isinstance(generate, bool):
        raise SigmaError("generate must be true or false")

    threshold, value_field = 0, None
    if kind in ("event_count", "value_count"):
        threshold, value_field = _condition(section.get("condition"), kind)
    elif section.get("condition") is not None:
        raise SigmaError(f"{kind} does not take a condition")

    return CorrelationRule(
        meta=meta,
        type=kind,
        rules=tuple(rules),
        group_by=tuple(group_by),
        timespan=timespan,
        threshold=threshold,
        value_field=value_field,
        aliases=aliases,
        generate=generate,
    )


def parse_timespan(value: Any) -> timedelta:
    """Parse a Sigma timespan such as ``30s``, ``5m``, ``1h``, ``2d``."""
    match = _TIMESPAN.match(str(value).strip()) if value is not None else None
    if not match or int(match[1]) == 0:
        raise SigmaError(f"invalid timespan {value!r}, expected e.g. 30s, 5m, 1h or 1d")
    return timedelta(**{_UNITS[match[2]]: int(match[1])})


def correlate(rule: CorrelationRule, inputs: Mapping[str, Sequence[Occurrence]]) -> list[Alert]:
    """Evaluate ``rule`` on the occurrences of each referenced rule (keyed by reference)."""
    # Ties on time go to the rule listed first, so "A then B" holds when both share a timestamp.
    items = sorted(
        (
            (occurrence.timestamp, position, ref, occurrence)
            for ref, position in _positions(rule).items()  # each distinct reference once, in order
            for occurrence in inputs.get(ref, ())
        ),
        key=itemgetter(0, 1),
    )
    correlator = Correlator(rule)
    return [alert for *_, ref, occurrence in items if (alert := correlator.push(ref, occurrence))]


class Correlator:
    """Incremental evaluation of one correlation rule: occurrences go in one by one, in time order.

    ``analyze`` feeds it every occurrence sorted by time, ``watch`` feeds it
    events as they arrive. Only open windows are kept, and groups idle for
    longer than the timespan are dropped, so memory stays bounded however
    long it runs. An occurrence that arrives late is still counted, but it
    may miss a window that was already closed.
    """

    PRUNE_EVERY = 10_000  # pushes between two sweeps of idle groups

    def __init__(self, rule: CorrelationRule) -> None:
        self.rule = rule
        self._groups: dict[tuple[str | None, ...], _Tracker] = {}
        self._pushes = 0
        # Worked out once per reference rather than once per occurrence.
        self._positions = _positions(rule)
        self._key_fields = {
            ref: tuple(rule.field_for(name, ref) for name in rule.group_by)
            for ref in self._positions
        }

    def push(self, ref: str, occurrence: Occurrence) -> Alert | None:
        """Add an occurrence of the rule referenced as ``ref``; return the alert it completes."""
        rule = self.rule
        key = tuple(occurrence.value(name) for name in self._key_fields[ref])
        if None in key:
            return None
        self._pushes += 1
        if self._pushes % self.PRUNE_EVERY == 0:
            self._prune(occurrence.timestamp)
        tracker = self._groups.get(key)
        if tracker is None:
            tracker = self._groups[key] = _TRACKERS[rule.type](rule)
        window = tracker.push(self._positions[ref], occurrence)
        if window is None:
            return None
        return Alert(rule.meta, _unique_events(window), dict(zip(rule.group_by, key, strict=True)))

    def _prune(self, now: datetime) -> None:
        # A group silent for longer than the timespan cannot complete a pattern any more.
        self._groups = {
            key: tracker
            for key, tracker in self._groups.items()
            if now - tracker.last <= self.rule.timespan
        }


class _Tracker:
    """The pattern state of one group. ``push`` returns the occurrences of a completed pattern."""

    def __init__(self, rule: CorrelationRule) -> None:
        self.rule = rule
        self.window = _Window(rule.timespan)
        self.last = datetime.min.replace(tzinfo=UTC)

    def push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        self.last = occurrence.timestamp
        return self._push(position, occurrence)

    def _push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        raise NotImplementedError


class _EventCount(_Tracker):
    def _push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        self.window.push(occurrence)
        return self.window.flush() if len(self.window) >= self.rule.threshold else None


class _ValueCount(_Tracker):
    def __init__(self, rule: CorrelationRule) -> None:
        super().__init__(rule)
        # The counted field of each referenced rule, by position (after aliases).
        self.counted = [rule.field_for(rule.value_field or "", ref) for ref in rule.rules]

    def _push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        self.window.push(occurrence, occurrence.value(self.counted[position]))
        return self.window.flush() if self.window.distinct() >= self.rule.threshold else None


class _Temporal(_Tracker):
    def __init__(self, rule: CorrelationRule) -> None:
        super().__init__(rule)
        self.needed = len(set(rule.rules))

    def _push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        self.window.push(occurrence, position)
        return self.window.flush() if self.window.distinct() == self.needed else None


class _TemporalOrdered(_Tracker):
    def __init__(self, rule: CorrelationRule) -> None:
        super().__init__(rule)
        # chains[j]: the partial sequence matching rules[0..j] with the latest
        # start, which leaves the most time for the remaining steps.
        self.chains: list[list[Occurrence] | None] = [None] * len(rule.rules)

    def _push(self, position: int, occurrence: Occurrence) -> list[Occurrence] | None:
        rules, chains = self.rule.rules, self.chains
        # A rule may appear at several positions; walk backwards so that one
        # occurrence never fills two consecutive steps.
        for step in reversed(range(len(rules))):
            if rules[step] != rules[position]:
                continue
            if step == 0:
                candidate = [occurrence]
            else:
                previous = chains[step - 1]
                if (
                    previous is None
                    or occurrence.timestamp - previous[0].timestamp > self.rule.timespan
                ):
                    continue
                candidate = [*previous, occurrence]
            current = chains[step]
            if current is None or candidate[0].timestamp >= current[0].timestamp:
                chains[step] = candidate
        complete = chains[-1]
        if complete is not None:
            self.chains = [None] * len(rules)
        return complete


_TRACKERS: dict[str, type[_Tracker]] = {
    "event_count": _EventCount,
    "value_count": _ValueCount,
    "temporal": _Temporal,
    "temporal_ordered": _TemporalOrdered,
}


class _Window:
    """Occurrences within ``timespan`` of the newest one, each with an optional tag.

    The window keeps a running count of the occurrences per tag (``None`` is not
    counted), so the number of distinct tags in it costs nothing per push: a
    group that stays under its threshold for a long time does not get slower.
    """

    def __init__(self, timespan: timedelta) -> None:
        self.timespan = timespan
        self.items: deque[tuple[Occurrence, Any]] = deque()
        self.counts: dict[Any, int] = {}

    def push(self, occurrence: Occurrence, tag: Any = None) -> None:
        items, counts = self.items, self.counts
        items.append((occurrence, tag))
        if tag is not None:
            counts[tag] = counts.get(tag, 0) + 1
        newest = occurrence.timestamp
        while newest - items[0][0].timestamp > self.timespan:
            _, old = items.popleft()
            if old is not None:
                left = counts[old] - 1
                if left:
                    counts[old] = left
                else:
                    del counts[old]

    def __len__(self) -> int:
        return len(self.items)

    def distinct(self) -> int:
        """How many different tags (``None`` aside) the window holds."""
        return len(self.counts)

    def flush(self) -> list[Occurrence]:
        occurrences = [occurrence for occurrence, _ in self.items]
        self.items.clear()
        self.counts.clear()
        return occurrences


def _positions(rule: CorrelationRule) -> dict[str, int]:
    """Each distinct reference of ``rule``, in order, with its first position in the list."""
    return {ref: rule.rules.index(ref) for ref in dict.fromkeys(rule.rules)}


def _unique_events(occurrences: list[Occurrence]) -> tuple[Event, ...]:
    seen: dict[int, Event] = {}
    for occurrence in occurrences:
        for event in occurrence.events:
            seen.setdefault(id(event), event)
    return tuple(seen.values())


def _string_list(value: Any, what: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise SigmaError(f"{what} must be a string or a list of strings")


def _aliases(value: Any, rules: list[str]) -> Mapping[str, Mapping[str, str]]:
    if not isinstance(value, Mapping):
        raise SigmaError("aliases must be a mapping")
    aliases: dict[str, Mapping[str, str]] = {}
    for alias, mapping in value.items():
        if not isinstance(mapping, Mapping) or not all(
            isinstance(v, str) for v in mapping.values()
        ):
            raise SigmaError(f"alias '{alias}' must map rule references to field names")
        unknown = [ref for ref in mapping if ref not in rules]
        if unknown:
            raise SigmaError(f"alias '{alias}' refers to rules not in the correlation: {unknown}")
        aliases[str(alias)] = MappingProxyType(dict(mapping))
    return MappingProxyType(aliases)


def _condition(value: Any, kind: str) -> tuple[int, str | None]:
    if not isinstance(value, Mapping):
        raise SigmaError(f"{kind} needs a condition such as {{gte: 10}}")
    operators = {key: value[key] for key in value if key != "field"}
    unsupported = [key for key in operators if key not in ("gt", "gte")]
    if unsupported or len(operators) != 1:
        raise SigmaError("only a single 'gt' or 'gte' threshold is supported in conditions")
    (operator, limit), *_ = operators.items()
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SigmaError(f"condition {operator} must be a positive integer")
    threshold = limit + 1 if operator == "gt" else limit

    value_field = value.get("field")
    if kind == "value_count" and not isinstance(value_field, str):
        raise SigmaError("value_count needs condition.field, the field whose values are counted")
    if kind == "event_count" and value_field is not None:
        raise SigmaError("condition.field only applies to value_count")
    return threshold, value_field
