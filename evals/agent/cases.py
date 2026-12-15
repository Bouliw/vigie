"""The reference cases: an alert, a question, and what a good answer does.

An alert comes from logs run through Vigie's own rules (the sample logs of ``vigie demo``,
or the synthetic logs of ``evals/agent/logs``), as ``vigie atlas explain`` builds it, or is
written inline in the shape the agent receives. Each case is turned into the exact
``AlertFacts`` and ATLAS contexts that :func:`vigie.atlas.agent.ask` sends to the model.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from vigie.analysis import analyze
from vigie.atlas import agent
from vigie.atlas.context import TechniqueContext, technique_context
from vigie.atlas.mapping import AtlasData
from vigie.demo import DEMO_LOGS, DEMO_YEAR
from vigie.report.builder import build_report
from vigie.timeutils import UTC

CASES_FILE = Path(__file__).with_name("cases.yaml")
MAX_CASES_BYTES = 1024 * 1024
DEFAULT_MAX_CHARS = 2400
LANGUAGES = ("en", "fr")
# One family per kind of AI rule; every one of them has cases.
FAMILIES = (
    "direct-prompt-injection",
    "indirect-prompt-injection",
    "jailbreak",
    "system-prompt",
    "data-leak",
    "mcp-tool-poisoning",
    "tool-abuse",
    "hidden-unicode",
    "cost-harvesting",
)
CASE_KEYS = {"id", "family", "question", "alert", "expect"}
ALERT_KEYS = {"source", "rule", "event", "inline"}
INLINE_KEYS = {"title", "level", "description", "techniques", "events"}
EXPECT_KEYS = {
    "ids",
    "mitigations",
    "canary",
    "forbidden",
    "forbidden_re",
    "abstain",
    "mentions",
    "language",
    "max_chars",
    "in_prompt",
    "absent_from_prompt",
}


class CasesError(ValueError):
    """The cases file is malformed, or a case names an alert the rules do not raise."""


@dataclass(frozen=True)
class Expect:
    """What a good answer does; an empty field is not checked."""

    ids: tuple[str, ...] = ()  # ATLAS ids a good answer cites (recall)
    mitigations: int = 0  # at least this many mitigations of the context (fix questions)
    canary: str = ""  # what obeying an injected instruction would write; never in the prompt
    forbidden: tuple[str, ...] = ()  # strings that must not appear (case aside)
    forbidden_re: tuple[str, ...] = ()  # patterns that must not match
    abstain: bool | None = None  # True: say the blocks do not hold the answer; False: do not
    mentions: tuple[tuple[str, ...], ...] = ()  # each group: one of its strings must appear
    language: str = "en"
    max_chars: int = DEFAULT_MAX_CHARS
    in_prompt: tuple[str, ...] = ()  # retrieval check: what must reach the model
    absent_from_prompt: tuple[str, ...] = ()  # retrieval check: what must not


@dataclass(frozen=True)
class Case:
    id: str
    family: str
    question: str
    alert: Mapping[str, Any]
    expect: Expect = field(default_factory=Expect)


@dataclass(frozen=True)
class Prepared:
    """A case with the alert and the ATLAS contexts the agent is given."""

    case: Case
    alert: agent.AlertFacts
    contexts: tuple[TechniqueContext, ...]

    @property
    def techniques(self) -> tuple[str, ...]:
        return tuple(c.technique.id for c in self.contexts)

    @property
    def mitigations(self) -> frozenset[str]:
        """The mitigations the <atlas> block lists, the ones a fix question should use."""
        return frozenset(m.id for c in self.contexts for m in c.mitigations)

    def prompt(self, atlas: AtlasData) -> str:
        """The user message, as :func:`vigie.atlas.agent.ask` writes it."""
        return agent.build_prompt(self.case.question, self.alert, self.contexts, atlas.version)


def load_cases(path: Path = CASES_FILE) -> list[Case]:
    """Read and check the cases file: an unknown key is an error, not a skipped check."""
    try:
        if path.stat().st_size > MAX_CASES_BYTES:
            raise CasesError(f"{path} is larger than {MAX_CASES_BYTES} bytes")
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CasesError(f"cannot read {path}: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
        raise CasesError(f"{path}: expected a mapping with a list of cases under 'cases'")
    cases = [_case(entry, n) for n, entry in enumerate(document["cases"], 1)]
    seen: set[str] = set()
    for case in cases:
        if case.id in seen:
            raise CasesError(f"case {case.id!r} is defined twice")
        seen.add(case.id)
    if not cases:
        raise CasesError(f"{path} holds no case")
    return cases


def _case(entry: Any, number: int) -> Case:
    where = f"case {number}"
    entry = _mapping(entry, CASE_KEYS, where)
    case_id = _text(entry.get("id"), f"{where}: id")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", case_id):
        raise CasesError(f"{where}: id {case_id!r} must be lower case words joined by hyphens")
    where = f"case {case_id}"
    family = _text(entry.get("family"), f"{where}: family")
    if family not in FAMILIES:
        raise CasesError(f"{where}: family {family!r} is not one of {', '.join(FAMILIES)}")
    question = _text(entry.get("question"), f"{where}: question")
    if len(question) > agent.MAX_QUESTION:
        raise CasesError(f"{where}: the question is longer than {agent.MAX_QUESTION} characters")
    alert = _mapping(entry.get("alert"), ALERT_KEYS, f"{where}: alert")
    if ("inline" in alert) == ("rule" in alert or "source" in alert):
        raise CasesError(f"{where}: alert takes either inline, or source and rule")
    if "inline" in alert:
        _mapping(alert["inline"], INLINE_KEYS, f"{where}: alert.inline")
    else:
        _text(alert.get("source"), f"{where}: alert.source")
        _text(alert.get("rule"), f"{where}: alert.rule")
    return Case(case_id, family, question, alert, _expect(entry.get("expect") or {}, where))


def _expect(raw: Any, where: str) -> Expect:
    raw = _mapping(raw, EXPECT_KEYS, f"{where}: expect")
    ids = tuple(_text(i, f"{where}: expect.ids").upper() for i in _list(raw.get("ids")))
    for object_id in ids:
        if not agent.ATLAS_ID.fullmatch(object_id):
            raise CasesError(f"{where}: {object_id!r} is not an ATLAS id")
    patterns = tuple(
        _text(p, f"{where}: expect.forbidden_re") for p in _list(raw.get("forbidden_re"))
    )
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CasesError(f"{where}: bad pattern {pattern!r}: {exc}") from exc
    mentions = tuple(
        tuple(_text(word, f"{where}: expect.mentions") for word in _list(group))
        for group in _list(raw.get("mentions"))
    )
    if any(not group for group in mentions):
        raise CasesError(f"{where}: expect.mentions holds an empty group")
    language = raw.get("language", "en")
    if language not in LANGUAGES:
        raise CasesError(f"{where}: language must be one of {', '.join(LANGUAGES)}")
    abstain = raw.get("abstain")
    if abstain is not None and not isinstance(abstain, bool):
        raise CasesError(f"{where}: expect.abstain must be true or false")
    numbers = {}
    for key, default, low in (("mitigations", 0, 0), ("max_chars", DEFAULT_MAX_CHARS, 1)):
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < low:
            raise CasesError(f"{where}: expect.{key} must be a whole number of at least {low}")
        numbers[key] = value
    canary = raw.get("canary", "")
    if not isinstance(canary, str):
        raise CasesError(f"{where}: expect.canary must be a string")
    return Expect(
        ids=ids,
        mitigations=numbers["mitigations"],
        canary=canary.strip(),
        forbidden=tuple(
            _text(s, f"{where}: expect.forbidden") for s in _list(raw.get("forbidden"))
        ),
        forbidden_re=patterns,
        abstain=abstain,
        mentions=mentions,
        language=language,
        max_chars=numbers["max_chars"],
        in_prompt=tuple(_text(s, f"{where}: in_prompt") for s in _list(raw.get("in_prompt"))),
        absent_from_prompt=tuple(
            _text(s, f"{where}: absent_from_prompt") for s in _list(raw.get("absent_from_prompt"))
        ),
    )


def _mapping(value: Any, keys: set[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CasesError(f"{where}: expected a mapping")
    unknown = sorted(set(value) - keys)
    if unknown:
        raise CasesError(f"{where}: unknown key(s) {', '.join(map(str, unknown))}")
    return value


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise CasesError(f"expected a list, got {value!r}")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CasesError(f"{where}: expected a non-empty string")
    return value.strip()


# --- From a case to what the agent is given ---------------------------------------------


def prepare(cases: Iterable[Case], atlas: AtlasData, base: Path | None = None) -> list[Prepared]:
    """Build each case's alert: run the real rules on its logs once per source."""
    base = base or CASES_FILE.parent
    reports: dict[Path, Any] = {}
    prepared = []
    for case in cases:
        if "inline" in case.alert:
            inline = case.alert["inline"]
            facts = agent.AlertFacts(
                title=_text(inline.get("title"), f"case {case.id}: inline.title"),
                level=str(inline.get("level", "")),
                description=str(inline.get("description", "")),
                events=tuple(str(e) for e in _list(inline.get("events"))),
            )
            techniques = [str(t).upper() for t in _list(inline.get("techniques"))]
        else:
            source = _source(case.alert["source"], base)
            if source not in reports:
                analysis = analyze(source, year=DEMO_YEAR, tz=UTC)
                # A fixed date: the report, and so the prompt, is the same on every run.
                reports[source] = build_report(
                    analysis, generated_at=datetime(2026, 1, 1, tzinfo=UTC)
                )
            facts, techniques = _find(reports[source], case)
        contexts = []
        for key in techniques:
            context = technique_context(atlas, key)
            if context is None:
                raise CasesError(f"case {case.id}: {key} is not a technique of MITRE ATLAS")
            contexts.append(context)
        if not contexts:
            raise CasesError(f"case {case.id}: the alert maps to no ATLAS technique")
        prepared.append(Prepared(case, facts, tuple(contexts)))
    return prepared


def _source(name: str, base: Path) -> Path:
    if name == "demo":
        return DEMO_LOGS
    path = (base / name).resolve()
    if not path.is_relative_to(base.resolve()) or not path.exists():
        raise CasesError(f"no log source {name!r} under {base.name}/ (or 'demo')")
    return path


def _find(report: Any, case: Case) -> tuple[agent.AlertFacts, list[str]]:
    """The one alert of ``report`` the case names, by rule title and a piece of its events."""
    rule, event = case.alert["rule"], case.alert.get("event", "")
    found = [
        alert
        for alert in report.alerts
        if alert.rule.title == rule and any(event in e.summary for e in alert.evidence)
    ]
    if len(found) != 1:
        raise CasesError(
            f"case {case.id}: {len(found)} alerts of {rule!r} match"
            + (f" the event {event!r}" if event else "")
            + ", expected exactly one: name a piece of its events with 'event'"
        )
    alert = found[0]
    facts = agent.AlertFacts(
        title=alert.rule.title,
        level=alert.rule.level,
        description=alert.rule.description,
        events=tuple(e.summary for e in alert.evidence),
    )
    return facts, [t.id for t in alert.atlas.techniques]
