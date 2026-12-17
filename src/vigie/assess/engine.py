"""From maturity levels to the attack techniques they leave open, and the easiest way through.

The reasoning, kept simple enough to be explained to the people assessed:

1. A control implements MITRE mitigations (or counters techniques directly). A
   mitigation is as strong as the most mature control implementing it.
2. A technique is as hard as the strongest mitigation MITRE lists against it:
   with maturity ``m`` on a scale of ``s``, the ratio ``m / s`` is below 0.4 =
   *facilitated*, below 0.8 = *partly hindered*, and from 0.8 = *hindered*.
   With the *weakest link* rule (``rule="weakest"``), a technique is as hard as
   the weakest of its assessed mitigations instead: one mature counter-measure
   (user training) no longer hides an immature one (MFA). Two cases have no
   level, and must not be confused: a technique MITRE lists no preventive
   mitigation for (most of Reconnaissance, which happens outside the
   organization) has *no prevention possible*: only detection counts, whatever
   the questionnaire says. A technique MITRE does list mitigations for, none of
   which a control of the questionnaire implements, has *no control in place*;
   and one whose controls were left unrated is *not assessed*.
3. An attacker goes through the stages of an attack (the tactics, from
   Reconnaissance to Impact) and at each one picks the easiest technique. The
   *easiest path* shows that technique stage by stage: a facilitated one first,
   then one no control can prevent, then the least hindered. It is *blocked* at
   the first stage where even the easiest technique is hindered and every
   technique of the stage is assessed: a technique with no control in place, or
   whose controls are not rated, stops nothing, and the path goes through it.
4. The *exposure index* (0 to 100) is the mean of ``1 - m / s`` over the
   assessed techniques that controls can prevent, weighted by how common each
   technique is in real attacks.
5. The *priorities* are the assessed controls whose raise to the hindered level
   would stop the most techniques from being facilitated, each technique counted
   by how common it is, double on the easiest path, triple when seen in the
   logs, and half when it only serves the stages that happen before any contact
   with the organization (Reconnaissance, Resource Development, AI Attack
   Adaptation).

6. A *threat profile* keeps, for ATT&CK, only the techniques used by the groups
   an organization fears (those whose description names its sector, or groups
   chosen by name): the chain, the counts and the priorities are then theirs.
7. A technique is *detected* when a detection rule (Vigie's Sigma rules, or the
   ones given) is mapped to it or to one of its sub-techniques. A technique left
   open (facilitated, or with no preventive control) and not detected is a
   *blind spot*.
8. *Comparing* two assessments of the same scope gives the change of each
   exposure index and of each count, and the techniques whose status improved
   or worsened.

``facilitated`` is a heuristic built on MITRE's mapping of mitigations to
techniques, not a probability: it says where a control gap leaves a known
technique without its main counter-measure. The same rules run in the browser,
in the interactive page (``templates/_assess.js.j2``); the tests check both
give the same results.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from vigie import __version__
from vigie.assess.knowledge import (
    AttackTechnique,
    Framework,
    KnowledgeBase,
    Profile,
    Stage,
    default_knowledge,
    parent_id,
)
from vigie.assess.questionnaire import Control, Questionnaire
from vigie.assess.trace import generated_at

FACILITATED_BELOW = 0.4
HINDERED_FROM = 0.8
EPSILON = 1e-9  # floating point slack on the thresholds
STATUSES = ("facilitated", "unpreventable", "partial", "hindered", "uncovered", "unassessed")
STATUS_LABELS = {
    "facilitated": "Facilitated",
    "unpreventable": "No prevention possible",
    "partial": "Partly hindered",
    "hindered": "Hindered",
    "uncovered": "No control in place",
    "unassessed": "Not assessed",
}
# What each status means, in one sentence (the page and the reports say the same).
STATUS_HINTS = {
    "facilitated": "A control gap leaves the technique without its main counter-measure.",
    "unpreventable": (
        "MITRE lists no preventive mitigation for it (it happens outside the organization, "
        "or cannot be stopped by a control): only detection counts."
    ),
    "partial": "Its counter-measures are in place, but not fully.",
    "hindered": "A mature control counters it.",
    "uncovered": (
        "MITRE lists mitigations against it, but no control of the questionnaire "
        "implements any of them."
    ),
    "unassessed": "Controls implement its mitigations, but none of them is rated.",
}
PRIORITY_LIMIT = 12
RULES = ("strongest", "weakest")  # how a technique's level follows from its mitigations
# Stages played out away from the organization: their techniques count half in
# the priorities, which aim at what an organization's controls stop first.
PRE_COMPROMISE = frozenset({"reconnaissance", "resource-development", "ai-attack-adaptation"})


@dataclass(frozen=True)
class TechniqueResult:
    technique: AttackTechnique
    framework: str
    status: str
    level: float | None  # maturity of the strongest mitigation, None if not assessed
    exposure: float | None  # 1 - level / scale; 1 when unpreventable; None if not assessed
    controls: tuple[str, ...]  # ids of the controls that map to the technique
    uncovered: tuple[str, ...]  # its mitigations no control of the questionnaire implements
    observed: int = 0  # alerts on the technique (or a sub-technique) in the logs
    detected: int = 0  # detection rules mapped to the technique (or a sub-technique)


@dataclass(frozen=True)
class StageResult:
    stage: Stage
    techniques: tuple[TechniqueResult, ...]  # easiest first
    counts: dict[str, int]
    facilitated_share: float | None  # weighted share of the assessed preventable ones
    step: TechniqueResult | None  # what the easiest path takes at this stage
    status: str  # the step's status
    observed: int
    # The techniques of the stage that the controls hinder, fully or partly, most
    # hindered first: what the questionnaire does at a stage, even when the easiest
    # path goes through a technique no control can prevent.
    countered: tuple[TechniqueResult, ...] = ()


@dataclass(frozen=True)
class FrameworkResult:
    framework: Framework
    stages: tuple[StageResult, ...]
    blocked_at: str | None  # shortname of the first stage the easiest path cannot pass
    exposure_index: int | None
    counts: dict[str, int]
    assessed: int  # techniques assessed (any status but unassessed and unpreventable)

    @property
    def path(self) -> list[StageResult]:
        """The stages of the easiest path, up to the one it is blocked at."""
        steps = []
        for stage in self.stages:
            if stage.step is None:
                continue
            steps.append(stage)
            if stage.stage.shortname == self.blocked_at:
                break
        return steps


@dataclass(frozen=True)
class Priority:
    control: Control
    target: float
    relieved: tuple[str, ...]  # techniques no longer facilitated at the target level
    on_path: int
    observed: int
    gain: float


@dataclass
class Assessment:
    questionnaire: Questionnaire
    frameworks: tuple[FrameworkResult, ...]
    priorities: list[Priority]
    observed: dict[str, int]  # alerts per technique id (techniques, not sub-techniques)
    unknown_ids: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=generated_at)
    vigie_version: str = __version__
    profile: Profile | None = None
    detection: dict[str, int] | None = None  # rules per technique id; None: not checked
    detection_source: str = ""  # "53 rules shipped with Vigie"
    baseline: Assessment | None = None  # the previous assessment, to compare with
    # Mitigations proposed from the wording of controls that named none (--map):
    # control id -> [{"mitigation", "score", "terms"}]
    suggested: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    validated: dict[str, Any] = field(default_factory=dict)  # control id -> LibraryEntry
    rule: str = "strongest"  # "weakest": a technique is as hard as its weakest mitigation
    knowledge: KnowledgeBase | None = None  # the MITRE knowledge it was computed with
    convictions: Any = None  # the expert convictions applied (vigie.assess.convictions)
    trace: Any = None  # what it was made from (vigie.assess.trace.Trace)

    @property
    def scale(self) -> int:
        return self.questionnaire.scale

    def framework(self, key: str) -> FrameworkResult:
        return next(result for result in self.frameworks if result.framework.key == key)

    @property
    def observed_open(self) -> list[TechniqueResult]:
        """Techniques seen in the logs that the maturity leaves facilitated or unpreventable."""
        found = [
            technique
            for result in self.frameworks
            for stage in result.stages
            for technique in stage.techniques
            if technique.observed and technique.status in ("facilitated", "unpreventable")
        ]
        unique = {technique.technique.id: technique for technique in found}
        return sorted(unique.values(), key=lambda t: (-t.observed, t.technique.id))

    @property
    def blind_spots(self) -> list[TechniqueResult]:
        """Techniques left open (facilitated or unpreventable) that no rule detects."""
        if self.detection is None:
            return []
        return [
            technique
            for result in self.frameworks
            for technique in _unique(result)
            if technique.status in ("facilitated", "unpreventable") and not technique.detected
        ]

    def comparison(self) -> list[FrameworkChange]:
        """What changed since the baseline, framework by framework (empty without one)."""
        if self.baseline is None:
            return []
        return [
            compare(self.baseline.framework(result.framework.key), result)
            for result in self.frameworks
        ]

    def changed_controls(self) -> list[tuple[Control, float | None, float | None]]:
        """Controls whose maturity changed since the baseline: (control, before, after)."""
        if self.baseline is None:
            return []
        before = {c.id: c.maturity for c in self.baseline.questionnaire.controls}
        return [
            (control, before.get(control.id), control.maturity)
            for control in self.questionnaire.controls
            if control.id in before and before[control.id] != control.maturity
        ]


STATUS_RANK = {"facilitated": 0, "partial": 1, "hindered": 2}
NO_LEVEL = frozenset({"uncovered", "unassessed"})


@dataclass(frozen=True)
class FrameworkChange:
    key: str
    label: str
    index_before: int | None
    index_after: int | None
    counts_before: dict[str, int]
    counts_after: dict[str, int]
    blocked_before: str | None
    blocked_after: str | None
    improved: tuple[str, ...]  # technique ids now harder for an attacker
    worsened: tuple[str, ...]  # technique ids now easier
    # Techniques that gained or lost a level: a control rated or added, blanked or removed.
    newly_assessed: tuple[str, ...] = ()
    no_longer_assessed: tuple[str, ...] = ()

    @property
    def index_change(self) -> int | None:
        if self.index_before is None or self.index_after is None:
            return None
        return self.index_after - self.index_before


def compare(before: FrameworkResult, after: FrameworkResult) -> FrameworkChange:
    """The change from ``before`` to ``after``, two results of the same framework."""
    old = {t.technique.id: t.status for t in _unique(before)}
    improved, worsened, gained, lost = [], [], [], []
    for technique in _unique(after):
        was = old.get(technique.technique.id)
        now = technique.status
        if was in STATUS_RANK and now in STATUS_RANK:
            if STATUS_RANK[now] > STATUS_RANK[was]:
                improved.append(technique.technique.id)
            elif STATUS_RANK[now] < STATUS_RANK[was]:
                worsened.append(technique.technique.id)
        elif was in STATUS_RANK and now in NO_LEVEL:
            lost.append(technique.technique.id)
        elif was in NO_LEVEL and now in STATUS_RANK:
            gained.append(technique.technique.id)
    return FrameworkChange(
        key=after.framework.key,
        label=after.framework.label,
        index_before=before.exposure_index,
        index_after=after.exposure_index,
        counts_before=dict(before.counts),
        counts_after=dict(after.counts),
        blocked_before=before.blocked_at,
        blocked_after=after.blocked_at,
        improved=tuple(sorted(improved)),
        worsened=tuple(sorted(worsened)),
        newly_assessed=tuple(sorted(gained)),
        no_longer_assessed=tuple(sorted(lost)),
    )


def _unique(result: FrameworkResult) -> list[TechniqueResult]:
    """Each technique of a result once (a technique can serve several stages)."""
    seen: dict[str, TechniqueResult] = {}
    for stage in result.stages:
        for technique in stage.techniques:
            seen.setdefault(technique.technique.id, technique)
    return sorted(seen.values(), key=lambda t: t.technique.id)


def assess(
    questionnaire: Questionnaire,
    knowledge: KnowledgeBase | None = None,
    observed: dict[str, int] | None = None,
    *,
    profile: Profile | None = None,
    detection: dict[str, int] | None = None,
    detection_source: str = "",
    baseline: Questionnaire | None = None,
    rule: str = "strongest",
    convictions: Any = None,
    trace: Any = None,
) -> Assessment:
    """Run the assessment of ``questionnaire``.

    ``observed`` counts alerts per technique id, ``profile`` keeps the ATT&CK
    techniques of some groups, ``detection`` counts detection rules per technique
    id, ``baseline`` is a previous questionnaire to compare with, and ``rule``
    says whether a technique is as hard as its strongest assessed mitigation
    (``"strongest"``) or its weakest (``"weakest"``).
    """
    if rule not in RULES:
        raise ValueError(f"unknown rule {rule!r}; expected one of {', '.join(RULES)}")
    knowledge = knowledge or default_knowledge()
    scale = questionnaire.scale
    seen = _by_parent(observed or {})
    detected = None if detection is None else _by_parent(detection)

    # Ids are checked against all of MITRE, not against a profile that keeps a few.
    known_techniques = {
        t.id
        for base in (knowledge, default_knowledge())
        for f in base.frameworks
        for t in f.techniques
    }
    unknown: list[str] = []
    for control in questionnaire.controls:
        for mitigation_id in control.mitigations:
            if mitigation_id not in knowledge.mitigations and mitigation_id not in unknown:
                unknown.append(mitigation_id)
        for technique_id in control.techniques:
            if parent_id(technique_id) not in known_techniques and technique_id not in unknown:
                unknown.append(technique_id)

    levels = _levels(questionnaire.controls)
    results = tuple(
        _framework(
            _in_profile(framework, profile),
            questionnaire.controls,
            levels,
            scale,
            seen,
            detected,
            rule,
        )
        for framework in knowledge.frameworks
    )
    priorities = _priorities(questionnaire, results, scale, levels, rule)
    previous = None
    if baseline is not None:
        previous = assess(
            baseline, knowledge, observed, profile=profile, detection=detection, rule=rule
        )
    return Assessment(
        questionnaire=questionnaire,
        frameworks=results,
        priorities=priorities,
        observed=seen,
        unknown_ids=unknown,
        profile=profile,
        detection=detected,
        detection_source=detection_source,
        baseline=previous,
        rule=rule,
        knowledge=knowledge,
        convictions=convictions,
        trace=trace,
    )


def _by_parent(counts: dict[str, int]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for technique_id, count in counts.items():
        key = parent_id(technique_id.upper())
        merged[key] = merged.get(key, 0) + count
    return merged


def _in_profile(framework: Framework, profile: Profile | None) -> Framework:
    """The framework restricted to the techniques of the profile (ATT&CK only)."""
    if profile is None or framework.key != "attack":
        return framework
    return replace(
        framework, techniques=tuple(t for t in framework.techniques if t.id in profile.techniques)
    )


def detection_of(rules: Iterable[Any], frameworks: Iterable[Any]) -> dict[str, int]:
    """Detection rules per ATT&CK or ATLAS technique id, from Sigma rules and their tags."""
    frameworks = tuple(frameworks)
    counts: dict[str, int] = {}
    for rule in rules:
        ids = {
            parent_id(technique.id)
            for framework in frameworks
            for technique in framework.map_tags(rule.meta.tags).techniques
        }
        for technique_id in ids:
            counts[technique_id] = counts.get(technique_id, 0) + 1
    return dict(sorted(counts.items()))


def observed_techniques(alerts: Iterable[Any]) -> dict[str, int]:
    """Alerts per ATT&CK or ATLAS technique, from the alerts of a report: an alert counts
    once per technique, even when it names several of its sub-techniques."""
    counts: dict[str, int] = {}
    for alert in alerts:
        ids = {
            parent_id(technique.id)
            for mapping in (alert.attack, alert.atlas)
            for technique in mapping.techniques
        }
        for technique_id in ids:
            counts[technique_id] = counts.get(technique_id, 0) + 1
    return dict(sorted(counts.items()))  # in id order: the same report on every run


def status_of(level: float | None, scale: int, mapped: bool = True) -> str:
    """The status a level gives; without a level, ``uncovered`` when no control maps to
    the technique and ``unassessed`` when its controls are not rated."""
    if level is None:
        return "unassessed" if mapped else "uncovered"
    # A small tolerance: 2.4 on a 0-3 scale is 80% (hindered), even though 2.4 / 3 is
    # 0.7999999999999999 in floating point.
    ratio = level / scale
    if ratio < FACILITATED_BELOW - EPSILON:
        return "facilitated"
    if ratio < HINDERED_FROM - EPSILON:
        return "partial"
    return "hindered"


def target_level(scale: int) -> float:
    """The lowest level that counts as hindered: 4 on a 0-5 scale."""
    return float(math.ceil(HINDERED_FROM * scale - 1e-9))


def _levels(controls: list[Control]) -> tuple[dict[str, float], dict[str, float]]:
    """Best maturity per mitigation id, and per technique id mapped directly."""
    by_mitigation: dict[str, float] = {}
    by_technique: dict[str, float] = {}
    for control in controls:
        if control.maturity is None:
            continue
        for mitigation_id in control.mitigations:
            by_mitigation[mitigation_id] = max(
                by_mitigation.get(mitigation_id, -1), control.maturity
            )
        for technique_id in control.techniques:
            key = parent_id(technique_id)
            by_technique[key] = max(by_technique.get(key, -1), control.maturity)
    return by_mitigation, by_technique


def _technique_level(
    technique: AttackTechnique,
    levels: tuple[dict[str, float], dict[str, float]],
    rule: str = "strongest",
) -> float | None:
    by_mitigation, by_technique = levels
    found = [by_mitigation[m] for m in technique.mitigations if m in by_mitigation]
    if technique.id in by_technique:
        found.append(by_technique[technique.id])
    if not found:
        return None
    return min(found) if rule == "weakest" else max(found)


def _raised(
    levels: tuple[dict[str, float], dict[str, float]], control: Control, target: float
) -> tuple[dict[str, float], dict[str, float]]:
    """The levels once ``control`` is raised to ``target``."""
    by_mitigation, by_technique = dict(levels[0]), dict(levels[1])
    for mitigation_id in control.mitigations:
        by_mitigation[mitigation_id] = max(by_mitigation.get(mitigation_id, -1), target)
    for technique_id in control.techniques:
        key = parent_id(technique_id)
        by_technique[key] = max(by_technique.get(key, -1), target)
    return by_mitigation, by_technique


def _evaluate(
    technique: AttackTechnique,
    framework: str,
    controls: list[Control],
    levels: tuple[dict[str, float], dict[str, float]],
    scale: int,
    seen: dict[str, int],
    detected: dict[str, int] | None = None,
    rule: str = "strongest",
) -> TechniqueResult:
    mapped = [
        control
        for control in controls
        if any(m in technique.mitigations for m in control.mitigations)
        or any(parent_id(t) == technique.id for t in control.techniques)
    ]
    implemented = {m for control in mapped for m in control.mitigations}
    uncovered = tuple(m for m in technique.mitigations if m not in implemented)
    level = _technique_level(technique, levels, rule)
    # A rated control that a person links to the technique makes it assessable even when
    # MITRE lists no preventive mitigation; an unrated one does not, nor does an automatic
    # link nobody validated.
    direct = any(
        parent_id(link.target) == technique.id
        and link.active
        and (link.human or link.status == "validated")
        for c in mapped
        if c.maturity is not None
        for link in c.links
    )
    if not technique.preventable and not direct:
        status, exposure = "unpreventable", 1.0
    else:
        status = status_of(level, scale, mapped=bool(mapped))
        exposure = None if level is None else round(1 - level / scale, 4)
    return TechniqueResult(
        technique=technique,
        framework=framework,
        status=status,
        level=level,
        exposure=exposure,
        controls=tuple(control.id for control in mapped),
        uncovered=uncovered,
        observed=seen.get(technique.id, 0),
        detected=(detected or {}).get(technique.id, 0),
    )


def _rank(technique: TechniqueResult) -> tuple[float, int, float, str]:
    """Sort key, easiest first: most exposed, then seen in the logs, then most common."""
    exposure = -1.0 if technique.exposure is None else technique.exposure
    return (-exposure, -technique.observed, -technique.technique.weight, technique.technique.id)


def _framework(
    framework: Framework,
    controls: list[Control],
    levels: tuple[dict[str, float], dict[str, float]],
    scale: int,
    seen: dict[str, int],
    detected: dict[str, int] | None = None,
    rule: str = "strongest",
) -> FrameworkResult:
    evaluated = {
        technique.id: _evaluate(
            technique, framework.key, controls, levels, scale, seen, detected, rule
        )
        for technique in framework.techniques
    }
    stages = []
    blocked_at: str | None = None
    for stage in framework.stages:
        members = sorted(
            (r for r in evaluated.values() if stage.shortname in r.technique.stages), key=_rank
        )
        counts = {status: 0 for status in STATUSES}
        for member in members:
            counts[member.status] += 1
        step = _step(members)
        status = step.status if step else "unassessed"
        countered = tuple(
            sorted(
                (m for m in members if m.status in ("hindered", "partial")),
                key=lambda m: (-(m.level or 0), -m.technique.weight, m.technique.id),
            )
        )
        if status == "hindered" and blocked_at is None:
            blocked_at = stage.shortname
        stages.append(
            StageResult(
                stage=stage,
                techniques=tuple(members),
                counts=counts,
                facilitated_share=_share(members),
                step=step,
                status=status,
                observed=sum(member.observed for member in members),
                countered=countered,
            )
        )
    counts = {status: 0 for status in STATUSES}
    for result in evaluated.values():
        counts[result.status] += 1
    preventable = [
        r for r in evaluated.values() if r.status in ("facilitated", "partial", "hindered")
    ]
    weight = sum(r.technique.weight for r in preventable)
    # floor(x + 0.5), not round(): the page rounds halves up too.
    index = (
        math.floor(
            100 * sum(r.technique.weight * (r.exposure or 0) for r in preventable) / weight + 0.5
        )
        if weight
        else None
    )
    return FrameworkResult(
        framework=framework,
        stages=tuple(stages),
        blocked_at=blocked_at,
        exposure_index=index,
        counts=counts,
        assessed=len(preventable),
    )


def _step(members: list[TechniqueResult]) -> TechniqueResult | None:
    """What the easiest path takes at a stage (``members`` easiest first).

    A facilitated technique first, then one no control can prevent, then the least
    hindered. A stage is never shown as blocked while a technique of it has no control
    in place or unrated controls: nothing is known to stop the attacker there, so the
    path goes through that technique instead of the hindered one.
    """
    for wanted in (("facilitated",), ("unpreventable",), ("partial", "hindered")):
        for member in members:
            if member.status in wanted:
                if member.status == "hindered":
                    unknown = next(
                        (m for m in members if m.status in ("uncovered", "unassessed")), None
                    )
                    if unknown is not None:
                        return unknown
                return member
    return members[0] if members else None


def _share(members: list[TechniqueResult]) -> float | None:
    assessed = [m for m in members if m.status in ("facilitated", "partial", "hindered")]
    total = sum(m.technique.weight for m in assessed)
    if not total:
        return None
    facilitated = sum(m.technique.weight for m in assessed if m.status == "facilitated")
    return round(facilitated / total, 4)


def _priorities(
    questionnaire: Questionnaire,
    results: tuple[FrameworkResult, ...],
    scale: int,
    levels: tuple[dict[str, float], dict[str, float]],
    rule: str = "strongest",
) -> list[Priority]:
    target = target_level(scale)
    on_path = {stage.step.technique.id for result in results for stage in result.path if stage.step}
    techniques = {
        technique.technique.id: technique
        for result in results
        for stage in result.stages
        for technique in stage.techniques
    }
    priorities = []
    for control in questionnaire.controls:
        if control.maturity is None or control.maturity >= target:
            continue
        relieved = []
        gain = 0.0
        path_count = observed = 0
        raised = _raised(levels, control, target) if rule == "weakest" else levels
        for technique_id in sorted(techniques):
            technique = techniques[technique_id]
            if technique.status != "facilitated" or control.id not in technique.controls:
                continue
            if rule == "weakest" and (
                status_of(_technique_level(technique.technique, raised, rule), scale)
                == "facilitated"
            ):
                continue
            relieved.append(technique_id)
            factor = 1.0
            if technique_id in on_path:
                factor *= 2
                path_count += 1
            if technique.observed:
                factor *= 3
                observed += 1
            if set(technique.technique.stages) <= PRE_COMPROMISE:
                factor *= 0.5
            gain += technique.technique.weight * factor
        if relieved:
            priorities.append(
                Priority(
                    control=control,
                    target=target,
                    relieved=tuple(relieved),
                    on_path=path_count,
                    observed=observed,
                    gain=round(gain, 3),
                )
            )
    priorities.sort(key=lambda p: (-p.gain, -len(p.relieved), p.control.id))
    return priorities[:PRIORITY_LIMIT]
