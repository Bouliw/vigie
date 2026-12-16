"""Why a technique has its status: the chain from the questionnaire to the verdict.

For a technique, the explanation walks the chain the assessment followed, in
the order a reader checks it:

1. the questionnaire: for each control that counts, the question asked, the
   rating as written and the level it stands for, the assessor's comments, and
   where the control was read;
2. the link from the control to MITRE: who made it (the questionnaire, an
   expert, a review, an official mapping, Vigie's reading of the wording), its
   confidence and its review status;
3. the MITRE mitigation, with its link to the MITRE site, and its level (the
   most mature control implementing it); a mitigation that comes from an expert
   conviction, not from MITRE, says so, with the conviction's id and rationale;
4. the rule (strongest or weakest assessed mitigation) and the level it gives;
5. the status, and what it means;
6. the controls an expert relates to the threat as context only, which do not count.

The page builds the same chain in the browser (``_assess.js.j2``), live as
answers change; this module writes it in the JSON and Markdown reports.
"""

from __future__ import annotations

from typing import Any

from vigie.assess.engine import (
    EPSILON,
    FACILITATED_BELOW,
    HINDERED_FROM,
    STATUS_HINTS,
    STATUS_LABELS,
    Assessment,
    StageResult,
    TechniqueResult,
)
from vigie.assess.knowledge import parent_id
from vigie.assess.questionnaire import Control, Link

RULE_LABELS = {
    "strongest": "strongest counter-measure: as hard as its most mature assessed mitigation",
    "weakest": "weakest link: as hard as its least mature assessed mitigation",
}


def explain(assessment: Assessment, result: TechniqueResult) -> dict[str, Any]:
    """The chain behind ``result``, as plain JSON values."""
    technique = result.technique
    knowledge = assessment.knowledge
    controls = {c.id: c for c in assessment.questionnaire.controls}
    convictions = assessment.convictions
    mitigations = []
    for mitigation_id in technique.mitigations:
        info = knowledge.mitigations.get(mitigation_id) if knowledge else None
        implementing = [
            controls[cid] for cid in result.controls if mitigation_id in controls[cid].mitigations
        ]
        rated = [c.maturity for c in implementing if c.maturity is not None]
        conviction = None
        if mitigation_id in technique.extra and convictions is not None:
            found = convictions.for_pair(mitigation_id, technique.id)
            if found:
                conviction = {
                    "id": found[0].id,
                    "rationale": found[0].rationale,
                    "set": convictions.name,
                    "version": convictions.version,
                }
        mitigations.append(
            {
                "id": mitigation_id,
                "name": info.name if info else mitigation_id,
                "url": info.url if info else "",
                "source": "conviction" if mitigation_id in technique.extra else "mitre",
                "conviction": conviction,
                "level": max(rated) if rated else None,
                "controls": [_control(c, c.link(mitigation_id)) for c in implementing],
            }
        )
    direct = [
        _control(
            c,
            next(
                (
                    link
                    for link in c.links
                    if link.active and parent_id(link.target) == technique.id
                ),
                None,
            ),
        )
        for c in (controls[cid] for cid in result.controls)
        if any(parent_id(t) == technique.id for t in c.techniques)
    ]
    # Experts who relate a control to this threat without counting it as a counter-measure.
    context = [
        _control(c, link)
        for c in assessment.questionnaire.controls
        for link in c.links
        if link.relates and parent_id(link.target) == technique.id
    ]
    levels = [m["level"] for m in mitigations if m["level"] is not None]
    levels += [d["maturity"] for d in direct if d["maturity"] is not None]
    scale = assessment.scale
    return {
        "technique": {
            "id": technique.id,
            "name": technique.name,
            "url": technique.url,
            "framework": result.framework,
        },
        "status": result.status,
        "status_label": STATUS_LABELS[result.status],
        "meaning": STATUS_HINTS[result.status],
        "level": result.level,
        "scale": scale,
        "rule": assessment.rule,
        "rule_label": RULE_LABELS[assessment.rule],
        "computation": _computation(levels, result.level, assessment.rule, scale, result.status),
        "mitre_preventable": bool(set(technique.mitigations) - set(technique.extra)),
        "mitigations": mitigations,
        "direct": direct,
        "context": context,
        "via": list(technique.via),
        "detected": result.detected if assessment.detection is not None else None,
    }


def explain_stage(assessment: Assessment, stage: StageResult) -> dict[str, Any]:
    """Why a stage of the path goes through its technique, and what the controls do there."""
    return {
        "stage": stage.stage.name,
        "status": stage.status,
        "step": explain(assessment, stage.step) if stage.step else None,
        "countered": [
            {
                "id": t.technique.id,
                "name": t.technique.name,
                "status": t.status,
                "level": t.level,
                "controls": list(t.controls),
            }
            for t in stage.countered
        ],
    }


def _control(control: Control, link: Link | None) -> dict[str, Any]:
    return {
        "id": control.id,
        "title": control.title,
        "question": control.question,
        "rating": control.rating,
        "maturity": control.maturity,
        "comments": [[label, text] for label, text in control.comments],
        "location": control.location,
        "link": None
        if link is None
        else {
            "source": link.source,
            "status": link.status,
            "confidence": link.confidence,
            "confidence_label": link.confidence_label,
            "basis": link.basis,
            "ref": link.ref,
            "role": link.role,
        },
    }


def _computation(
    levels: list[float], level: float | None, rule: str, scale: int, status: str
) -> str:
    if status == "unpreventable":
        return "MITRE lists no preventive mitigation: no level, only detection counts."
    if level is None:
        return (
            "No control implements its mitigations."
            if status == "uncovered"
            else "Its controls are not rated."
        )
    shown = ", ".join(_fmt(v) for v in sorted(levels, reverse=True))
    pick = "min" if rule == "weakest" else "max"
    ratio = level / scale
    # The bands of status_of, with its tolerance, so the words always match the status.
    band = (
        f"below {FACILITATED_BELOW:.0%} of the scale"
        if ratio < FACILITATED_BELOW - EPSILON
        else f"from {HINDERED_FROM:.0%} of the scale"
        if ratio >= HINDERED_FROM - EPSILON
        else f"between {FACILITATED_BELOW:.0%} and {HINDERED_FROM:.0%} of the scale"
    )
    return (
        f"{pick}({shown}) = {_fmt(level)} on 0-{scale}, {ratio:.0%}: {band}, "
        f"so {STATUS_LABELS[status].lower()}."
    )


def _fmt(value: float) -> str:
    return f"{value:g}"
