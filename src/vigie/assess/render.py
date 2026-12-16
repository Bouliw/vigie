"""Write an assessment: the interactive HTML page, a Markdown summary, JSON results.

The page and the summary are written in English or in French (``lang``), with the texts
of ``vigie/i18n/assess.json``; the page switches language in the browser. The texts of
MITRE (technique, tactic and mitigation names and summaries) stay in English unless the
reader asks the page for their French translations. The JSON results do not depend on
the language: their keys and values are data.
"""

from __future__ import annotations

import json
import math
import re
from functools import partial
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from vigie.assess.engine import (
    FACILITATED_BELOW,
    HINDERED_FROM,
    STATUS_LABELS,
    STATUSES,
    Assessment,
    FrameworkResult,
)
from vigie.assess.knowledge import KnowledgeBase, Profile, default_knowledge
from vigie.assess.offense import SCOPE as AI_OFFENSE_SCOPE
from vigie.assess.offense import is_ai_offense
from vigie.assess.questionnaire import (
    COLUMNS,
    DEFAULT_SCALE,
    RATINGS,
    Control,
    Questionnaire,
    level_names,
)
from vigie.assess.suggest import raw_keywords
from vigie.demo import DEMOS
from vigie.i18n import DEFAULT_LANG, Texts, format_number, namespace, normalize_lang, text
from vigie.packs import Pack, template_values

OPEN_STATUSES = ("facilitated", "unpreventable")
NAMESPACES = ("common", "glossary", "assess")

# Titles Vigie gives a questionnaire itself, which the page shows in its language.
DEFAULT_TITLE = "Maturity assessment"
TITLE_KEYS = {
    DEFAULT_TITLE: "assess.title.default",
    # questionnaire.generic()
    "Generic questionnaire on the MITRE ATT&CK and ATLAS mitigations": "assess.title.generic",
    **{demo.title: f"assess.title.{demo.key or 'demo'}" for demo in DEMOS.values()},
}
SCOPE_KEYS = {
    "Enterprise": "enterprise",
    "AI systems": "ai_systems",
    AI_OFFENSE_SCOPE: "ai_offense",
}

# The words the engine writes, read back so that the page can say them in its language.
_USED_BY = re.compile(r"Used by (\d+) known groups?, campaigns? or software")
_ATLAS_USE = re.compile(
    r"(?:(feasible|demonstrated|realized)(?:, )?)?(?:employed in (\d+) case stud(?:y|ies))?",
    re.IGNORECASE,
)
_SOURCES = (
    (re.compile(r"the (\d+) detection rules shipped with Vigie"), "assess.source.shipped"),
    (re.compile(r"the (\d+) detection rules of (.+)"), "assess.source.custom"),
)
_WARNINGS = (
    (
        re.compile(r"row (\d+): control id (.+) appears twice, renamed"),
        "assess.warn.duplicate",
        ("row", "id"),
    ),
    (
        re.compile(
            r"row (\d+): maturity '(.*)' is neither a number nor a known rating, left unassessed"
        ),
        "assess.warn.rating",
        ("row", "value"),
    ),
    (
        re.compile(
            r'row (\d+): maturity "(.*)" is neither a number nor a known rating, left unassessed'
        ),
        "assess.warn.rating",
        ("row", "value"),
    ),
    (
        re.compile(r"row (\d+): maturity (\S+) is outside 0-(\d+), left unassessed"),
        "assess.warn.outside",
        ("row", "value", "scale"),
    ),
    (
        re.compile(
            r"row (\d+): control (.+) maps to no MITRE mitigation or technique, it does not count"
        ),
        "assess.warn.unmapped",
        ("row", "id"),
    ),
)

# Prose of the catalog: [[glossary_key]] or [[glossary_key|words]] becomes a button that
# explains the word (_shared.js.j2), [[@link|words]] a link. _assess.js.j2 does the same.
_MARK = re.compile(r"\[\[(@?[a-z_]+)(?:\|([^\]]+))?\]\]")
_BRACKET = "\x00"  # a "[" of the data, while the marks of the catalog are read
LINKS = {
    "attack_mitigations": "https://attack.mitre.org/mitigations/enterprise/",
    "atlas_mitigations": "https://atlas.mitre.org/mitigations",
}


def payload(
    questionnaire: Questionnaire,
    knowledge: KnowledgeBase | None = None,
    observed: dict[str, int] | None = None,
    generated_at: str = "",
    *,
    profile: Profile | None = None,
    detection: dict[str, int] | None = None,
    detection_source: str = "",
    baseline: Questionnaire | None = None,
    suggested: dict[str, list[dict[str, Any]]] | None = None,
    rule: str = "strongest",
) -> dict[str, Any]:
    """Everything the interactive page needs; it computes the assessment itself."""
    from vigie import __version__

    knowledge = knowledge or default_knowledge()
    title = questionnaire.title or DEFAULT_TITLE
    return {
        "meta": {
            "vigie_version": __version__,
            "generated_at": generated_at,
            "title": title,
            "title_key": TITLE_KEYS.get(title),
            "source": questionnaire.source,
            "scale": questionnaire.scale,
            "levels": list(level_names(questionnaire.scale)),
            "named_levels": questionnaire.scale == DEFAULT_SCALE,
            "facilitated_below": FACILITATED_BELOW,
            "hindered_from": HINDERED_FROM,
            "status_labels": STATUS_LABELS,
            "columns": {key: list(aliases) for key, aliases in COLUMNS.items()},
            "copyright": [framework.copyright for framework in knowledge.frameworks],
            "detection_source": detection_source,
            "detection_text": _detection_text(detection_source),
            "rule": rule,
            "ai_offense": is_ai_offense(knowledge),
            "ratings": dict(questionnaire.ratings),
            "rating_patterns": [[pattern, share] for pattern, share in RATINGS],
            "warning_texts": [_warning_text(warning) for warning in questionnaire.warnings],
        },
        "frameworks": [
            {
                "key": framework.key,
                "label": framework.label,
                "scope": framework.scope,
                "scope_key": SCOPE_KEYS.get(framework.scope),
                "version": framework.version,
                "stages": [
                    {
                        "id": stage.id,
                        "shortname": stage.shortname,
                        "name": stage.name,
                        "url": stage.url,
                        "summary": stage.summary,
                    }
                    for stage in framework.stages
                ],
                "techniques": [
                    {
                        "id": technique.id,
                        "name": technique.name,
                        "url": technique.url,
                        "summary": technique.summary,
                        "stages": list(technique.stages),
                        "mitigations": list(technique.mitigations),
                        "weight": technique.weight,
                        "prevalence": technique.prevalence,
                        "prev": _prevalence(technique.prevalence),
                        "preventable": technique.preventable,
                    }
                    for technique in framework.techniques
                ],
            }
            for framework in knowledge.frameworks
        ],
        "mitigations": {
            mitigation_id: {
                "name": m.name,
                "url": m.url,
                "framework": m.framework,
                "summary": m.summary,
            }
            for mitigation_id, m in knowledge.mitigations.items()
        },
        "controls": [_control(control, suggested) for control in questionnaire.controls],
        "observed": dict(sorted((observed or {}).items())),
        "warnings": list(questionnaire.warnings),
        "sectors": dict(knowledge.sectors),
        "groups": {
            group.id: {
                "name": group.name,
                "aliases": list(group.aliases),
                "url": group.url,
                "sectors": list(group.sectors),
                "techniques": list(group.techniques),
            }
            for group in knowledge.groups
        },
        "profile": (
            None
            if profile is None
            # A sector profile is kept as a sector, so the page can show it as one.
            else {
                "sector": profile.sector,
                "groups": [] if profile.sector else list(profile.groups),
                "label": profile.label,
            }
        ),
        "detection": None if detection is None else dict(sorted(detection.items())),
        "baseline": (
            None
            if baseline is None
            else {
                "title": baseline.title,
                "source": baseline.source,
                "controls": [_control(control) for control in baseline.controls],
            }
        ),
        "keywords": raw_keywords(),
    }


def _control(
    control: Control, suggested: dict[str, list[dict[str, Any]]] | None = None
) -> dict[str, Any]:
    data = {
        "id": control.id,
        "title": control.title,
        "domain": control.domain,
        "description": control.description,
        "mitigations": list(control.mitigations),
        "techniques": list(control.techniques),
        "maturity": control.maturity,
        "notes": control.notes,
    }
    if suggested and control.id in suggested:
        data["suggested"] = suggested[control.id]
    return data


def _prevalence(words: str) -> dict[str, Any] | None:
    """How common a technique is, as numbers: ``{"used": 12}`` or ``{"maturity", "cases"}``."""
    match = _USED_BY.fullmatch(words)
    if match:
        return {"used": int(match.group(1))}
    if words == "No known use recorded by MITRE":
        return {"used": 0}
    if words == "No case study yet":
        return {"maturity": "", "cases": 0}
    match = _ATLAS_USE.fullmatch(words)
    if match and (match.group(1) or match.group(2)):
        return {"maturity": (match.group(1) or "").lower(), "cases": int(match.group(2) or 0)}
    return None


def _detection_text(source: str) -> dict[str, Any] | None:
    """The detection rules the assessment was crossed with, as a text of the catalog."""
    for pattern, key in _SOURCES:
        match = pattern.fullmatch(source)
        if match:
            args: dict[str, Any] = {"n": int(match.group(1))}
            if match.lastindex and match.lastindex > 1:
                args["paths"] = match.group(2)
            return {"t": key, "a": args}
    return None


def _warning_text(warning: str) -> dict[str, Any] | None:
    """A warning of the questionnaire reader, as a text of the catalog."""
    for pattern, key, names in _WARNINGS:
        match = pattern.fullmatch(warning)
        if match:
            return {"t": key, "a": dict(zip(names, match.groups(), strict=True))}
    return None


def _resolve(texts: Texts, args: dict[str, Any]) -> dict[str, Any]:
    """Arguments of a text, those that are texts of the catalog (``{"t", "a"}``) written out."""
    out = {}
    for name, value in args.items():
        if isinstance(value, dict) and "t" in value:
            value = texts.tx(value["t"], **_resolve(texts, value.get("a", {})))
        elif isinstance(value, str):
            # Brackets of the data (a control's title) must not read as [[glossary]] marks.
            value = value.replace("[", _BRACKET)
        out[name] = value
    return out


def _prose(texts: Texts, key: str, **args: Any) -> Markup:
    """A text of the catalog with its glossary words and links, that the page writes again
    in another language (``data-prose``)."""
    body = texts.tx(key, **_resolve(texts, args))
    html = body if key.endswith("_html") else str(escape(body))
    known = namespace("glossary")[DEFAULT_LANG]

    def mark(match: re.Match[str]) -> str:
        name, words = match.group(1), match.group(2)
        if name.startswith("@"):
            url = LINKS.get(name[1:])
            if url is None:
                return words or ""
            return f'<a href="{url}" rel="noreferrer" target="_blank">{words or url}</a>'
        if f"{name}.def" not in known:
            return words or ""
        label = words if words is not None else str(escape(texts.tx(f"glossary.{name}.term")))
        return (
            f'<button type="button" class="term" data-term="{name}" '
            f'aria-expanded="false">{label}</button>'
        )

    data = json.dumps(args, ensure_ascii=False, separators=(",", ":"))
    return Markup(
        f'<span data-prose="{escape(key)}" data-prose-args="{escape(data)}">'
        f"{_MARK.sub(mark, html).replace(_BRACKET, '&#91;')}</span>"
    )


def _use_sources(texts: Texts, data: dict[str, Any]) -> None:
    """Embed the French of the MITRE texts, domains and sectors the page can show."""
    for framework in data["frameworks"]:
        for item in (*framework["stages"], *framework["techniques"]):
            texts.use_source(item["id"], "name")
            texts.use_source(item["id"], "summary")
    for mitigation_id in data["mitigations"]:
        texts.use_source(mitigation_id, "name")
        texts.use_source(mitigation_id, "summary")
    for key in data["sectors"]:
        texts.use_source(f"sector:{key}", "name")
    controls = [*data["controls"], *(data["baseline"] or {}).get("controls", [])]
    for domain in sorted({c["domain"] for c in controls if c["domain"]}):
        texts.use_source(f"domain:{domain}", "name")


def render_html(
    assessment: Assessment,
    knowledge: KnowledgeBase | None = None,
    lang: str = DEFAULT_LANG,
    pack: Pack | None = None,
) -> str:
    """The interactive page, written first in ``lang`` ("en" or "fr"); ``pack`` dresses it in
    an organization's colors, font and logo."""
    env = Environment(
        loader=PackageLoader("vigie.report", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    texts = Texts(lang, NAMESPACES)
    data = payload(
        assessment.questionnaire,
        knowledge or assessment.knowledge,
        assessment.observed,
        assessment.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        profile=assessment.profile,
        detection=assessment.detection,
        detection_source=assessment.detection_source,
        baseline=assessment.baseline.questionnaire if assessment.baseline else None,
        suggested=assessment.suggested,
        rule=assessment.rule,
    )
    _use_sources(texts, data)
    meta = data["meta"]
    detection = meta["detection_text"] or meta["detection_source"]
    template = env.get_template("assessment.html.j2")
    return template.render(
        meta=meta,
        payload=data,
        observed=bool(assessment.observed),
        prose=partial(_prose, texts),
        title_text=texts.tx(meta["title_key"]) if meta["title_key"] else meta["title"],
        target_level=_target_level(meta["scale"]),
        detection_arg=detection or {"t": "assess.source.default"},
        method_source=detection or {"t": "assess.source.method_default"},
        **template_values(pack),
        **texts.globals(),
    )


def _target_level(scale: int) -> Any:
    """The level the priorities raise controls to, as the page names it."""
    target = math.ceil(HINDERED_FROM * scale - 1e-9)
    if scale != DEFAULT_SCALE:
        return target
    return {"t": "assess.level.named", "a": {"n": target, "name": {"t": f"assess.level.{target}"}}}


def render_json(assessment: Assessment) -> str:
    return json.dumps(to_dict(assessment), indent=2, ensure_ascii=False) + "\n"


def to_dict(assessment: Assessment) -> dict[str, Any]:
    questionnaire = assessment.questionnaire
    return {
        "title": questionnaire.title,
        "source": questionnaire.source,
        "scale": questionnaire.scale,
        "generated_at": assessment.generated_at.isoformat(timespec="seconds"),
        "generated_by": f"Vigie {assessment.vigie_version}",
        "controls": {"total": len(questionnaire.controls), "answered": questionnaire.answered},
        "ratings": dict(questionnaire.ratings),
        "rule": assessment.rule,
        "ai_offense": is_ai_offense(assessment.knowledge),
        "frameworks": [_framework_dict(result) for result in assessment.frameworks],
        "priorities": [
            {
                "control": priority.control.id,
                "title": priority.control.title,
                "current": priority.control.maturity,
                "target": priority.target,
                "relieved": list(priority.relieved),
                "on_path": priority.on_path,
                "observed": priority.observed,
            }
            for priority in assessment.priorities
        ],
        "observed": assessment.observed,
        "observed_open": [t.technique.id for t in assessment.observed_open],
        "warnings": questionnaire.warnings,
        "unknown_ids": assessment.unknown_ids,
        "profile": (
            None
            if assessment.profile is None
            else {
                "label": assessment.profile.label,
                "sector": assessment.profile.sector,
                "groups": list(assessment.profile.groups),
            }
        ),
        "detection": (
            None
            if assessment.detection is None
            else {
                "source": assessment.detection_source,
                "blind_spots": [t.technique.id for t in assessment.blind_spots],
            }
        ),
        "comparison": (
            None
            if assessment.baseline is None
            else {
                "baseline": assessment.baseline.questionnaire.title,
                "frameworks": [
                    {
                        "key": change.key,
                        "exposure_index": [change.index_before, change.index_after],
                        "counts": {
                            status: [change.counts_before[status], change.counts_after[status]]
                            for status in STATUSES
                        },
                        "blocked_at": [change.blocked_before, change.blocked_after],
                        "improved": list(change.improved),
                        "worsened": list(change.worsened),
                    }
                    for change in assessment.comparison()
                ],
                "controls": [
                    {"control": control.id, "before": before, "after": after}
                    for control, before, after in assessment.changed_controls()
                ],
            }
        ),
    }


def _framework_dict(result: FrameworkResult) -> dict[str, Any]:
    framework = result.framework
    return {
        "key": framework.key,
        "name": framework.label,
        "scope": framework.scope,
        "version": framework.version,
        "exposure_index": result.exposure_index,
        "counts": result.counts,
        "blocked_at": result.blocked_at,
        "path": [
            {
                "stage": stage.stage.name,
                "technique": stage.step.technique.id if stage.step else None,
                "name": stage.step.technique.name if stage.step else None,
                "status": stage.status,
            }
            for stage in result.path
        ],
        "techniques": {
            technique.technique.id: {
                "status": technique.status,
                "level": technique.level,
                "controls": list(technique.controls),
                "observed": technique.observed,
                "detected": technique.detected,
            }
            for stage in result.stages
            for technique in stage.techniques
        },
    }


def render_markdown(assessment: Assessment, lang: str = DEFAULT_LANG) -> str:
    """A summary in Markdown, in ``lang`` ("en" or "fr"); MITRE's texts stay in English."""
    lang = normalize_lang(lang) or DEFAULT_LANG

    def tr(key: str, **args: Any) -> str:
        return text(f"assess.{key}", lang, **args)

    q = assessment.questionnaire
    title = q.title or DEFAULT_TITLE
    title = text(TITLE_KEYS[title], lang) if title in TITLE_KEYS else title
    lines = [f"# {title}", ""]
    lines.append(
        tr("md.answered", n=q.answered, total=len(q.controls), scale=q.scale)
        + " "
        + tr(
            "md.made",
            version=assessment.vigie_version,
            when=assessment.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        )
    )
    lines.append("")
    if q.ratings:
        read = ", ".join(f"{word} = {_level(level, lang)}" for word, level in q.ratings.items())
        lines.append(tr("md.ratings", list=read))
        lines.append("")
    if assessment.rule == "weakest":
        lines.append(tr("md.rule_weakest"))
        lines.append("")
    if is_ai_offense(assessment.knowledge):
        lines.append(tr("md.ai_offense"))
        lines.append("")
    if assessment.profile:
        profile = assessment.profile
        who = _profile_who(assessment, lang)
        lines.append(tr("md.profile", who=who, n=len(profile.groups)))
        lines.append("")
    lines.extend(_comparison_lines(assessment, lang))
    for result in assessment.frameworks:
        framework = result.framework
        scope = SCOPE_KEYS.get(framework.scope)
        scope_text = tr(f"scope.{scope}") if scope else framework.scope
        lines.append(f"## {framework.label} {framework.version} ({scope_text})")
        lines.append("")
        index = (
            tr("md.not_assessed")
            if result.exposure_index is None
            else tr("md.out_of_100", n=result.exposure_index)
        )
        counts = ", ".join(
            tr("md.count", status=tr(f"status.{s}"), n=result.counts[s]) for s in STATUSES
        )
        lines.append(tr("md.index", index=index, counts=counts))
        lines.append("")
        if result.blocked_at:
            stage = framework.stage(result.blocked_at)
            lines.append(tr("md.blocked", stage=stage.name if stage else result.blocked_at))
        else:
            lines.append(tr("md.open"))
        lines.append("")
        lines.append(tr("md.path_head"))
        lines.append("|---|---|---|")
        for stage in result.path:
            step = stage.step
            technique = f"{step.technique.id} {step.technique.name}" if step else "-"
            lines.append(f"| {stage.stage.name} | {technique} | {tr(f'status.{stage.status}')} |")
        lines.append("")
    if assessment.priorities:
        lines.append(f"## {tr('prio.title')}")
        lines.append("")
        for number, priority in enumerate(assessment.priorities, start=1):
            control = priority.control
            line = tr(
                "md.priority",
                rank=number,
                id=control.id,
                title=control.title,
                current=_level(control.maturity, lang),
                target=_level(priority.target, lang),
                n=len(priority.relieved),
            )
            if priority.on_path:
                line += tr("md.on_path", n=priority.on_path)
            if priority.observed:
                line += tr("md.seen", n=priority.observed)
            lines.append(line + ".")
        lines.append("")
    open_seen = assessment.observed_open
    if open_seen:
        lines.append(f"## {tr('md.seen_title')}")
        lines.append("")
        for technique in open_seen:
            lines.append(
                tr(
                    "md.seen_item",
                    id=technique.technique.id,
                    name=technique.technique.name,
                    n=technique.observed,
                    status=tr(f"status.{technique.status}").lower(),
                )
            )
        lines.append("")
    if assessment.detection is not None:
        lines.extend(_blind_spot_lines(assessment, lang))
    if q.warnings or assessment.unknown_ids:
        lines.append(f"## {tr('md.warnings')}")
        lines.append("")
        for warning in q.warnings:
            known = _warning_text(warning)
            lines.append("- " + (text(known["t"], lang, **known["a"]) if known else warning))
        if assessment.unknown_ids:
            lines.append(tr("md.unknown_ids", ids=", ".join(assessment.unknown_ids)))
        lines.append("")
    lines.append(tr("md.note"))
    return "\n".join(lines) + "\n"


def _profile_who(assessment: Assessment, lang: str) -> str:
    """Whose techniques the threat profile keeps, as a sentence says it."""
    profile = assessment.profile
    assert profile is not None
    knowledge = assessment.knowledge
    if profile.sector:
        sector = knowledge.sectors.get(profile.sector, profile.sector)
        return text("assess.profile.sector_inline", lang, sector=sector)
    names = sorted(
        (group.name for group in knowledge.groups if group.id in profile.groups), key=str.casefold
    )
    if len(names) <= 4:
        return ", ".join(names)
    return text("assess.profile.and_more", lang, names=", ".join(names[:4]), n=len(names) - 4)


BLIND_SPOT_LIMIT = 25


def _source_text(assessment: Assessment, lang: str) -> str:
    known = _detection_text(assessment.detection_source)
    if known:
        return text(known["t"], lang, **known["a"])
    return assessment.detection_source or text("assess.source.default", lang)


def _blind_spot_lines(assessment: Assessment, lang: str = DEFAULT_LANG) -> list[str]:
    spots = assessment.blind_spots
    source = _source_text(assessment, lang)
    lines = [f"## {text('assess.blind.title', lang)}", ""]
    if not spots:
        lines += [text("assess.md.blind_all", lang, source=source), ""]
        return lines
    lines.append(text("assess.md.blind_intro", lang, n=len(spots), source=source))
    lines.append("")
    ranked = sorted(spots, key=lambda t: (-t.technique.weight, t.technique.id))
    for technique in ranked[:BLIND_SPOT_LIMIT]:
        status = text(f"assess.status.{technique.status}", lang).lower()
        lines.append(
            text(
                "assess.md.blind_item",
                lang,
                id=technique.technique.id,
                name=technique.technique.name,
                status=status,
            )
        )
    if len(ranked) > BLIND_SPOT_LIMIT:
        lines.append(text("assess.md.and_more", lang, n=len(ranked) - BLIND_SPOT_LIMIT))
    lines.append("")
    return lines


def _comparison_lines(assessment: Assessment, lang: str = DEFAULT_LANG) -> list[str]:
    if assessment.baseline is None:
        return []
    title = assessment.baseline.questionnaire.title or text("assess.since.previous", lang)
    lines = [f"## {text('assess.since.title', lang, title=title)}", ""]
    for change in assessment.comparison():
        delta = change.index_change
        index = (
            text("assess.md.not_comparable", lang)
            if delta is None
            else text(
                "assess.md.index_change",
                lang,
                before=change.index_before,
                after=change.index_after,
                delta=f"{delta:+d}",
            )
        )
        lines.append(
            text(
                "assess.md.since_line",
                lang,
                fw=change.label,
                index=index,
                before=change.counts_before["facilitated"],
                after=change.counts_after["facilitated"],
                improved=len(change.improved),
                worsened=len(change.worsened),
            )
        )
    changed = assessment.changed_controls()
    if changed:
        lines.append("")
        lines.append(text("assess.md.controls_head", lang))
        lines.append("|---|---|---|")
        for control, before, after in changed:
            lines.append(
                f"| {control.id} {control.title} | {_level(before, lang)} | {_level(after, lang)} |"
            )
    lines.append("")
    return lines


def _level(value: float | None, lang: str = DEFAULT_LANG) -> str:
    if value is None:
        return "-"
    return format_number(value, lang) if lang != DEFAULT_LANG else f"{value:g}"
