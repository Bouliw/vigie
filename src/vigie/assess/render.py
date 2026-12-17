"""Write an assessment: the interactive HTML page, a Markdown summary, JSON results.

The page and the summary are written in English or in French (``lang``), with the texts
of ``vigie/i18n/assess.json``; the page switches language in the browser. The texts of
MITRE (technique, tactic and mitigation names and summaries) stay in English unless the
reader asks the page for their French translations. The JSON results do not depend on
the language: their keys and values are data.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from functools import partial
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from vigie.assess.engine import (
    EPSILON,
    FACILITATED_BELOW,
    HINDERED_FROM,
    STATUS_HINTS,
    STATUS_LABELS,
    STATUSES,
    Assessment,
    FrameworkResult,
)
from vigie.assess.explain import RULE_LABELS, explain_stage
from vigie.assess.knowledge import Framework, KnowledgeBase, Profile, default_knowledge
from vigie.assess.links import CONFIDENCE as LINK_CONFIDENCE
from vigie.assess.links import LinkRecord, accuracy, record_rows
from vigie.assess.offense import SCOPE as AI_OFFENSE_SCOPE
from vigie.assess.offense import ai_offense, is_ai_offense
from vigie.assess.questionnaire import (
    COMMENT_COLUMNS,
    DEFAULT_SCALE,
    EXACT_ONLY,
    QUESTION_COLUMNS,
    RATINGS,
    Control,
    Link,
    Questionnaire,
    generic,
    level_names,
    normalized_columns,
)
from vigie.assess.suggest import merge_keywords, raw_keywords
from vigie.assess.trace import SHORT, fingerprint
from vigie.demo import DEMOS
from vigie.i18n import DEFAULT_LANG, Texts, format_number, namespace
from vigie.packs import Pack, encode, template_values, texts_of
from vigie.packs.theme import default_theme, report_theme
from vigie.report.render import md
from vigie.schemas import ASSESSMENT_FORMAT, ASSESSMENT_SUMMARY_FORMAT

MODES = ("file", "app", "web")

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
    convictions: Any = None,
    trace: dict[str, Any] | None = None,
    pack: Pack | None = None,
    library: list[LinkRecord] | None = None,
    mode: str = "file",
    references: bool = True,
) -> dict[str, Any]:
    """Everything the interactive page needs; it computes the assessment itself.

    ``pack`` brings the theme of the client report, the questionnaires, the presets and
    the downloads of a team; ``library`` the links people validated, which the page
    applies to a questionnaire it reads (the pack's library comes first). Without
    ``references`` (``vigie assess --no-references``), the official framework mappings
    kept in either stay out, as they stay out of the assessment. ``mode`` says where the
    page runs: a file written by ``vigie assess``, the app, or a web server (``vigie
    web``).
    """
    from vigie import __version__

    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    knowledge = knowledge or default_knowledge()
    title = questionnaire.title or DEFAULT_TITLE
    offense = is_ai_offense(knowledge)
    mitigations = dict(knowledge.mitigations)
    variants: dict[str, Any] = {}
    if pack is not None and any(framework.key == "atlas" for framework in knowledge.frameworks):
        # The ATLAS of attacks augmented by AI and the whole one, for a preset to switch.
        other = default_knowledge() if offense else ai_offense(knowledge)
        mitigations.update(other.mitigations)
        mine = _framework(knowledge.framework("atlas"))
        theirs = _framework(other.framework("atlas"))
        variants = {
            "atlas": {
                "default": theirs if offense else mine,
                "ai_offense": mine if offense else theirs,
            }
        }
    records = [*(pack.library if pack is not None else ()), *(library or ())]
    if not references:
        records = [record for record in records if record.source != "reference"]
    return {
        "meta": {
            "vigie_version": __version__,
            "generated_at": generated_at,
            "title": title,
            "title_key": _title_key(title, pack),
            "source": questionnaire.source,
            "scale": questionnaire.scale,
            "levels": list(level_names(questionnaire.scale)),
            "named_levels": questionnaire.scale == DEFAULT_SCALE,
            "facilitated_below": FACILITATED_BELOW,
            "hindered_from": HINDERED_FROM,
            "status_labels": STATUS_LABELS,
            "status_hints": STATUS_HINTS,
            "rule_labels": RULE_LABELS,
            "confidence": dict(LINK_CONFIDENCE),
            "columns": {key: list(aliases) for key, aliases in normalized_columns().items()},
            "exact_only": sorted(EXACT_ONLY),
            "question_columns": list(QUESTION_COLUMNS),
            "comment_columns": list(COMMENT_COLUMNS),
            "trace": trace,
            "convictions": None if convictions is None else convictions.to_dict(),
            "accuracy": accuracy(questionnaire, knowledge).to_dict(),
            "copyright": [framework.copyright for framework in knowledge.frameworks],
            "detection_source": detection_source,
            "detection_text": _detection_text(detection_source),
            "rule": rule,
            "ai_offense": offense,
            "ratings": dict(questionnaire.ratings),
            "rating_patterns": [[pattern, share] for pattern, share in RATINGS],
            "warning_texts": [_warning_text(warning) for warning in questionnaire.warnings],
            "mode": mode,
        },
        "frameworks": [_framework(framework) for framework in knowledge.frameworks],
        "variants": variants,
        "mitigations": {
            mitigation_id: {
                "name": m.name,
                "url": m.url,
                "framework": m.framework,
                "summary": m.summary,
            }
            for mitigation_id, m in mitigations.items()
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
                "scale": baseline.scale,
                "controls": [_control(control) for control in baseline.controls],
            }
        ),
        "keywords": merge_keywords(raw_keywords(), pack.keywords if pack else None),
        "library": record_rows(records),
        # The client report's part of the theme: the pages' is in their style sheet.
        "theme": (pack.report_theme() if pack is not None else report_theme(default_theme())),
        "pack": pack.describe() if pack is not None else None,
        "templates": _templates(pack),
        "downloads": [
            {
                "title": item.title,
                "name": item.name,
                "type": item.media_type,
                "description": item.description,
                "data": encode(item.data),
            }
            for item in (pack.downloads if pack is not None else ())
        ],
    }


def _framework(framework: Framework) -> dict[str, Any]:
    return {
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
                # Without the expert convictions: MITRE's own view.
                "preventable_mitre": bool(set(technique.mitigations) - set(technique.extra)),
                "extra": list(technique.extra),
                "via": list(technique.via),
            }
            for technique in framework.techniques
        ],
    }


def _title_key(title: str, pack: Pack | None) -> str | None:
    """The key of a title the page can say in its language: Vigie's own, or a pack's."""
    if title in TITLE_KEYS:
        return TITLE_KEYS[title]
    for item in pack.questionnaires if pack is not None else ():
        if item.title == title:
            return f"pack.questionnaires.{item.id}.title"
    return None


def _templates(pack: Pack | None) -> list[dict[str, Any]]:
    """The questionnaires the page can start from, with a pack: the generic one, then the
    pack's (none without a pack)."""
    if pack is None:
        return []
    base = generic()
    found = [
        {
            "id": "generic",
            "title": base.title,
            "description": "",
            "scale": base.scale,
            "controls": [_control(control) for control in base.controls],
        }
    ]
    for item in pack.questionnaires if pack is not None else ():
        found.append(
            {
                "id": item.id,
                "title": item.title,
                "description": item.description,
                "scale": item.questionnaire.scale,
                "controls": [_control(control) for control in item.questionnaire.controls],
            }
        )
    return found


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
        "question": control.question,
        "rating": control.rating,
        "comments": [[label, text] for label, text in control.comments],
        "location": control.location,
        "links": [_link(link) for link in control.links],
        "standby": [_link(link) for link in control.standby],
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
    variants = [v for kinds in data["variants"].values() for v in kinds.values()]
    for framework in (*data["frameworks"], *variants):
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


def _link(link: Link) -> dict[str, Any]:
    data = {
        "target": link.target,
        "source": link.source,
        "status": link.status,
        "confidence": link.confidence,
        "basis": link.basis,
        "ref": link.ref,
        "role": link.role,
    }
    # A mapping library's review: only when it says something.
    for key in ("validated_by", "validated_on", "notes"):
        if getattr(link, key):
            data[key] = getattr(link, key)
    return data


def trace_of(assessment: Assessment) -> dict[str, Any]:
    """What the assessment was made from, and the fingerprint of its results."""
    knowledge = assessment.knowledge or default_knowledge()
    base = (
        assessment.trace.to_dict() if assessment.trace is not None else {"inputs": [], "rules": {}}
    )
    versions = {f.key: f.version for f in knowledge.frameworks}
    return {
        "vigie": assessment.vigie_version,
        "attack": versions.get("attack", ""),
        "atlas": versions.get("atlas", ""),
        "rule": assessment.rule,
        "ai_offense": is_ai_offense(knowledge),
        "profile": assessment.profile.label if assessment.profile else None,
        "inputs": base["inputs"],
        "rules": base["rules"],
        "convictions": (
            None
            if assessment.convictions is None
            else {
                "name": assessment.convictions.name,
                "version": assessment.convictions.version,
                "sha256": assessment.convictions.sha256,
            }
        ),
        "fingerprint": fingerprint(_results(assessment)),
        "short": SHORT,
    }


def _results(assessment: Assessment) -> dict[str, Any]:
    """The results alone, for the fingerprint: no title, no date, no free text."""
    return {
        "scale": assessment.scale,
        "rule": assessment.rule,
        "frameworks": [
            {
                "key": r.framework.key,
                "version": r.framework.version,
                "index": r.exposure_index,
                "counts": r.counts,
                "blocked_at": r.blocked_at,
                "path": [
                    [s.stage.shortname, s.step.technique.id if s.step else None] for s in r.path
                ],
                "techniques": {
                    t.technique.id: [t.status, t.level, list(t.controls)]
                    for stage in r.stages
                    for t in stage.techniques
                },
            }
            for r in assessment.frameworks
        ],
        "priorities": [[p.control.id, p.target, list(p.relieved)] for p in assessment.priorities],
        "controls": [
            [c.id, c.maturity, list(c.mitigations), list(c.techniques)]
            for c in assessment.questionnaire.controls
        ],
    }


def render_html(
    assessment: Assessment,
    knowledge: KnowledgeBase | None = None,
    lang: str = DEFAULT_LANG,
    pack: Pack | None = None,
    library: list[LinkRecord] | None = None,
    mode: str = "file",
    references: bool = True,
) -> str:
    """The interactive page, written first in ``lang``; ``pack`` dresses it in an
    organization's colors, font and logo, and brings its languages, questionnaires, presets,
    downloads and mapping library. ``mode`` and ``references``: see :func:`payload`."""
    env = Environment(
        loader=PackageLoader("vigie.report", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    texts = Texts(lang, NAMESPACES, **texts_of(pack))
    # A NaN or an infinity would make the page's data unreadable: refuse it here instead.
    env.policies["json.dumps_kwargs"] = {"sort_keys": True, "allow_nan": False}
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
        convictions=assessment.convictions,
        trace=trace_of(assessment),
        pack=pack,
        library=library,
        mode=mode,
        references=references,
    )
    _use_sources(texts, data)
    meta = data["meta"]
    detection = meta["detection_text"] or meta["detection_source"]
    template = env.get_template("assessment.html.j2")
    html = template.render(
        meta=meta,
        payload=data,
        observed=bool(assessment.observed),
        prose=partial(_prose, texts),
        title_text=texts.tx(meta["title_key"]) if meta["title_key"] else meta["title"],
        target_level=_target_level(meta["scale"]),
        detection_arg=detection or {"t": "assess.source.default"},
        method_source=detection or {"t": "assess.source.method_default"},
        csp_script=CSP_MARK,
        **template_values(pack),
        **texts.globals(),
    )
    return with_script_hashes(html)


def _target_level(scale: int) -> Any:
    """The level the priorities raise controls to, as the page names it."""
    target = math.ceil(HINDERED_FROM * scale - 1e-9)
    if scale != DEFAULT_SCALE:
        return target
    return {"t": "assess.level.named", "a": {"n": target, "name": {"t": f"assess.level.{target}"}}}


CSP_MARK = "vigie-script-hashes"
# The scripts of the page itself, by id (assessment.html.j2), and its JSON data block.
PAGE_SCRIPTS = ("vigie-boot", "vigie-shared", "vigie-restitution", "vigie-page")
# Its JSON blocks: the data, the catalog of texts, the French of MITRE's texts.
DATA_BLOCKS = frozenset(
    f'type="application/json" id="{name}"' for name in ("vigie-data", "vigie-i18n", "vigie-sources")
)
# An end tag ends a script whatever follows its name, as in a browser ("</script foo>").
_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\b[^>]*>", re.S | re.I)


def script_hashes(html: str) -> list[str]:
    """The CSP sources of the page's own scripts, in order.

    Raises ValueError when ``html`` holds any other script element (another id, other
    attributes, a page script twice, a tag left open): the page is then not written,
    rather than allowing a script that came in with its data.
    """
    hashes, seen = [], set()
    found = _SCRIPT.findall(html)
    if len(found) != len(re.findall(r"<script\b", html, re.I)):
        raise ValueError("the page holds a script element that is not closed")
    for attributes, body in found:
        attributes = " ".join(attributes.split())
        if attributes in DATA_BLOCKS:
            continue
        own = re.fullmatch(r'id="([a-z-]+)"', attributes)
        if own is None or own.group(1) not in PAGE_SCRIPTS or own.group(1) in seen:
            raise ValueError("the page holds a script that is not its own")
        seen.add(own.group(1))
        digest = hashlib.sha256(body.encode("utf-8")).digest()
        hashes.append("'sha256-" + base64.b64encode(digest).decode() + "'")
    return hashes


def with_script_hashes(html: str) -> str:
    """Replace the mark of the CSP with the hash of each of the page's own scripts.

    The page holds data from files (control titles, a pack's translations). Only the
    scripts the template writes, known by their ids, are hashed, and a page that holds
    any other script element is refused (``script_hashes``): even if some data were
    ever written as markup by mistake, a script it carried would not run.
    """
    if CSP_MARK not in html:
        return html
    return html.replace(CSP_MARK, " ".join(script_hashes(html)), 1)


def render_json(assessment: Assessment) -> str:
    return json.dumps(to_dict(assessment), indent=2, ensure_ascii=False) + "\n"


def to_dict(assessment: Assessment) -> dict[str, Any]:
    """The assessment as JSON: version 1 of the format, documented in docs/json-output.md.

    Within version 1 fields are only added, never removed, renamed or retyped, and
    ``src/vigie/schemas/assessment-1.schema.json`` validates every document.
    """
    questionnaire = assessment.questionnaire
    return {
        "schema": ASSESSMENT_FORMAT,
        "title": questionnaire.title,
        "source": questionnaire.source,
        "scale": questionnaire.scale,
        "generated_at": assessment.generated_at.isoformat(timespec="seconds"),
        "generated_by": f"Vigie {assessment.vigie_version}",
        "trace": trace_of(assessment),
        "controls": {"total": len(questionnaire.controls), "answered": questionnaire.answered},
        "statuses": {status: STATUS_HINTS[status] for status in STATUSES},
        "convictions": (
            None if assessment.convictions is None else assessment.convictions.to_dict()
        ),
        "accuracy": accuracy(questionnaire, assessment.knowledge or default_knowledge()).to_dict(),
        "ratings": dict(questionnaire.ratings),
        "rule": assessment.rule,
        "ai_offense": is_ai_offense(assessment.knowledge),
        "frameworks": [_framework_dict(result, assessment) for result in assessment.frameworks],
        "priorities": [
            {
                "control": priority.control.id,
                "title": priority.control.title,
                "current": priority.control.maturity,
                "target": priority.target,
                "relieved": list(priority.relieved),
                "on_path": priority.on_path,
                "observed": priority.observed,
                "gain": priority.gain,
            }
            for priority in assessment.priorities
        ],
        "observed": dict(sorted(assessment.observed.items())),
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
                        "newly_assessed": list(change.newly_assessed),
                        "no_longer_assessed": list(change.no_longer_assessed),
                    }
                    for change in assessment.comparison()
                ],
                "controls": [
                    {"control": control.id, "before": before, "after": after}
                    for control, before, after in assessment.changed_controls()
                ],
            }
        ),
        "suggested": {
            control_id: [dict(item) for item in found]
            for control_id, found in assessment.suggested.items()
        },
    }


def summary_dict(assessment: Assessment) -> dict[str, Any]:
    """The summary subset of :func:`to_dict`: everything but each framework's techniques
    and the explanation of each step of its path.

    Its format is ``vigie-assessment-summary/1``, the one the MCP server returns by
    default; the per-technique map and the explanations are what make the full document
    large.
    """
    data = to_dict(assessment)
    data["schema"] = ASSESSMENT_SUMMARY_FORMAT
    for framework in data["frameworks"]:
        del framework["techniques"]
        for step in framework["path"]:
            del step["why"]  # the explanation of each step: the explain tool gives it
    return data


def _framework_dict(result: FrameworkResult, assessment: Assessment) -> dict[str, Any]:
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
                "why": explain_stage(assessment, stage),
                "stage_id": stage.stage.id,
                "stage_shortname": stage.stage.shortname,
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
                "name": technique.technique.name,
            }
            for stage in result.stages
            for technique in stage.techniques
        },
    }


def render_markdown(
    assessment: Assessment, lang: str = DEFAULT_LANG, pack: Pack | None = None
) -> str:
    """A summary in Markdown, in ``lang`` ("en", "fr", or a language ``pack`` adds), with
    the pack's words where it gives them, as the page has them; MITRE's texts stay in
    English.

    Text that comes from the questionnaire or a file (titles, ids, ratings, warnings) is
    escaped with :func:`md`, so it cannot open a link, an image or a table of its own."""
    texts = Texts(lang, NAMESPACES, **texts_of(pack))
    lang = texts.lang

    def tr(key: str, **args: Any) -> str:
        return texts.tx(f"assess.{key}", **args)

    q = assessment.questionnaire
    title = q.title or DEFAULT_TITLE
    key = _title_key(title, pack)
    title = texts.tx(key) if key else title
    lines = [f"# {md(title)}", ""]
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
    lines.extend(_trace_lines(trace_of(assessment), texts))
    if q.ratings:
        read = ", ".join(f"{md(word)} = {_level(level, lang)}" for word, level in q.ratings.items())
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
        who = _profile_who(assessment, texts)
        lines.append(tr("md.profile", who=md(who), n=len(profile.groups)))
        lines.append("")
    if assessment.convictions is not None:
        conv = assessment.convictions
        lines.append(
            tr(
                "md.convictions",
                name=md(f"{conv.name} {conv.version}".strip()),
                n=len([c for c in conv.items if c.enabled]),
            )
        )
        lines.append("")
    lines.extend(_comparison_lines(assessment, texts))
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
        lines.append(tr("md.path_head_also"))
        lines.append("|---|---|---|---|")
        for stage in result.path:
            step = stage.step
            technique = f"{step.technique.id} {md(step.technique.name)}" if step else "-"
            also = ", ".join(
                f"{t.technique.id} ({tr(f'status.{t.status}').lower()})"
                for t in stage.countered[:4]
                if t is not step
            )
            status = tr(f"status.{stage.status}")
            lines.append(f"| {md(stage.stage.name)} | {technique} | {status} | {also or '-'} |")
        lines.append("")
        lines.extend(_why_lines(assessment, result, texts))
    if assessment.priorities:
        lines.append(f"## {tr('prio.title')}")
        lines.append("")
        lines.append(tr("md.prio_why_weakest" if assessment.rule == "weakest" else "md.prio_why"))
        lines.append("")
        for number, priority in enumerate(assessment.priorities, start=1):
            control = priority.control
            line = tr(
                "md.priority",
                rank=number,
                id=md(control.id),
                title=md(control.title),
                current=_level(control.maturity, lang),
                target=_level(priority.target, lang),
                n=len(priority.relieved),
            )
            if priority.on_path:
                line += tr("md.on_path", n=priority.on_path)
            if priority.observed:
                line += tr("md.seen", n=priority.observed)
            line += tr(
                "md.priority_weight",
                weight=_level(priority.gain, lang),
                ids=", ".join(priority.relieved),
            )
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
                    name=md(technique.technique.name),
                    n=technique.observed,
                    status=tr(f"status.{technique.status}").lower(),
                )
            )
        lines.append("")
    if assessment.detection is not None:
        lines.extend(_blind_spot_lines(assessment, texts))
    if q.warnings or assessment.unknown_ids:
        lines.append(f"## {tr('md.warnings')}")
        lines.append("")
        for warning in q.warnings:
            known = _warning_text(warning)
            lines.append("- " + md(texts.tx(known["t"], **known["a"]) if known else warning))
        if assessment.unknown_ids:
            lines.append(tr("md.unknown_ids", ids=", ".join(md(i) for i in assessment.unknown_ids)))
        lines.append("")
    lines.append(f"## {tr('md.statuses_title')}")
    lines.append("")
    lines.extend(f"- **{tr(f'status.{s}')}**: {tr(f'hint.{s}')}" for s in STATUSES)
    lines.append("")
    lines.append(tr("md.note"))
    return "\n".join(lines) + "\n"


def _profile_who(assessment: Assessment, texts: Texts) -> str:
    """Whose techniques the threat profile keeps, as a sentence says it."""
    profile = assessment.profile
    assert profile is not None
    knowledge = assessment.knowledge
    if profile.sector:
        sector = knowledge.sectors.get(profile.sector, profile.sector)
        return texts.tx("assess.profile.sector_inline", sector=sector)
    names = sorted(
        (group.name for group in knowledge.groups if group.id in profile.groups), key=str.casefold
    )
    if len(names) <= 4:
        return ", ".join(names)
    return texts.tx("assess.profile.and_more", names=", ".join(names[:4]), n=len(names) - 4)


# The names of the rule sets and data in the trace, as the summary says them.
TRACE_RULE_KEYS = {
    "generic questionnaire": "generic",
    "AI-augmented attacks profile": "ai_offense",
    "framework mappings": "references",
    "wording rules": "wording",
    "detection rules": "detection",
}
_RULES_COUNT = re.compile(r"(\d+) rules, (.+)")


def _trace_lines(trace: dict[str, Any], texts: Texts) -> list[str]:
    def tr(key: str, **args: Any) -> str:
        return texts.tx(f"assess.{key}", **args)

    lines = [f"## {tr('md.trace_title')}", ""]
    lines.append(
        tr("md.trace_versions", vigie=trace["vigie"], attack=trace["attack"], atlas=trace["atlas"])
    )
    lines.append(tr("md.trace_rule", rule=tr(f"md.rule_label_{trace['rule']}")))
    for item in trace["inputs"]:
        role = tr(f"md.trace_role_{item['role']}")
        lines.append(tr("md.trace_input", role=role, name=md(item["name"]), sha=item["sha256"]))
    for name, value in trace["rules"].items():
        key = TRACE_RULE_KEYS.get(name)
        label = tr(f"md.trace_rules_{key}") if key else name[:1].upper() + name[1:]
        count = _RULES_COUNT.fullmatch(value) if key == "detection" else None
        shown = (
            tr("md.trace_rules_count", n=int(count.group(1)), digest=count.group(2))
            if count
            else value
        )
        lines.append(tr("md.trace_rules_line", label=label, value=shown))
    if trace["convictions"]:
        conv = trace["convictions"]
        lines.append(
            tr(
                "md.trace_convictions",
                name=md(f"{conv['name']} {conv['version']}".strip()),
                sha=conv["sha256"],
            )
        )
    lines.append(tr("md.trace_fingerprint", fp=trace["fingerprint"]))
    lines.append("")
    return lines


def _computation_text(why: dict[str, Any], texts: Texts) -> str:
    """The sentence of explain()'s computation, in the language of ``texts``."""
    lang = texts.lang

    def tr(key: str, **args: Any) -> str:
        return texts.tx(f"assess.{key}", **args)

    status = why["status"]
    if status == "unpreventable":
        return tr("md.calc_unpreventable")
    level = why["level"]
    if level is None:
        return tr("md.calc_uncovered" if status == "uncovered" else "md.calc_unrated")
    levels = [m["level"] for m in why["mitigations"] if m["level"] is not None]
    levels += [d["maturity"] for d in why["direct"] if d["maturity"] is not None]
    scale = why["scale"]
    ratio = level / scale
    pct = lambda value: _percent(value, texts)  # noqa: E731
    band = (
        tr("md.band_below", pct=pct(FACILITATED_BELOW))
        if ratio < FACILITATED_BELOW - EPSILON
        else tr("md.band_from", pct=pct(HINDERED_FROM))
        if ratio >= HINDERED_FROM - EPSILON
        else tr("md.band_between", low=pct(FACILITATED_BELOW), high=pct(HINDERED_FROM))
    )
    return tr(
        "md.calc",
        pick="min" if why["rule"] == "weakest" else "max",
        levels=", ".join(_level(v, lang) for v in sorted(levels, reverse=True)),
        level=_level(level, lang),
        scale=scale,
        pct=pct(ratio),
        band=band,
        status=tr(f"status.{status}").lower(),
    )


def _percent(value: float, texts: Texts) -> str:
    return texts.tx("assess.md.pct", n=round(100 * value))


def _why_lines(assessment: Assessment, result: FrameworkResult, texts: Texts) -> list[str]:
    """Why each stage of the path takes its technique: from the questionnaire to the status."""
    lang = texts.lang

    def tr(key: str, **args: Any) -> str:
        return texts.tx(f"assess.{key}", **args)

    lines = [f"### {tr('md.why_title', fw=result.framework.label)}", ""]
    for stage in result.path:
        step = stage.step
        if step is None:
            continue
        why = explain_stage(assessment, stage)["step"]
        lines.append(
            tr(
                "md.why_stage",
                stage=md(stage.stage.name),
                id=step.technique.id,
                name=md(step.technique.name),
                status=tr(f"status.{why['status']}").lower(),
                computation=_computation_text(why, texts),
            )
        )
        for mitigation in why["mitigations"]:
            if not mitigation["controls"]:
                continue
            origin = (
                tr("md.origin_conviction", id=md(mitigation["conviction"]["id"]))
                if mitigation["source"] == "conviction" and mitigation["conviction"]
                else "MITRE"
            )
            level = (
                tr("md.level_not_rated")
                if mitigation["level"] is None
                else tr("md.level_n", n=_level(mitigation["level"], lang))
            )
            lines.append(
                tr(
                    "md.why_mitigation",
                    id=mitigation["id"],
                    name=md(mitigation["name"]),
                    origin=origin,
                    level=level,
                )
            )
            for control in mitigation["controls"]:
                link = control["link"] or {}
                rated = (
                    tr("md.level_not_rated")
                    if control["maturity"] is None
                    else tr(
                        "md.rated",
                        rating=md(control["rating"] or _level(control["maturity"], lang)),
                        n=_level(control["maturity"], lang),
                    )
                )
                source = link.get("source", "questionnaire")
                lines.append(
                    tr(
                        "md.why_control",
                        id=md(control["id"]),
                        title=md(control["title"]),
                        rated=rated,
                        made=tr(f"md.made_{source}") if source in SOURCE_KEYS else md(source),
                        review=tr(f"md.review_{link.get('status', 'validated')}"),
                        pct=round(100 * link.get("confidence", 1)),
                    )
                )
        uncovered = [m["id"] for m in why["mitigations"] if not m["controls"]]
        if uncovered and step.status != "unpreventable":
            lines.append(tr("md.why_uncovered", ids=", ".join(uncovered)))
        if why["context"]:
            related = ", ".join(sorted({md(c["id"]) for c in why["context"]}))
            lines.append(tr("md.why_context", ids=related))
        countered = [t for t in stage.countered if t is not step][:4]
        if countered:
            shown = ", ".join(
                f"{t.technique.id} {md(t.technique.name)} ({tr(f'status.{t.status}').lower()})"
                for t in countered
            )
            lines.append(tr("md.why_hinder", list=shown))
        lines.append("")
    return lines


SOURCE_KEYS = ("questionnaire", "expert", "library", "reference", "wording")
BLIND_SPOT_LIMIT = 25


def _source_text(assessment: Assessment, texts: Texts) -> str:
    known = _detection_text(assessment.detection_source)
    if known:
        args = dict(known["a"])
        if "paths" in args:
            args["paths"] = md(args["paths"])
        return texts.tx(known["t"], **args)
    return md(assessment.detection_source) or texts.tx("assess.source.default")


def _blind_spot_lines(assessment: Assessment, texts: Texts) -> list[str]:
    spots = assessment.blind_spots
    source = _source_text(assessment, texts)
    lines = [f"## {texts.tx('assess.blind.title')}", ""]
    if not spots:
        lines += [texts.tx("assess.md.blind_all", source=source), ""]
        return lines
    lines.append(texts.tx("assess.md.blind_intro", n=len(spots), source=source))
    lines.append("")
    ranked = sorted(spots, key=lambda t: (-t.technique.weight, t.technique.id))
    for technique in ranked[:BLIND_SPOT_LIMIT]:
        status = texts.tx(f"assess.status.{technique.status}").lower()
        lines.append(
            texts.tx(
                "assess.md.blind_item",
                id=technique.technique.id,
                name=md(technique.technique.name),
                status=status,
            )
        )
    if len(ranked) > BLIND_SPOT_LIMIT:
        lines.append(texts.tx("assess.md.and_more", n=len(ranked) - BLIND_SPOT_LIMIT))
    lines.append("")
    return lines


def _comparison_lines(assessment: Assessment, texts: Texts) -> list[str]:
    if assessment.baseline is None:
        return []
    lang = texts.lang
    title = assessment.baseline.questionnaire.title or texts.tx("assess.since.previous")
    lines = [f"## {texts.tx('assess.since.title', title=md(title))}", ""]
    for change in assessment.comparison():
        delta = change.index_change
        index = (
            texts.tx("assess.md.not_comparable")
            if delta is None
            else texts.tx(
                "assess.md.index_change",
                before=change.index_before,
                after=change.index_after,
                delta=f"{delta:+d}",
            )
        )
        line = texts.tx(
            "assess.md.since_line",
            fw=change.label,
            index=index,
            before=change.counts_before["facilitated"],
            after=change.counts_after["facilitated"],
            improved=len(change.improved),
            worsened=len(change.worsened),
        )
        if change.newly_assessed or change.no_longer_assessed:
            line += texts.tx(
                "assess.md.since_moved",
                newly=len(change.newly_assessed),
                gone=len(change.no_longer_assessed),
            )
        lines.append(line)
    changed = assessment.changed_controls()
    if changed:
        lines.append("")
        lines.append(texts.tx("assess.md.controls_head"))
        lines.append("|---|---|---|")
        for control, before, after in changed:
            lines.append(
                f"| {md(control.id)} {md(control.title)} "
                f"| {_level(before, lang)} | {_level(after, lang)} |"
            )
    lines.append("")
    return lines


def _level(value: float | None, lang: str = DEFAULT_LANG) -> str:
    if value is None:
        return "-"
    return format_number(value, lang) if lang != DEFAULT_LANG else f"{value:g}"
