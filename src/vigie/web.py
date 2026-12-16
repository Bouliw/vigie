"""The assessment as a static web site: ``vigie web build``.

The site is the interactive assessment page, empty, ready to be hosted on any
web server, typically behind the single sign-on of an organization. It is one
HTML file: the page computes everything in the browser, so a questionnaire typed
or imported in it never leaves the computer of the person using it. The server
only sends the same file to everyone; it receives nothing.

Two layers keep that true. The page itself declares a Content Security Policy
with ``default-src 'none'`` and the hash of each of its scripts: the browser
lets it load nothing and send nothing, and runs no script but its own. The
server adds the same policy as an HTTP header, with the other usual protections
(``headers`` gives them for nginx and for hosts that read a ``_headers`` file).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from vigie.assess.engine import assess
from vigie.assess.knowledge import default_knowledge
from vigie.assess.offense import ai_offense
from vigie.assess.questionnaire import Questionnaire, generic
from vigie.assess.render import render_html, script_hashes
from vigie.assess.suggest import (
    map_questionnaire,
    merge_keywords,
    normalized_keywords,
    proposals,
    raw_keywords,
)
from vigie.packs import Pack, Preset

ROBOTS = "User-agent: *\nDisallow: /\n"


@dataclass(frozen=True)
class Site:
    index: Path
    files: tuple[Path, ...]
    csp: str


def content_security_policy(html: str) -> str:
    return "; ".join(
        [
            "default-src 'none'",
            "script-src " + " ".join(script_hashes(html)),
            "style-src 'unsafe-inline'",
            "img-src data:",
            "connect-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'self'",
        ]
    )


def headers(csp: str) -> dict[str, str]:
    """The HTTP headers the site should be served with."""
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "X-Robots-Tag": "noindex, nofollow",
        "Cache-Control": "no-cache",
    }


def build(
    output: Path,
    pack: Pack | None = None,
    questionnaire: Questionnaire | None = None,
    preset: Preset | None = None,
    title: str | None = None,
) -> Site:
    """Write the site to ``output``: index.html, its headers, robots.txt and a manifest.

    A pack's questionnaire whose controls name no MITRE id is mapped as ``vigie
    assess`` maps it: through the pack's library of validated mappings first, then
    from the controls' words.
    """
    from vigie import __version__

    base = questionnaire or generic()
    if title:
        base.title = title
    knowledge = default_knowledge()
    if preset is not None and preset.ai_offense:
        knowledge = ai_offense(knowledge)
    profile = None
    if preset is not None and (preset.sector or preset.groups):
        profile = knowledge.profile(preset.sector, list(preset.groups))
    mapped = []
    if any(not control.maps_to_something for control in base.controls):
        words = (
            normalized_keywords(merge_keywords(raw_keywords(), pack.keywords))
            if pack is not None and pack.keywords
            else None
        )
        library = pack.library if pack is not None else None
        base, mapped = map_questionnaire(base, set(knowledge.mitigations), library, words)
    assessment = assess(
        base, knowledge, profile=profile, rule=preset.rule if preset is not None else "strongest"
    )
    assessment.suggested = proposals(mapped)
    assessment.validated = {
        item.control.id: item.validated for item in mapped if item.validated is not None
    }
    html = render_html(assessment, knowledge, pack=pack, mode="web")
    csp = content_security_policy(html)
    output.mkdir(parents=True, exist_ok=True)
    index = output / "index.html"
    index.write_text(html, encoding="utf-8")
    sent = headers(csp)
    netlify = "/*\n" + "".join(f"  {name}: {value}\n" for name, value in sent.items())
    nginx = "".join(f'add_header {name} "{value}" always;\n' for name, value in sent.items())
    manifest = {
        "vigie": __version__,
        "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "pack": None if pack is None else {"id": pack.id, "version": pack.version},
        "questionnaire": base.title,
        "index_sha256": hashlib.sha256(html.encode("utf-8")).hexdigest(),
        "headers": sent,
    }
    files = {
        "_headers": netlify,
        "security-headers.conf": nginx,
        "robots.txt": ROBOTS,
        "vigie-web.json": json.dumps(manifest, indent=2) + "\n",
    }
    written = [index]
    for name, text in files.items():
        path = output / name
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return Site(index=index, files=tuple(written), csp=csp)
