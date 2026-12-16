"""The threat profile of attacks augmented by AI (``vigie assess --ai-offense``).

MITRE ATLAS describes two kinds of techniques: attacks on an organization's AI
systems (prompt injection, model theft...) and attacks where the adversary uses
AI against the organization (autonomous reconnaissance, exploits written by an
agent, deepfake phishing). A questionnaire on resilience to AI-augmented attacks
asks about the second kind, which the default ATLAS view mixes with the first.

The profile keeps, for ATLAS, only the techniques of the second kind, listed in
``data/ai_offense.json``. MITRE gives them few counter-measures an organization
applies (most are controls on one's own AI agents, or threat intelligence), so
each one is countered through the ATT&CK techniques it speeds up: an exploit
written by an AI agent still needs an unpatched service, which patching
counters. A technique keeps the ATLAS mitigations an organization applies
itself, gains the preventive mitigations of its ATT&CK techniques, and threat
intelligence programs (``AML.M0042``, ``M1019``) do not count: they tell what is
coming, they do not stop it. ATT&CK itself is left as it is.

The page receives the profiled techniques with their mitigations and computes
them like any other: nothing changes in the rules of ``engine``.
"""

from __future__ import annotations

import json
from dataclasses import replace
from functools import lru_cache
from importlib import resources
from typing import Any

from vigie.assess.knowledge import KnowledgeBase, parent_id

SCOPE = "AI-augmented attacks"


@lru_cache(maxsize=1)
def profile_data() -> dict[str, Any]:
    """``data/ai_offense.json`` as written."""
    path = resources.files("vigie.assess").joinpath("data/ai_offense.json")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def ai_offense(knowledge: KnowledgeBase) -> KnowledgeBase:
    """``knowledge`` with ATLAS narrowed to the techniques of AI-augmented attacks."""
    data = profile_data()
    not_counted = set(data["not_counted"])
    attack = {t.id: t for t in knowledge.framework("attack").techniques}
    atlas = knowledge.framework("atlas")
    techniques = []
    for technique in atlas.techniques:
        entry = data["techniques"].get(technique.id)
        if entry is None:
            continue
        mitigations = [m for m in technique.mitigations if m in entry["keep"]]
        for attack_id in entry["attack"]:
            bridged = attack.get(parent_id(attack_id))
            if bridged is not None:
                mitigations.extend(bridged.mitigations)
        kept = tuple(
            sorted({m for m in mitigations if m not in not_counted and m in knowledge.mitigations})
        )
        via = tuple(parent_id(a) for a in entry["attack"] if parent_id(a) in attack)
        techniques.append(
            replace(
                technique, mitigations=kept, preventable=bool(kept), via=tuple(dict.fromkeys(via))
            )
        )
    profiled = replace(atlas, scope=SCOPE, techniques=tuple(techniques))
    frameworks = tuple(profiled if f.key == "atlas" else f for f in knowledge.frameworks)
    return replace(knowledge, frameworks=frameworks)


def is_ai_offense(knowledge: KnowledgeBase | None) -> bool:
    return knowledge is not None and knowledge.framework("atlas").scope == SCOPE
