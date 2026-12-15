"""Propose the MITRE mitigations of controls that name none, from their wording.

An organization's own questionnaire rarely names MITRE ids: "Les comptes
administrateurs passent par un bastion" means M1026 Privileged Account
Management, but says so in its own words. ``suggest`` reads the title and the
description of a control and looks for the words and phrases, in English and
French, listed for each mitigation in ``data/keywords.json``:

- matching ignores case, accents and punctuation, and works on whole words;
- a phrase found counts one point per word, plus one;
- a mitigation of MITRE ATLAS marked ``ai`` is proposed only when the phrase
  found speaks of AI itself (it has a word of ``context`` or ``model_words``),
  or when such a word stands within six words of it: "segmentation" alone is
  network segmentation, "segmentation des agents" is the segmentation of AI
  agents. The words of an ``offense`` phrase ("attaques augmentées par l'IA",
  "AI-powered attacks") do not count: there the AI is the attacker's, and a
  control against such attacks is not a control of the organization's AI;
- the mitigations scoring 2 or more are proposed, at most three, best first;
  from 4 points the proposal is *likely*, below it *possible*.

It is a reading aid, not a classifier: every proposal says which words it rests
on, and the page and the CSV written by ``vigie assess --map`` let a person
check them. The same rules run in the page (``templates/_assess.js.j2``).

A mapping a person has checked is kept in a library (``vigie.assess.library``):
``map_questionnaire`` takes it before reading any word, and a pack can add
words of its own to ``keywords.json`` (``merge_keywords``).
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, replace
from functools import lru_cache
from importlib import resources
from typing import TYPE_CHECKING, Any

from vigie.assess.questionnaire import Control, Questionnaire

if TYPE_CHECKING:
    from vigie.assess.library import LibraryEntry, MappingLibrary

MIN_SCORE = 2
LIKELY_FROM = 4
MAX_SUGGESTIONS = 3
AI_WINDOW = 6  # words between a phrase and a word of AI, for the mitigations marked ai


@dataclass(frozen=True)
class Suggestion:
    mitigation: str
    score: int
    terms: tuple[str, ...]  # the words found in the control

    @property
    def confidence(self) -> str:
        return "likely" if self.score >= LIKELY_FROM else "possible"


@dataclass(frozen=True)
class Mapped:
    """A control of the questionnaire and what ``map_questionnaire`` did with it."""

    control: Control
    suggestions: tuple[Suggestion, ...]  # empty when the control named its ids already
    validated: LibraryEntry | None = None  # the library row it took, if any


def normalize(text: str) -> str:
    """Lowercase words without accents and plural marks, separated by single spaces."""
    text = unicodedata.normalize("NFD", text.lower())
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")
    return " ".join(_singular(word) for word in re.findall(r"[a-z0-9]+", text))


def _singular(word: str) -> str:
    # "sauvegardes" and "sauvegarde", "reseaux" and "reseau" match each other.
    if len(word) > 3 and (word.endswith("s") or word.endswith("eaux")):
        return word[:-1]
    return word


@lru_cache(maxsize=1)
def raw_keywords() -> dict[str, Any]:
    """``data/keywords.json`` as written (the page normalizes it the same way)."""
    path = resources.files("vigie.assess").joinpath("data/keywords.json")
    text = path.read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


@lru_cache(maxsize=1)
def keywords() -> dict[str, Any]:
    return normalized_keywords(raw_keywords())


def normalized_keywords(raw: dict[str, Any]) -> dict[str, Any]:
    """The words of ``raw`` (the shape of ``keywords.json``), normalized for matching."""
    return {
        "context": list(dict.fromkeys(normalize(term) for term in raw["context"])),
        "model_words": list(dict.fromkeys(normalize(term) for term in raw["model_words"])),
        "offense": list(dict.fromkeys(normalize(term) for term in raw.get("offense", ()))),
        "mitigations": {
            mitigation_id: {
                # normalized form -> the term as written, shown to the user
                "terms": _first_spelling(entry["terms"]),
                "ai": bool(entry.get("ai")),
            }
            for mitigation_id, entry in raw["mitigations"].items()
        },
    }


def merge_keywords(base: dict[str, Any], extra: dict[str, Any] | None) -> dict[str, Any]:
    """``base`` with the words of ``extra`` added: new terms for a mitigation, new ones."""
    if not extra:
        return base
    merged: dict[str, Any] = {
        key: list(base.get(key, [])) + [t for t in extra.get(key, []) if t not in base.get(key, [])]
        for key in ("context", "model_words", "offense")
    }
    mitigations = {key: dict(entry) for key, entry in base["mitigations"].items()}
    for mitigation_id, entry in extra.get("mitigations", {}).items():
        current = mitigations.setdefault(mitigation_id, {"terms": [], "ai": False})
        current["terms"] = list(current["terms"]) + [
            term for term in entry.get("terms", []) if term not in current["terms"]
        ]
        if entry.get("ai"):
            current["ai"] = True
    merged["mitigations"] = mitigations
    return merged


def _first_spelling(terms: list[str]) -> dict[str, str]:
    spelled: dict[str, str] = {}
    for term in terms:
        spelled.setdefault(normalize(term), term)
    return spelled


def suggest(
    text: str, known: set[str] | None = None, data: dict[str, Any] | None = None
) -> list[Suggestion]:
    """The mitigations ``text`` points to, best first; ``known`` limits them to ids in use.

    ``data`` is a result of ``normalized_keywords`` (default: ``keywords.json``).
    """
    data = data or keywords()
    words = normalize(text).split()
    if not words:
        return []
    padded = f" {' '.join(words)} "
    near = _ai_positions(words, data)
    found = []
    for mitigation_id, entry in data["mitigations"].items():
        if known is not None and mitigation_id not in known:
            continue
        score, terms = 0, []
        for term, written in entry["terms"].items():
            if f" {term} " not in padded:
                continue
            if entry["ai"] and not _near(words, term, near):
                continue
            score += len(term.split()) + 1
            terms.append(written)
        if score >= MIN_SCORE:
            found.append(Suggestion(mitigation_id, score, tuple(terms)))
    found.sort(key=lambda s: (-s.score, s.mitigation))
    return found[:MAX_SUGGESTIONS]


def _starts(words: list[str], phrase: str) -> list[int]:
    """Where ``phrase`` (normalized words) starts in ``words``."""
    parts = phrase.split()
    size = len(parts)
    return [i for i in range(len(words) - size + 1) if words[i : i + size] == parts]


def _ai_positions(words: list[str], data: dict[str, Any]) -> list[int]:
    """The positions of the words that speak of AI, outside the phrases of offense."""
    offense: set[int] = set()
    for phrase in data["offense"]:
        for start in _starts(words, phrase):
            offense.update(range(start, start + len(phrase.split())))
    positions: set[int] = set()
    for term in [*data["context"], *data["model_words"]]:
        for start in _starts(words, term):
            span = set(range(start, start + len(term.split())))
            if not span & offense:
                positions.update(span)
    return sorted(positions)


def _near(words: list[str], term: str, positions: list[int]) -> bool:
    """Whether an occurrence of ``term`` has a word of AI in it or within the window."""
    size = len(term.split())
    return any(
        start - AI_WINDOW <= position <= start + size - 1 + AI_WINDOW
        for start in _starts(words, term)
        for position in positions
    )


def map_questionnaire(
    questionnaire: Questionnaire,
    known: set[str] | None = None,
    library: MappingLibrary | None = None,
    data: dict[str, Any] | None = None,
) -> tuple[Questionnaire, list[Mapped]]:
    """Give the controls that name no MITRE id the mitigations their wording points to.

    A control whose title is in ``library`` takes the mapping a person validated
    there; the others are mapped from their words (``data``: see ``suggest``).
    """
    controls, report = [], []
    for control in questionnaire.controls:
        if control.mitigations or control.techniques:
            controls.append(control)
            report.append(Mapped(control, ()))
            continue
        entry = library.lookup(control.title) if library else None
        if entry is not None:
            mapped = replace(control, mitigations=entry.mitigations, techniques=entry.techniques)
            controls.append(mapped)
            report.append(Mapped(mapped, (), entry))
            continue
        found = tuple(suggest(f"{control.title} {control.description}", known, data))
        mapped = control
        if found:
            mapped = replace(control, mitigations=tuple(s.mitigation for s in found))
        controls.append(mapped)
        report.append(Mapped(mapped, found))
    done = {item.control.id for item in report if item.suggestions or item.validated}
    warnings = [
        warning
        for warning in questionnaire.warnings
        if not any(f"control {control_id} maps to no " in warning for control_id in done)
    ]
    return replace(questionnaire, controls=controls, warnings=warnings), report


def proposals(mapped: list[Mapped]) -> dict[str, list[dict[str, Any]]]:
    """What ``map_questionnaire`` proposed, by control id, as the assessment keeps it."""
    return {
        item.control.id: [
            {
                "mitigation": s.mitigation,
                "score": s.score,
                "confidence": s.confidence,
                "terms": list(s.terms),
            }
            for s in item.suggestions
        ]
        for item in mapped
        if item.suggestions
    }
