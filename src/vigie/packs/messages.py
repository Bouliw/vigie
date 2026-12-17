"""The texts a pack can give, for translators: ``vigie pack messages``.

A pack's locale (``locales`` in vigie-pack.json) is a JSON file of Vigie's text keys,
each with the pack's text: the app, the HTML reports, the assessment page and the
client report all read the same catalogs (:mod:`vigie.i18n`), so a pack can reword
any of their texts in a language Vigie has, or bring a new language. ``catalog``
lists every key with its English, and keeps the translations a locale already has,
so that a translator only fills what is missing; ``missing`` says what a language
would still show in English.

A text keeps the ``{placeholders}`` of its English; a count keeps its two forms,
``{"one": ..., "other": ...}``; a key ending in ``_html`` may hold the tags its
English holds (``<b>``, ``<i>``, ``<code>``...), without attributes, and nothing
else does. MITRE's own names (tactics, techniques, mitigations) are not texts of
Vigie and are not translated here.
"""

from __future__ import annotations

from typing import Any

from vigie import i18n

ABOUT = (
    "Vigie's text keys -> your text. Fill the empty values: _english gives each key's English. "
    'Keep every {placeholder}; a count takes {"one": ..., "other": ...}; only keys ending in '
    "_html may hold markup, the tags of their English. An empty value stays in Vigie's own "
    "text. _name is the name of the language in its menu."
)


def english() -> dict[str, Any]:
    """Every text of Vigie by its key, in English."""
    return i18n.catalog(i18n.NAMESPACES)[i18n.DEFAULT_LANG]


def catalog(existing: dict[str, Any] | None = None, name: str = "") -> dict[str, Any]:
    """Every text key -> its text in ``existing``, or an empty one to fill (a count gets
    its two forms); ``_english`` gives the English of each key."""
    source = english()
    existing = existing or {}
    out: dict[str, Any] = {"_about": ABOUT, "_name": existing.get("_name") or name}
    for key in sorted(source):
        kept = existing.get(key)
        if kept not in (None, "") and i18n.check_text(key, source[key], kept) is None:
            out[key] = kept
        elif isinstance(source[key], dict):
            out[key] = {"one": "", "other": ""}
        else:
            out[key] = ""
    out["_english"] = {key: source[key] for key in sorted(source)}
    return out


def missing(lang: str, locale: dict[str, Any]) -> list[str]:
    """The text keys that neither Vigie nor the pack's ``locale`` gives in ``lang``: what
    the pages would show in English (nothing, for a language of Vigie it translates)."""
    core = i18n.catalog(i18n.NAMESPACES).get(lang, {}) if lang in i18n.LANGS else {}
    if lang == i18n.DEFAULT_LANG:
        return []
    return [key for key in sorted(english()) if key not in core and not locale.get(key)]
