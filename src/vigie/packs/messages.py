"""The texts a pack can give, for translators: ``vigie pack messages``.

A pack's locale (``locales`` in vigie-pack.json) is a JSON file of Vigie's text keys,
each with the pack's text: the app, the HTML reports, the assessment page and the
client report all read the same catalogs (:mod:`vigie.i18n`), so a pack can reword
any of their texts in a language Vigie has, or bring a new language. The same file
gives the pack's own texts in its language (its name, the titles and descriptions
of its questionnaires, presets and downloads, under ``pack.*``), which the manifest
writes in the pack's default language. ``catalog`` lists every key with its English
(the manifest's words for the pack's own), and keeps the translations a locale
already has, so that a translator only fills what is missing; ``missing`` says what
a language would still show in another one.

A text keeps the ``{placeholders}`` of its English; a count keeps its two forms,
``{"one": ..., "other": ...}``; a key ending in ``_html`` may hold the tags its
English holds (``<b>``, ``<i>``, ``<code>``...), without attributes, and nothing
else does. MITRE's own names (tactics, techniques, mitigations) are not texts of
Vigie and are not translated here.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from vigie import i18n

ABOUT = (
    "Vigie's text keys -> your text. Fill the empty values: _english gives each key's English. "
    'Keep every {placeholder}; a count takes {"one": ..., "other": ...}; only keys ending in '
    "_html may hold markup, the tags of their English. An empty value stays in Vigie's own "
    "text (for pack.* keys, in the manifest's). _name is the name of the language in its menu."
)


def english() -> dict[str, Any]:
    """Every text of Vigie by its key, in English."""
    return i18n.catalog(i18n.NAMESPACES)[i18n.DEFAULT_LANG]


def catalog(
    existing: dict[str, Any] | None = None,
    name: str = "",
    own: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Every text key -> its text in ``existing``, or an empty one to fill (a count gets
    its two forms); ``_english`` gives the English of each key. ``own``: a pack's own
    texts (Pack.own_texts), listed with the manifest's words."""
    source = {**english(), **(own or {})}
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


def missing(
    lang: str,
    locale: dict[str, Any],
    own: Mapping[str, str] | None = None,
    default_locale: str = "",
) -> list[str]:
    """The text keys that neither Vigie nor the pack's ``locale`` gives in ``lang``: what
    the pages would show in English (nothing, for a language of Vigie it translates),
    and the pack's ``own`` texts it leaves in the manifest's language, ``default_locale``."""
    gaps = [key for key in sorted(own or {}) if not locale.get(key)]
    if lang == (default_locale or i18n.DEFAULT_LANG):
        gaps = []
    if lang == i18n.DEFAULT_LANG:
        return gaps
    core = i18n.catalog(i18n.NAMESPACES).get(lang, {}) if lang in i18n.LANGS else {}
    return [key for key in sorted(english()) if key not in core and not locale.get(key)] + gaps
