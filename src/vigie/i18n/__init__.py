"""The texts of the app and of the HTML pages, in English and in French.

Each namespace is one JSON file next to this module, holding both languages side by side:
``{"en": {"key": "Text"}, "fr": {"key": "Texte"}}``. A page embeds the namespaces it uses
and switches language in the browser, without reloading and without any network access
(``_i18n.js.j2``). The HTML is first written in the page's default language, so a page
reads right before its script runs, and even without JavaScript.

A value is a string, or a plural: ``{"one": "1 alert", "other": "{n} alerts"}``, chosen by
the ``n`` argument with the plural rules of the language (French counts 0 as "one").
``{name}`` is replaced by the argument of that name; numbers are grouped as the language
writes them. Keys ending in ``_html`` hold trusted markup (``<b>``, ``<i>``, ``<code>``)
written with the catalog; their arguments are escaped.

A pack (:mod:`vigie.packs`) can layer texts of its own over these, by the same keys: its
wording for a language Vigie has, or a new language, which falls back to English for what
it leaves out. Its texts are checked as the catalogs are (:func:`check_text`).

The texts that come from MITRE ATT&CK, MITRE ATLAS and the Sigma rules are not here: they
stay in English, as their authors wrote them, and their French translations
(:mod:`vigie.i18n.sources`) are shown only when the user asks for them.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from functools import cache
from pathlib import Path
from typing import Any

from markupsafe import Markup, escape

LANGS = ("en", "fr")
DEFAULT_LANG = "en"
NAMESPACES = ("common", "glossary", "app", "tour", "report", "assess")
CATALOG_DIR = Path(__file__).parent
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
# What a French page puts between groups of digits (1 234), as browsers do.
_NARROW_SPACE = "\u202f"


# The names of the languages in the language menu, each in its own language.
NAMES = {"en": "English", "fr": "Français"}
_TAG = re.compile(r"<(/?)([a-z]+)>")
# What a text may hold in markup: tags without attributes, in keys ending in _html only.
ALLOWED_TAGS = frozenset({"b", "i", "em", "strong", "code", "kbd", "br", "span"})


def normalize_lang(value: object, extra: Iterable[str] = ()) -> str | None:
    """``"fr"`` from ``"fr"``, ``"FR"``, ``"fr-CA"`` or ``"fr_FR"``; a language of ``extra``
    (a pack's) as it is written there; None for another language."""
    if not isinstance(value, str):
        return None
    wanted = value.strip().replace("_", "-").lower()
    extra = tuple(extra)
    for code in extra:
        if code.lower() == wanted:
            return code
    code = wanted.split("-")[0]
    if code in LANGS:
        return code
    return next((other for other in extra if other.lower() == code), None)


@cache
def namespace(name: str) -> dict[str, dict[str, Any]]:
    """The texts of one namespace: ``{"en": {...}, "fr": {...}}``, keys without the prefix."""
    if name not in NAMESPACES:
        raise KeyError(f"unknown text namespace {name!r}")
    data = json.loads((CATALOG_DIR / f"{name}.json").read_text(encoding="utf-8"))
    return {lang: dict(data.get(lang, {})) for lang in LANGS}


def catalog(names: Iterable[str]) -> dict[str, dict[str, Any]]:
    """Both languages of ``names``, with full keys (``"report.alerts.title"``)."""
    out: dict[str, dict[str, Any]] = {lang: {} for lang in LANGS}
    for name in names:
        texts = namespace(name)
        for lang in LANGS:
            out[lang].update({f"{name}.{key}": value for key, value in texts[lang].items()})
    return out


def lookup(key: str, lang: str = DEFAULT_LANG) -> Any:
    """The raw value of ``key`` in ``lang``, or in English when French lacks it."""
    name, _, rest = key.partition(".")
    texts = namespace(name)
    if rest in texts.get(lang, {}):
        return texts[lang][rest]
    if rest in texts[DEFAULT_LANG]:
        return texts[DEFAULT_LANG][rest]
    raise KeyError(f"no text for {key!r}")


def plural_category(n: float, lang: str) -> str:
    """The CLDR plural category Vigie uses: ``one`` or ``other``."""
    if lang == "fr":
        return "one" if 0 <= n < 2 else "other"
    return "one" if n == 1 else "other"


def format_number(value: float, lang: str = DEFAULT_LANG) -> str:
    """``1,234`` in English, ``1 234`` in French; decimals keep up to two digits."""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float) and not value.is_integer():
        text = f"{value:,.2f}".rstrip("0").rstrip(".")
    else:
        text = f"{int(value):,}"
    if lang == "fr":
        return text.replace(",", "\0").replace(".", ",").replace("\0", _NARROW_SPACE)
    return text


def _fill(template: str, args: Mapping[str, Any], lang: str, html: bool) -> str:
    def value(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in args:
            return match.group(0)
        item = args[name]
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            item = format_number(item, lang)
        item = str(item)
        return str(escape(item)) if html else item

    return _PLACEHOLDER.sub(value, template)


def text(key: str, lang: str = DEFAULT_LANG, **args: Any) -> str:
    """The text of ``key`` in ``lang``, with its arguments filled in."""
    value = lookup(key, lang)
    if isinstance(value, dict):
        n = args.get("n", 0)
        value = value.get(plural_category(float(n), lang)) or value.get("other", "")
    return _fill(str(value), args, lang, key.endswith("_html"))


def placeholders(value: Any) -> set[str]:
    """The ``{names}`` a text (or each form of a plural) fills in."""
    forms = value.values() if isinstance(value, dict) else [value]
    return {name for form in forms for name in _PLACEHOLDER.findall(str(form))}


def check_text(key: str, english: Any, value: Any, limit: int = 4000) -> str | None:
    """What is wrong with ``value`` as a text of ``key`` whose English is ``english``, or None.

    The rules of the catalogs (tools/check_texts.py): the same kind of value, a plural with
    "one" and "other", the same {placeholders}, markup only in keys ending in _html, and
    there only tags without attributes among those the pages allow.
    """
    if isinstance(english, dict):
        if not isinstance(value, dict) or not {"one", "other"} <= set(value):
            return 'a count: give {"one": ..., "other": ...}'
        if set(value) - {"one", "other"} or not all(isinstance(v, str) for v in value.values()):
            return 'a count: give {"one": ..., "other": ...} as text'
        forms = list(value.values())
    elif isinstance(value, str):
        forms = [value]
    else:
        return "expected text"
    if any(len(form) > limit for form in forms):
        return f"longer than {limit} characters"
    if placeholders(value) != placeholders(english):
        return f"keep the placeholders {sorted(placeholders(english))}"
    for form in forms:
        if "<" not in form and ">" not in form:
            continue
        if not key.endswith("_html"):
            return "markup in a text that holds none"
        rest = _TAG.sub(lambda m: "" if m.group(2) in ALLOWED_TAGS else m.group(0), form)
        if "<" in rest or ">" in rest:
            return f"only these tags, without attributes: {', '.join(sorted(ALLOWED_TAGS))}"
    return None


def _args_attr(args: Mapping[str, Any]) -> str:
    if not args:
        return ""
    data = json.dumps(dict(args), ensure_ascii=False, separators=(",", ":"), default=str)
    return f' data-i18n-args="{escape(data)}"'


class Texts:
    """The text helpers a template gets, for one page in one default language."""

    def __init__(
        self,
        lang: str = DEFAULT_LANG,
        namespaces: Iterable[str] = NAMESPACES,
        extra: Mapping[str, Mapping[str, Any]] | None = None,
        names: Mapping[str, str] | None = None,
    ) -> None:
        """``extra``: a pack's texts (language -> key -> text), over Vigie's; ``names``: the
        names of its new languages, for the language menu."""
        self.extra = {code: dict(values) for code, values in (extra or {}).items()}
        new = [code for code in self.extra if code not in LANGS]
        self.langs = (*LANGS, *new)
        self.names = {**{code: (names or {}).get(code, code) for code in new}, **NAMES}
        self.lang = normalize_lang(lang, new) or DEFAULT_LANG
        self.namespaces = tuple(namespaces)
        self.used_sources: dict[str, set[str] | None] = {}

    def value(self, key: str, lang: str | None = None) -> Any:
        """The raw text of ``key``: the pack's in the language, else Vigie's, else the
        pack's English, else Vigie's."""
        lang = lang or self.lang
        name, _, rest = key.partition(".")
        # A pack's own texts (pack.*) are in no catalog of Vigie.
        texts = namespace(name) if name in NAMESPACES else {DEFAULT_LANG: {}}
        if key in self.extra.get(lang, {}):
            return self.extra[lang][key]
        if rest in texts.get(lang, {}):
            return texts[lang][rest]
        if key in self.extra.get(DEFAULT_LANG, {}):
            return self.extra[DEFAULT_LANG][key]
        if rest in texts[DEFAULT_LANG]:
            return texts[DEFAULT_LANG][rest]
        raise KeyError(f"no text for {key!r}")

    def tx(self, key: str, **args: Any) -> str:
        """The bare text: for places the page never switches, or that its script fills."""
        if not self.extra:
            return text(key, self.lang, **args)
        value = self.value(key)
        if isinstance(value, dict):
            n = args.get("n", 0)
            value = value.get(plural_category(float(n), self.lang)) or value.get("other", "")
        return _fill(str(value), args, self.lang, key.endswith("_html"))

    def ti(self, key: str, **args: Any) -> Markup:
        """The attributes that make an element's text follow the language."""
        return Markup(f' data-i18n="{escape(key)}"{_args_attr(args)}')

    def t(self, key: str, **args: Any) -> Markup:
        """The text in a ``<span>`` that follows the language."""
        body = self.tx(key, **args)
        inner = Markup(body) if key.endswith("_html") else escape(body)
        return Markup(f"<span{self.ti(key, **args)}>") + inner + Markup("</span>")

    def ta(self, **attributes: Any) -> Markup:
        """Attributes in the page's language that follow the language too.

        ``ta(aria_label="report.copy")`` or ``ta(title=("report.n_alerts", {"n": 3}))``.
        """
        parts = []
        spec: dict[str, list[Any]] = {}
        for name, value in attributes.items():
            key, args = (value, {}) if isinstance(value, str) else value
            attr = name.replace("_", "-")
            parts.append(f' {attr}="{escape(self.tx(key, **args))}"')
            spec[attr] = [key, args] if args else [key]
        data = json.dumps(spec, ensure_ascii=False, separators=(",", ":"))
        return Markup("".join(parts) + f' data-i18n-attr="{escape(data)}"')

    def term(self, key: str, label: str | None = None, **args: Any) -> Markup:
        """A technical word as a button that explains it (``_shared.js.j2``).

        Its label is the glossary's name for ``key``, or the text of the ``label`` key.
        """
        label_key = label or f"glossary.{key}.term"
        return (
            Markup(
                f'<button type="button" class="term" data-term="{escape(key)}" '
                f'aria-expanded="false"{self.ti(label_key, **args)}>'
            )
            + escape(self.tx(label_key, **args))
            + Markup("</button>")
        )

    def src(self, ref: str, field: str, english: str) -> Markup:
        """A text from MITRE or a rule, in English, that the page can show in French on request."""
        from vigie.i18n.sources import translates

        if not translates(ref, field, english):
            return Markup('<span lang="en">') + escape(english) + Markup("</span>")
        self.use_source(ref, field)
        return (
            Markup(f'<span data-s="{escape(ref)}|{escape(field)}" lang="en">')
            + escape(english)
            + Markup("</span>")
        )

    def use_source(self, ref: str, field: str | None = None) -> None:
        """Embed the French version of ``ref`` (one field, or all of them when None)."""
        known = self.used_sources.get(ref, set())
        if field is None or known is None:
            self.used_sources[ref] = None
        else:
            known.add(field)
            self.used_sources[ref] = known

    def sources_json(self) -> Markup:
        """The French versions of the source texts the page used, for ``#vigie-sources``."""
        from vigie.i18n.sources import french_for

        return Markup(_script_json(french_for(self.used_sources)))

    def json(self, extra: Mapping[str, Any] | None = None) -> Markup:
        """The catalog the page's script reads, safe inside ``<script type="application/json">``:
        Vigie's texts with a pack's over them, for the namespaces of the page, and the
        pack's own texts."""
        texts = catalog(self.namespaces)
        prefixes = tuple(f"{name}." for name in (*self.namespaces, "pack"))
        for code, values in self.extra.items():
            mine = {key: value for key, value in values.items() if key.startswith(prefixes)}
            texts.setdefault(code, {}).update(mine)
        data: dict[str, Any] = {"lang": self.lang, "langs": list(self.langs), **texts}
        if extra:
            data.update(extra)
        return Markup(_script_json(data))

    def globals(self) -> dict[str, Any]:
        return {
            "t": self.t,
            "tx": self.tx,
            "ti": self.ti,
            "ta": self.ta,
            "term": self.term,
            "src": self.src,
            "use_source": self.use_source,
            "sources_json": self.sources_json,
            "i18n_json": self.json,
            "page_lang": self.lang,
            "page_langs": [(code, self.names.get(code, code)) for code in self.langs],
        }


def _script_json(data: Any) -> str:
    """JSON that cannot close the ``<script>`` element it is written in."""
    text_ = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return text_.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
