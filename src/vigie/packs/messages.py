"""The English text of the assessment page and its exports, for translators.

A pack translates the page with a JSON file of English text -> translation
(``locales`` in vigie-pack.json). ``catalog`` lists every text to translate:

- the strings the page's scripts pass to ``T`` and ``TN`` (with their
  ``{placeholders}``, to keep in the translation);
- the plain text of the page, as it appears (headings, buttons, labels);
- the paragraphs with markup, under a key (``data-i18n``), written with a small
  markup: ``**bold**``, ``*italic*``, `` `code` ``, ``[text](1)`` for the first
  link of the paragraph, and ``{name}`` for a value the page fills in;
- the names Vigie gives to statuses, levels, knowledge bases, sectors and the
  prevalence of a technique.

MITRE's own names (tactics, techniques, mitigations) are not translated.
``vigie pack messages`` writes the catalog, with the translations a locale file
already has, so that a translator only fills what is missing.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from importlib import resources
from typing import Any

# A double-quoted JavaScript string literal, escapes included.
_STRING = r'"((?:[^"\\]|\\.)*)"'
_T_CALL = re.compile(r"\bT\(\s*" + _STRING)
_TN_CALL = re.compile(r"\bTN\([^,()]+(?:\([^()]*\))?[^,()]*,\s*" + _STRING + r"\s*,\s*" + _STRING)
_TABLE = re.compile(r"var (SHORT|HINTS) = \{(.*?)\};", re.S)
_VALUE = re.compile(r":\s*" + _STRING)
SCRIPTS = ("_assess.js.j2", "_restitution.js.j2")
SKIP_TAGS = {"script", "style", "svg", "noscript"}
NOT_TRANSLATED = {"Vigie", "ATT&CK", "ATLAS", "MITRE ATT&CK", "MITRE ATLAS"}


def _unescape(text: str) -> str:
    return json.loads('"' + text + '"')


def script_messages() -> list[str]:
    """The literal strings the page's scripts translate."""
    found: list[str] = []
    templates = resources.files("vigie.report") / "templates"
    for name in SCRIPTS:
        path = templates / name
        if not path.is_file():
            continue
        code = path.read_text(encoding="utf-8")
        for match in _T_CALL.finditer(code):
            found.append(_unescape(match.group(1)))
        for match in _TN_CALL.finditer(code):
            found.extend((_unescape(match.group(1)), _unescape(match.group(2))))
        for table in _TABLE.finditer(code):
            found.extend(_unescape(m.group(1)) for m in _VALUE.finditer(table.group(2)))
    return found


class _Page(HTMLParser):
    """The translatable text of a rendered page, as ``applyStatic`` sees it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.plain: list[str] = []
        self.rich: dict[str, str] = {}
        self._stack: list[tuple[str, bool]] = []  # tag, skipped
        self._rich_key: str | None = None
        self._rich_depth = 0
        self._rich_text: list[str] = []
        self._links = 0
        self._value: str | None = None

    def _skipped(self) -> bool:
        return any(skip for _, skip in self._stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        skip = tag in SKIP_TAGS or "data-no-i18n" in a or a.get("id") == "vigie-data"
        if self._rich_key is not None:
            self._rich_depth += 1
            if tag in ("b", "strong"):
                self._rich_text.append("**")
            elif tag in ("i", "em"):
                self._rich_text.append("*")
            elif tag == "code":
                self._rich_text.append("`")
            elif tag == "a":
                self._links += 1
                self._rich_text.append("[")
            elif tag == "span" and a.get("data-v"):
                self._value = a["data-v"]
                self._rich_text.append("{" + str(a["data-v"]) + "}")
            self._stack.append((tag, skip))
            return
        if a.get("data-i18n") and not self._skipped():
            self._rich_key = str(a["data-i18n"])
            self._rich_depth = 0
            self._rich_text = []
            self._links = 0
        elif not self._skipped():
            for name in ("title", "aria-label", "placeholder"):
                value = (a.get(name) or "").strip()
                if value:
                    self.plain.append(" ".join(value.split()))
        self._stack.append((tag, skip))

    def handle_endtag(self, tag: str) -> None:
        if not self._stack:
            return
        self._stack.pop()
        if self._rich_key is None:
            return
        if self._rich_depth == 0:
            text = " ".join("".join(self._rich_text).split())
            self.rich[self._rich_key] = text
            self._rich_key = None
            return
        self._rich_depth -= 1
        if tag in ("b", "strong"):
            self._rich_text.append("**")
        elif tag in ("i", "em"):
            self._rich_text.append("*")
        elif tag == "code":
            self._rich_text.append("`")
        elif tag == "a":
            self._rich_text.append(f"]({self._links})")
        elif tag == "span" and self._value is not None:
            self._value = None

    def handle_data(self, data: str) -> None:
        if self._rich_key is not None:
            if self._value is None:
                self._rich_text.append(data)
            return
        if self._skipped():
            return
        text = " ".join(data.split())
        if text and re.search(r"[A-Za-z]", text):
            self.plain.append(text)


def page_messages(html: str) -> tuple[list[str], dict[str, str]]:
    parser = _Page()
    parser.feed(html)
    return parser.plain, parser.rich


def data_messages() -> list[str]:
    """Names Vigie gives to things on the page (not MITRE's)."""
    from vigie.assess.engine import STATUS_LABELS
    from vigie.assess.knowledge import default_knowledge
    from vigie.assess.offense import ai_offense
    from vigie.assess.questionnaire import LEVEL_NAMES_5, generic

    found = list(STATUS_LABELS.values()) + list(LEVEL_NAMES_5)
    for knowledge in (default_knowledge(), ai_offense(default_knowledge())):
        for framework in knowledge.frameworks:
            found += [framework.label, framework.scope]
            found += [technique.prevalence for technique in framework.techniques]
        found += list(knowledge.sectors.values())
    base = generic()
    found += [base.title, *dict.fromkeys(c.domain for c in base.controls if c.domain)]
    found += ["possible", "likely", "the detection rules", "Vigie's Sigma rules"]
    return found


def catalog(existing: dict[str, str] | None = None) -> dict[str, Any]:
    """Every text to translate -> its translation in ``existing``, or "" to fill."""
    from vigie.assess.engine import assess
    from vigie.assess.questionnaire import generic
    from vigie.assess.render import render_html

    html = render_html(assess(generic()))
    plain, rich = page_messages(html)
    messages: list[str] = []
    for text in [*script_messages(), *plain, *data_messages()]:
        if text in NOT_TRANSLATED:
            continue
        if text and text not in messages and re.search(r"[A-Za-z]", text):
            messages.append(text)
    existing = existing or {}
    out: dict[str, Any] = {
        "_about": "English text -> translation. Keep every {placeholder}; in the entries whose "
        "key has no space (paragraphs), keep the markup **bold**, *italic*, `code` and "
        "[text](n). An empty translation stays in English.",
    }
    out.update({text: existing.get(text, "") for text in sorted(messages, key=str.lower)})
    out["_paragraphs"] = {key: text for key, text in sorted(rich.items())}
    out.update({key: existing.get(key, "") for key in sorted(rich)})
    return out


def missing(locale: dict[str, str]) -> list[str]:
    """The texts of the catalog a locale does not translate."""
    full = catalog()
    return [
        key
        for key, value in full.items()
        if not key.startswith("_") and isinstance(value, str) and not locale.get(key)
    ]
