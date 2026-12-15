import re
import shutil
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest

from vigie.analysis import analyze
from vigie.timeutils import UTC

FIXTURES = Path(__file__).parent.parent / "fixtures"
GENERATED_AT = datetime(2026, 9, 28, 12, 0, tzinfo=UTC)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}
# Elements whose text does not run on into the next one's.
BLOCKS = {"p", "div", "li", "td", "th", "dt", "dd", "h1", "h2", "h3", "h4", "title", "label", "br"}


class _Reader(HTMLParser):
    """The text a reader sees, without scripts, styles and the language menu."""

    def __init__(self, skip):
        super().__init__()
        self.skip = skip
        self.stack = [False]
        self.parts = []
        self.attributes = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        hidden = self.stack[-1] or self.skip(tag, attrs)
        if not hidden:
            for name in ("aria-label", "title", "placeholder"):
                if attrs.get(name):
                    self.attributes.append(attrs[name])
        if tag in BLOCKS:
            self.parts.append(" ")
        if tag not in VOID:
            self.stack.append(hidden)

    def handle_endtag(self, tag):
        if tag in BLOCKS:
            self.parts.append(" ")
        if tag not in VOID and len(self.stack) > 1:
            self.stack.pop()

    def handle_data(self, data):
        if not self.stack[-1]:
            self.parts.append(data)


def _hidden(tag, attrs):
    return tag in ("script", "style", "svg") or "langmenu" in (attrs.get("class") or "").split()


def visible_text(html, skip=_hidden):
    """The page's text as a reader sees it, whitespace collapsed."""
    reader = _Reader(skip)
    reader.feed(html)
    reader.close()
    # Only ASCII whitespace: the no-break spaces of French typography stay.
    return " ".join(re.split(r"[ \t\n\r\f]+", "".join(reader.parts))).strip()


def visible_attributes(html, skip=_hidden):
    """The accessible names, titles and placeholders the page writes."""
    reader = _Reader(skip)
    reader.feed(html)
    reader.close()
    return reader.attributes


@pytest.fixture
def analysis_of(tmp_path):
    """Analyze a copy of some fixture files with Vigie's own rules."""

    def run(*relative_paths):
        folder = tmp_path / "logs"
        folder.mkdir(exist_ok=True)
        for relative in relative_paths:
            target = folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(FIXTURES / relative, target)
        return analyze(folder, year=2024)

    return run


# A rule tagged with MITRE ATLAS, run on the synthetic auth.log: what it tests is
# the ATLAS mapping in reports, not a detection.
ATLAS_RULE = """\
title: Test Rule Mapped To ATLAS
id: 0f6d3d0e-6f2a-4a51-9b0c-2b1f4f0f7a11
status: test
description: Accepted SSH logins, tagged as if they were an AI agent invoking a tool.
author: Vigie tests
tags:
    - atlas.execution
    - atlas.aml.t0053
    - atlas.aml.t0051.000
logsource:
    product: linux
    service: sshd
detection:
    selection:
        action: ssh_accepted
    condition: selection
level: medium
"""


@pytest.fixture
def atlas_rule(tmp_path):
    path = tmp_path / "rules" / "atlas_rule.yml"
    path.parent.mkdir()
    path.write_text(ATLAS_RULE, encoding="utf-8")
    return path
