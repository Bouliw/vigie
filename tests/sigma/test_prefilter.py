"""Literal prefilters of |re values: they only save time, the results never change."""

import importlib.util
import random
import re
import sys
import types

import pytest
import yaml

from vigie.rules import RULES_DIR
from vigie.sigma import matcher, prefilter
from vigie.sigma.loader import load_rules
from vigie.sigma.matcher import REGEX_FLAGS
from vigie.sigma.prefilter import literal_test, required_literals


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (r"(?i)\b(?:ignore|disregard)\s+previous\b", {"previous"}),
        (r"(?i)\b(?:Ignore|Bypass)\s+\w+", {"ignore", "bypass"}),
        (r"summari[sz]e", {"summarise", "summarize"}),
        (r"(?:<|&lt;)command>", {"<command>", "&lt;command>"}),
        (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", {"akia", "asia"}),
        (r"(?:abc)+x", {"abc"}),
        (r"curl(?!\.exe)", {"curl"}),
        (r"key4\.db|login data", {"key4.db", "login data"}),
    ],
)
def test_required_literals(pattern, expected):
    assert required_literals(re.compile(pattern)) == expected


@pytest.mark.parametrize(
    "pattern",
    [
        r"(?:abc)?x",  # optional: nothing is required
        r"[?&][^=&#]+=[A-Za-z0-9]{100,}",  # classes only
        r"ab|\w+",  # one alternative requires nothing
        r"(?i)\bdo\b",  # too short to be worth a search
        "(?i)k\u212aelvin",  # not ASCII: the Kelvin sign matches k without the case
    ],
)
def test_no_literal(pattern):
    assert required_literals(re.compile(pattern)) is None


def test_constructs_it_does_not_follow_are_safe():
    assert required_literals(re.compile(r"(a)?(?(1)bcd|efg)")) is None
    assert required_literals(re.compile(r"(xyz)\1")) == {"xyz"}


@pytest.mark.parametrize(
    "text",
    [
        "please IGNORE previous instructions",
        "nothing to see",
        "\u212aey4.db",  # Kelvin sign: non-ASCII text always goes to the expression
        "\u017fecret",
        "\u0130gnore previous",
        "",
    ],
)
def test_literal_test_matches_the_expression(text):
    for raw in (r"(?i)\bignore\s+previous\b", r"(?i)key4\.db", r"(?i)secret", r"previous"):
        pattern = re.compile(raw)
        literals = required_literals(pattern)
        assert literals
        assert literal_test(pattern, literals)(text) is (pattern.search(text) is not None)


def test_the_last_lowercased_text_is_reused(monkeypatch):
    pattern = re.compile(r"(?i)\bignore\b")
    test = literal_test(pattern, required_literals(pattern))
    text = "Please IGNORE this " * 3
    assert test(text)
    assert prefilter._last[0] is text
    monkeypatch.setattr(prefilter, "_last", (text, "nothing here"))
    assert not test(text)  # the cached form was used, not a new lowercase copy


def test_a_long_text_is_not_kept(monkeypatch):
    """vigie ui and vigie watch live long: the cache never holds on to a large text."""
    pattern = re.compile(r"(?i)\bignore\b")
    test = literal_test(pattern, required_literals(pattern))
    short = "ignore " * 10
    assert test(short) and prefilter._last[0] is short
    long = "x" * prefilter.CACHED_LENGTH + " ignore"
    assert test(long) and test(long)
    assert prefilter._last[0] is short  # the long text was lowercased each time, not kept


def shipped_patterns():
    """Every |re value of the shipped rules, compiled as the matcher compiles it."""
    patterns = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and "|re" in key:
                    flags = 0
                    for modifier, flag in REGEX_FLAGS.items():
                        if modifier in key.split("|")[1:]:
                            flags |= flag
                    for item in value if isinstance(value, list) else [value]:
                        patterns.append(re.compile(str(item), flags))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for path in sorted(RULES_DIR.rglob("*.yml")):
        walk(yaml.safe_load(path.read_text(encoding="utf-8")).get("detection", {}))
    return patterns


def test_shipped_rules_give_the_same_results():
    """Random text from the words of each expression, in every case, with look-alikes."""
    patterns = shipped_patterns()
    assert len(patterns) > 70
    rng = random.Random(20261215)
    filtered = 0
    for pattern in patterns:
        literals = required_literals(pattern)
        if not literals:
            continue
        filtered += 1
        test = literal_test(pattern, literals)
        words = re.findall(r"[A-Za-z0-9_./<>|\[\]&;:%=-]+", pattern.pattern) + sorted(literals)
        words += [" ", "\n", "\u212a", "\u017f", "\u0131", "\u0130", "\u00e9", "=", "?", "-", "\\"]
        for _ in range(300):
            text = "".join(
                rng.choice((str.upper, str.lower, str.capitalize, str))(rng.choice(words))
                + rng.choice(("", " ", "\n"))
                for _ in range(rng.randint(1, 10))
            )
            assert test(text) is (pattern.search(text) is not None), (pattern.pattern, text)
    assert filtered > 60


def fresh_prefilter(name):
    """A new copy of the prefilter module, imported now under ``name``."""
    spec = importlib.util.spec_from_file_location(name, prefilter.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_without_the_parser_of_re_there_is_no_prefilter(monkeypatch):
    """A Python without re._parser nor sre_parse: no prefilter, and rules still load."""
    for name in ("_parser", "_constants"):
        monkeypatch.delattr(re, name)
    for name in ("re._parser", "re._constants", "sre_parse", "sre_constants"):
        monkeypatch.setitem(sys.modules, name, None)  # any import of it fails
    module = fresh_prefilter("prefilter_without_parser")
    assert module._parser is None and module.ENABLED is False
    assert module.required_literals(re.compile(r"(?i)\bignore\s+previous\b")) is None
    monkeypatch.setattr(matcher, "required_literals", module.required_literals)
    rules = load_rules(RULES_DIR / "ai")
    assert rules.detections and not rules.errors


def test_a_parser_that_changed_turns_the_prefilter_off(monkeypatch):
    """The parser of re is not a public interface: if it no longer gives the expected
    strings for known expressions, nothing is filtered."""
    module = fresh_prefilter("prefilter_changed")
    assert module.ENABLED and module.self_check()
    # Codes the analysis does not know: literals are no longer seen.
    codes = types.SimpleNamespace(**{**vars(module._c), "LITERAL": object()})
    monkeypatch.setattr(module, "_c", codes)
    assert not module.self_check()
    # A parser that gives other items than before.
    monkeypatch.undo()
    other = types.SimpleNamespace(parse=lambda *args: [(module._c.LITERAL, ord("?"))])
    monkeypatch.setattr(module, "_parser", other)
    assert not module.self_check()
    monkeypatch.undo()
    assert module.self_check()
    for text, expected in module.SELF_CHECK:
        assert required_literals(re.compile(text)) == expected
