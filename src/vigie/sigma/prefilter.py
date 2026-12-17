"""Literal prefilters for ``|re`` values: skip a regular expression that cannot match.

Most regular expressions of the AI rules start with ``\\b(?:ignore|disregard|...)`` and
scan long contents position by position. :func:`required_literals` reads the parsed
expression and returns strings one of which every match must contain (for that
example, the words of the alternation). :func:`literal_test` then checks the
lowercased text for them first: a plain substring search, many times faster than the
expression, and the expression runs only when one of them is there.

Lowercasing both sides makes the check hold for case-sensitive and case-insensitive
expressions alike. It is only applied to ASCII text: with ``re.IGNORECASE``, a few
non-ASCII letters match ASCII ones (the Kelvin sign matches ``k``, the long s matches
``s``), so other text always goes to the expression. The result is the same in
every case; only the time changes.

The analysis reads the parser of the ``re`` module, which is not a public interface.
If this Python has none Vigie knows, or if it no longer gives the expected strings for
a few known expressions (checked once, at import), there is no prefilter: every
expression runs on every text, as without this module.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import product
from typing import Any

_c: Any
_parser: Any
try:  # Python 3.11+
    from re import _constants as _c
    from re import _parser
except ImportError:  # pragma: no cover - Python 3.10, or a Python that moved them again
    try:
        import sre_constants as _c
        import sre_parse as _parser
    except ImportError:
        _c = _parser = None  # no prefilter (see ENABLED)

MAX_SET = 64  # largest set of strings followed through the expression
MIN_LENGTH = 3  # shorter literals filter too little to be worth a search

# What a part of an expression tells: the exact strings it can match (None if not
# known), and strings one of which its every match contains (None if none is known).
_Info = tuple[frozenset[str] | None, frozenset[str] | None]
_NOTHING: _Info = (None, None)
_EMPTY: _Info = (frozenset({""}), None)  # zero-width: \b, ^, lookarounds

# The last text lowercased, and its lowercase form: several rules test the same field
# in a row. Only texts up to CACHED_LENGTH characters are kept, so that a long-lived
# process (vigie ui, vigie watch) never holds on to a large one.
CACHED_LENGTH = 1 << 16
_last: tuple[str, str] = ("", "")


# Known expressions and what the analysis must find in them: one of each construct it
# follows (literals, alternations, groups, classes of letters, repeats, assertions).
SELF_CHECK: tuple[tuple[str, frozenset[str] | None], ...] = (
    (r"(?i)\b(?:ignore|disregard)\s+previous\b", frozenset({"previous"})),
    (r"(?i)\b(?:Ignore|Bypass)\s+\w+", frozenset({"ignore", "bypass"})),
    (r"summari[sz]e", frozenset({"summarise", "summarize"})),
    (r"(?:abc)+x", frozenset({"abc"})),
    (r"curl(?!\.exe)", frozenset({"curl"})),
    (r"(?:abc)?x", None),
)


def required_literals(pattern: re.Pattern[str]) -> frozenset[str] | None:
    """Lowercase strings one of which every match of ``pattern`` contains, or None."""
    return _required(pattern) if ENABLED else None


def _required(pattern: re.Pattern[str]) -> frozenset[str] | None:
    try:
        exact, needed = _sequence(list(_parser.parse(pattern.pattern, pattern.flags)))
    except Exception:  # an expression this analysis does not follow: no prefilter
        return None
    needed = exact if exact is not None else needed
    if not needed or any(len(text) < MIN_LENGTH or not text.isascii() for text in needed):
        return None
    return frozenset(text.lower() for text in needed)


def self_check() -> bool:
    """Whether this Python's parser gives the expected strings for SELF_CHECK."""
    if _parser is None or _c is None:
        return False
    try:
        return all(_required(re.compile(text)) == expected for text, expected in SELF_CHECK)
    except Exception:
        return False


def literal_test(pattern: re.Pattern[str], literals: frozenset[str]) -> Callable[[str], bool]:
    """``pattern.search(text) is not None``, skipped when no required literal is there."""
    search = pattern.search
    ordered = tuple(sorted(literals, key=lambda text: (-len(text), text)))

    def test(text: str) -> bool:
        if text.isascii():  # O(1) in CPython
            global _last
            last = _last
            if last[0] is text:
                lowered = last[1]
            else:
                lowered = text.lower()
                if len(text) <= CACHED_LENGTH:
                    _last = (text, lowered)
            for literal in ordered:
                if literal in lowered:
                    break
            else:
                return False
        return search(text) is not None

    return test


def _sequence(items: list[Any]) -> _Info:
    """Items matched one after the other: their exact strings join end to end."""
    candidates: list[frozenset[str]] = []
    run = frozenset({""})  # the exact strings of the current run of exact items
    whole = True  # every item so far is exact, and the run holds them all
    for op, av in items:
        exact, needed = _item(op, av)
        if exact is not None and len(run) * len(exact) <= MAX_SET:
            run = frozenset(a + b for a, b in product(run, exact))
            continue
        whole = False
        candidates.append(run)
        if exact is not None:  # too many combinations: a new run starts here
            run = exact
            continue
        if needed is not None:
            candidates.append(needed)
        run = frozenset({""})  # the text this item matches separates the runs
    if whole:
        return run, None
    candidates.append(run)
    best = max(candidates, key=_score)
    return None, best if _score(best) > (0, 0) else None


def _branch(infos: list[_Info]) -> _Info:
    """Alternatives: a match is a match of one of them."""
    if all(exact is not None for exact, _ in infos):
        union = frozenset().union(*(exact for exact, _ in infos if exact is not None))
        if len(union) <= MAX_SET:
            return union, None
    needs = [exact if exact is not None else needed for exact, needed in infos]
    if any(need is None or "" in need for need in needs):
        return _NOTHING
    union = frozenset().union(*(need for need in needs if need is not None))
    return (None, union) if len(union) <= MAX_SET else _NOTHING


def _score(strings: frozenset[str]) -> tuple[int, int]:
    """Better: a longer shortest string, then fewer strings. (0, 0) filters nothing."""
    if not strings or "" in strings:
        return (0, 0)
    return (min(len(text) for text in strings), -len(strings))


def _item(op: Any, av: Any) -> _Info:
    if op is _c.LITERAL:
        return frozenset({chr(av)}), None
    if op in (_c.AT, _c.ASSERT, _c.ASSERT_NOT):  # zero-width
        return _EMPTY
    if op is _c.SUBPATTERN:  # (group, added flags, removed flags, items)
        return _sequence(list(av[-1]))
    if op is getattr(_c, "ATOMIC_GROUP", None):
        return _sequence(list(av))
    if op is _c.BRANCH:
        return _branch([_sequence(list(branch)) for branch in av[1]])
    if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)):
        low, high, body = av
        if low == 0:
            return _NOTHING
        exact, needed = _sequence(list(body))
        if exact is not None:
            if low == high == 1:
                return exact, None
            return (None, exact) if "" not in exact else _NOTHING
        return None, needed
    if op is _c.IN and all(kind is _c.LITERAL for kind, _ in av):
        return frozenset(chr(code) for _, code in av), None  # a class such as [sz]
    return _NOTHING  # any character, classes, back references, conditionals...


ENABLED = self_check()  # False: no prefilter, every expression runs on every text
