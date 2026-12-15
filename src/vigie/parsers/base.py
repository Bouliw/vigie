"""Types shared by all parsers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from vigie import safeio
from vigie.models import Event


@dataclass
class ParseResult:
    """Output of one parser run on one file.

    A parser never raises on a bad record: it skips it and explains why in
    ``warnings``, so one corrupted line cannot hide the rest of a file from
    the analyst. The warnings end up in the report's ingestion statistics.
    """

    events: list[Event] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# A JSON record with more containers than this is checked for its depth after parsing;
# simpler ones cannot be deeper, and are not walked twice.
_DEPTH_CHECK_FROM = 256
MAX_RECORD_DEPTH = 100


def load_record(text: str) -> Any:
    """One JSON record of a log, or ``ValueError`` with a reason fit for a warning.

    Nesting is bounded: ``json.loads`` raises ``RecursionError`` on deep nesting (from
    about a thousand levels on Python 3.10), which is not a ``JSONDecodeError`` and used
    to end the reading of a whole file, and a record nested past
    :data:`MAX_RECORD_DEPTH` would do the same in the code that walks it afterwards.
    """
    try:
        data = json.loads(text)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
    if text.count("[") + text.count("{") > _DEPTH_CHECK_FROM:
        try:
            safeio.check_depth(data, MAX_RECORD_DEPTH)
        except safeio.LimitError as exc:
            raise ValueError(str(exc)) from exc
    return data
