"""Timestamp helpers.

Every timestamp inside Vigie is a timezone-aware ``datetime`` in UTC. Parsers
convert at the boundary so that sorting, correlation windows and the report
timeline never mix local and UTC times.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone, tzinfo
from functools import lru_cache

UTC = timezone.utc

# The ISO 8601 forms logs use, read the same way on every Python version: what
# datetime.fromisoformat() accepts grew a lot in 3.11 (offsets without a colon, comma
# fractions, the basic format, week dates), so the same log would lose records on 3.10
# and keep them on 3.13. Basic format ("20240303T101501Z") and week dates are rejected
# everywhere: no log Vigie reads writes them.
_ISO8601 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})"  # date
    r"(?:[Tt ]([0-9]{2})(?::([0-9]{2})(?::([0-9]{2})(?:[.,]([0-9]+))?)?)?"  # time
    r"(?:([Zz])| ?([+-])([0-9]{2})(?::?([0-9]{2}))?)?)?"  # offset
)


def ensure_utc(value: datetime) -> datetime:
    """Return ``value`` converted to UTC. Naive datetimes are rejected.

    A naive datetime is ambiguous (local time of which host?), so the caller
    must decide which timezone applies and attach it explicitly.
    """
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"naive datetime is ambiguous, attach a timezone first: {value!r}")
    return value.astimezone(UTC)


def parse_iso8601(text: str, default_tz: tzinfo | None = None) -> datetime:
    """Parse an ISO 8601 timestamp and return it in UTC, the same on every Python version.

    Accepts ``YYYY-MM-DD``, optionally followed by ``T`` (or a space) and ``HH``,
    ``HH:MM`` or ``HH:MM:SS``, with fractional seconds of any length after a dot or
    a comma (truncated to microseconds), and an offset: ``Z``, ``+HH:MM``, ``+HHMM``
    or ``+HH``, after an optional space. A timestamp without an offset is interpreted
    in ``default_tz``; if none is given it is rejected.
    """
    match = _ISO8601.fullmatch(text.strip())
    if match is None:
        raise ValueError(f"invalid ISO 8601 timestamp: {text!r}")
    year, month, day, hour, minute, second, fraction, zulu, sign, off_h, off_m = match.groups()
    try:
        offset = UTC if zulu else _offset(sign, off_h, off_m) if sign else None
        parsed = datetime(
            int(year),
            int(month),
            int(day),
            int(hour or 0),
            int(minute or 0),
            int(second or 0),
            int(fraction[:6].ljust(6, "0")) if fraction else 0,
            tzinfo=offset,
        )
    except ValueError as exc:  # month 13, 25:00, a +24:00 offset...
        raise ValueError(f"invalid ISO 8601 timestamp: {text!r}") from exc
    if parsed.tzinfo is None:
        if default_tz is None:
            raise ValueError(f"timestamp has no timezone and no default was given: {text!r}")
        parsed = parsed.replace(tzinfo=default_tz)
    return ensure_utc(parsed)


@lru_cache(maxsize=64)
def _offset(sign: str, hours: str, minutes: str | None) -> tzinfo:
    if minutes and int(minutes) > 59:
        raise ValueError(f"offset minutes out of range: {minutes}")
    delta = timedelta(hours=int(hours), minutes=int(minutes or 0))
    return timezone(-delta if sign == "-" else delta)
