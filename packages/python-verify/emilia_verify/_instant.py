# SPDX-License-Identifier: Apache-2.0
"""The one reading of time text in this package.

    YYYY-MM-DD "T" hh:mm:ss [ "." 1*DIGIT ] ( "Z" / ( "+" / "-" ) hh:mm )

This is RFC 3339 with an upper-case T and Z and an explicit offset, holding a
date and time that exist. Everything else is unreadable: a date alone, a missing
offset, a space for the T, lower case, 30 February, hour 24, second 60, an offset
past 23:59, any leading or trailing character. A fraction may have any number of
digits; what lies below a millisecond is cut off, never rounded. "-00:00" is read
as UTC. The JavaScript (``packages/verify/src/instant.ts``) and Go
(``parseMillis``) verifiers read exactly the same texts to exactly the same
millisecond. All three are held to conformance/vectors/time-text.v1.json.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Any, Optional

_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)
# The datetime module knows the years 1 to 9999. The calendar repeats every 400
# years, so dates are counted inside one such cycle and never leave that range.
_DAYS_IN_400_YEARS = 146_097
_UNIX_EPOCH_ORDINAL = date(1970, 1, 1).toordinal()
_DAY_MS = 86_400_000


def instant_ms(value: Any) -> Optional[int]:
    """Milliseconds since 1970 UTC, or None when ``value`` is not readable time text."""
    match = _RFC3339.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    fraction, sign, offset_hour, offset_minute = match.groups(default="0")[6:]
    if hour > 23 or minute > 59 or second > 59 or int(offset_hour) > 23 or int(offset_minute) > 59:
        return None
    try:
        ordinal = date(year % 400 + 400, month, day).toordinal() + (year // 400 - 1) * _DAYS_IN_400_YEARS
    except ValueError:  # no such day
        return None
    offset = int(offset_hour) * 60 + int(offset_minute)
    minutes = hour * 60 + minute + (offset if sign == "-" else -offset)
    return ((ordinal - _UNIX_EPOCH_ORDINAL) * _DAY_MS + (minutes * 60 + second) * 1000
            + int(fraction[:3].ljust(3, "0")))


def instant_text(ms: float) -> str:
    """The UTC text of an instant, as JavaScript's ``toISOString`` writes it."""
    days, rest = divmod(int(ms), _DAY_MS)
    cycles, day = divmod(days + _UNIX_EPOCH_ORDINAL - 1, _DAYS_IN_400_YEARS)
    inside = date.fromordinal(day + 1)
    year = inside.year + cycles * 400
    seconds, milliseconds = divmod(rest, 1000)
    return (f"{year:04d}" if 0 <= year <= 9999 else f"{year:+07d}") + (
        f"-{inside.month:02d}-{inside.day:02d}"
        f"T{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}.{milliseconds:03d}Z")
