"""Parse timestamps from Microsoft and Elastic exports into naive UTC."""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_FRACTION = re.compile(r"(\.\d+)(?=Z|[+-]\d{2}:?\d{2}$|$)")
_DOTNET = re.compile(r"/Date\((-?\d+)\)/")
# IANA keys only. zoneinfo refuses paths itself; this keeps the error message plain too.
_ZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+){0,3}")


def parse_zone(name: str) -> tzinfo:
    """The zone for an IANA name such as America/Chicago, or UTC for "UTC"."""
    if name.upper() == "UTC":
        return UTC
    if len(name) > 64 or not _ZONE_NAME.fullmatch(name):
        raise ValueError(f"unknown time zone {name!r}")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"unknown time zone {name!r}") from exc


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def parse_time(value: object) -> datetime | None:
    if value is None or value is False:
        return None
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if number > 10_000_000_000:
            number = number / 1000.0
        try:
            return datetime.fromtimestamp(number, tz=UTC).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none", "-"}:
        return None
    dotted = _DOTNET.search(text)
    if dotted:
        return parse_time(int(dotted.group(1)))
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    match = _FRACTION.search(text)
    if match and len(match.group(1)) > 7:
        # fromisoformat accepts at most 6 fractional digits.
        text = text[: match.start(1)] + match.group(1)[:7] + text[match.end(1) :]
    try:
        return as_utc(datetime.fromisoformat(text))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None
