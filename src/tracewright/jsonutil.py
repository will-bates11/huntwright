"""JSON parsing and encoding for untrusted log records, on the standard library.

Records come from exports an attacker may have written to. Parsing therefore turns every
failure, including nesting deep enough to exhaust the stack, into ValueError so a reader
can count the record as malformed and continue. NaN, Infinity, and numbers that overflow
to them are rejected so they never reach the store or a report.
"""

from __future__ import annotations

import json
import math


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def _reject_constant(name: str) -> float:
    raise ValueError(f"unsupported constant {name}")


def loads(data: bytes | str) -> object:
    """Parse one JSON value. Raises ValueError for anything that is not valid, finite JSON."""
    try:
        return json.loads(data, parse_float=_finite, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("nesting too deep") from exc


def dumps(value: object) -> str:
    """Compact JSON text. Raises TypeError or ValueError for values JSON cannot represent."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
