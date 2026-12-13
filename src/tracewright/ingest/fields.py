"""Small, defensive readers for single field values of untrusted records."""

from __future__ import annotations

import ipaddress

from tracewright.jsonutil import dumps, loads


def as_obj(value: object) -> object:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return loads(stripped)
            except ValueError:
                return value
    return value


def text(value: object, limit: int = 2000) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (dict, list)):
        try:
            raw = dumps(value)
        except (TypeError, ValueError):
            raw = str(value)
    else:
        raw = str(value).strip()
    if not raw or raw.lower() in {"null", "none", "-", "n/a"}:
        return None
    return raw[:limit]


def ip(value: object) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    raw = text(value, 80)
    if not raw:
        return None
    if raw.count(":") == 1 and "." in raw:
        raw = raw.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    # Domain controllers write IPv4 clients as ::ffff:a.b.c.d; store the IPv4 form so they
    # join the same address seen elsewhere.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)
