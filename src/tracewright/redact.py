"""Redact secrets before they are stored or exported.

Replacements keep the secret type and the original character span, never the value.
A short SHA-256 prefix is returned so the same secret can still be correlated.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SAS = re.compile(r"(?i)(?:\?|&|\b)(?:sig|signature)=([A-Za-z0-9%._~+/-]{16,})")
_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|pwd|client_secret|refresh_token|access_token|id_token|"
    r"session_token|secret|api_key|accountkey)\b(\s*[:=]\s*)([^\s\"',;&]{4,})"
)
_COOKIE = re.compile(r"(?i)\b(cookie|set-cookie)\b(\s*:\s*)(\S.{0,500})")
_COOKIE_PAIR = re.compile(
    r"(?i)\b(ESTSAUTHPERSISTENT|ESTSAUTH|SignInStateCookie|\.AspNetCore\.Cookies)\s*=\s*([^\s;,]{6,})"
)
_SENSITIVE_PARAMS = {
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "id_token",
    "code",
    "secret",
    "api_key",
    "accountkey",
    "session",
}


@dataclass(frozen=True)
class Redaction:
    text: str
    fingerprints: tuple[str, ...]


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _marker(kind: str, start: int, end: int) -> str:
    return f"[REDACTED:{kind}@{start}-{end}]"


def redact_text(value: str) -> Redaction:
    """Replace secret-shaped substrings. Offsets refer to the input string."""
    if not value:
        return Redaction(value, ())
    # Skip the scanner when nothing secret-shaped is present. This matters on large exports.
    lowered = value.lower()
    if not any(
        token in value or token in lowered
        for token in (
            "eyJ",
            "bearer",
            "password",
            "passwd",
            "secret",
            "cookie",
            "sig=",
            "signature=",
            "AKIA",
            "BEGIN ",
            "token",
            "api_key",
            "accountkey",
            "ESTSAUTH",
        )
    ):
        return Redaction(value, ())

    spans: list[tuple[int, int, str]] = []

    def add(kind: str, start: int, end: int) -> None:
        if end > start:
            spans.append((start, end, kind))

    for match in _JWT.finditer(value):
        add("jwt", match.start(), match.end())
    for match in _BEARER.finditer(value):
        add("bearer", match.start(), match.end())
    for match in _PRIVATE_KEY.finditer(value):
        add("private_key", match.start(), match.end())
    for match in _AWS_KEY.finditer(value):
        add("aws_key", match.start(), match.end())
    for match in _SAS.finditer(value):
        add("sas", match.start(1), match.end(1))
    for match in _ASSIGN.finditer(value):
        add(match.group(1).lower(), match.start(3), match.end(3))
    for match in _COOKIE.finditer(value):
        add("cookie", match.start(3), match.end(3))
    for match in _COOKIE_PAIR.finditer(value):
        add("cookie", match.start(2), match.end(2))

    if not spans:
        return Redaction(value, ())

    spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    chosen: list[tuple[int, int, str]] = []
    cursor = -1
    for start, end, kind in spans:
        if start < cursor:
            continue
        chosen.append((start, end, kind))
        cursor = end

    pieces: list[str] = []
    prints: list[str] = []
    last = 0
    for start, end, kind in chosen:
        pieces.append(value[last:start])
        secret = value[start:end]
        if len(secret) >= 6:
            prints.append(fingerprint(secret))
        pieces.append(_marker(kind, start, end))
        last = end
    pieces.append(value[last:])
    return Redaction("".join(pieces), tuple(prints))


def redact_url(value: str) -> Redaction:
    """Keep the path and non-secret query keys. Redact secret query values and embedded tokens."""
    if not value:
        return Redaction(value, ())
    prints: list[str] = []
    try:
        parts = urlsplit(value)
    except ValueError:
        return redact_text(value)
    if not parts.query and "://" not in value and "?" not in value:
        return redact_text(value)
    path_red = redact_text(parts.path)
    prints.extend(path_red.fingerprints)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new_pairs: list[str] = []
    for key, item in pairs:
        if key.lower() in _SENSITIVE_PARAMS:
            prints.append(fingerprint(item) if item else fingerprint(key))
            new_pairs.append(f"{key}={_marker('param', 0, len(item))}")
            continue
        red = redact_text(item)
        prints.extend(red.fingerprints)
        new_pairs.append(f"{key}={red.text}")
    query = "&".join(new_pairs)
    rebuilt = urlunsplit((parts.scheme, parts.netloc, path_red.text, query, ""))
    rest = redact_text(rebuilt)
    prints.extend(rest.fingerprints)
    # Deduplicate while keeping order.
    seen: dict[str, None] = {}
    for item in prints:
        seen.setdefault(item, None)
    return Redaction(rest.text, tuple(seen))


def clip(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."
