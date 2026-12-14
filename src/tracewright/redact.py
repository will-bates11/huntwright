"""Redact secrets before they are stored or exported.

Replacements keep the secret type and the original character span, never the value.
A short SHA-256 prefix is returned so the same token, key, or cookie can still be correlated.
Passwords get none; see _UNPRINTED_KINDS.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# A token starts where a run of token characters starts. Without the lookbehind every
# "eyJ" inside a long run would start a fresh scan to its end, which is quadratic.
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SAS = re.compile(r"(?i)(?:\?|&|\b)(?:sig|signature)=([A-Za-z0-9%._~+/-]{16,})")
_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|pwd|client_secret|refresh_token|access_token|id_token|"
    r"session_token|secret|api_key|accountkey)\b(\s*[:=]\s*)([^\s\"',;&]{4,})"
)
# PowerShell commands that produce a credential, on the right of an assignment. Only these
# names are skipped, so a password that merely looks like Verb-Noun is still masked.
_CODE_VALUE = re.compile(
    r"(?i)(?:convertto-securestring|convertfrom-securestring|read-host|get-credential|get-content|"
    r"get-secret|get-storedcredential|get-azkeyvaultsecret|new-object|import-clixml)(?:$|[^a-z0-9-])"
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
    return _render(value, _secret_spans(value))


_SECRET_HINTS = (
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


def _secret_spans(value: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    # Skip the scanner when nothing secret-shaped is present. This matters on large exports.
    lowered = value.lower()
    if not any(token in value or token in lowered for token in _SECRET_HINTS):
        return spans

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
        if _CODE_VALUE.match(match.group(3)):
            # "$password = ConvertTo-SecureString ..." assigns the result of a command, not
            # a secret. Masking the command name would hide it from detections; the
            # literal it is given is caught by the command-line patterns.
            continue
        add(match.group(1).lower(), match.start(3), match.end(3))
    for match in _COOKIE.finditer(value):
        add("cookie", match.start(3), match.end(3))
    for match in _COOKIE_PAIR.finditer(value):
        add("cookie", match.start(2), match.end(2))
    return spans


# Passwords get no fingerprint. A short unsalted hash of a password a person chose can be
# guessed offline, and as an event's token hash it would link unrelated events that reuse
# one password as if they shared a session. Tokens, keys and cookies keep theirs, so the
# same stolen token can still be followed across events.
_UNPRINTED_KINDS = frozenset({"password", "passwd", "pwd"})


# A value already masked, as when a reader masks the arguments it keeps and the stored
# event is masked again, is left as it is, so its offsets keep pointing at the original.
_MARKER = re.compile(r"\[REDACTED:[a-z0-9_-]{1,40}@\d{1,10}-\d{1,10}\]")


def _render(value: str, spans: list[tuple[int, int, str]]) -> Redaction:
    spans = [span for span in spans if not _MARKER.fullmatch(value[span[0] : span[1]])]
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
        if len(secret) >= 6 and kind not in _UNPRINTED_KINDS:
            prints.append(fingerprint(secret))
        pieces.append(_marker(kind, start, end))
        last = end
    pieces.append(value[last:])
    return Redaction("".join(pieces), tuple(prints))


# A password given to a command as a flag value: -p X, -Password "X", /pass:X, --secret=X.
# A bare "-p" also means "parents" or "port" in common tools, so a path or a number after
# it is kept; any other value after "-p" is masked, which can hide a harmless argument.
# A value can be quoted with escaped quotes, as in a command line quoted inside another
# string or a PowerShell module log's parameter binding: -Password \"secret\".
_CMD_VALUE = r"""(\\"[^"]*"|\\'[^']*'|"[^"]*"|'[^']*'|[^\s"']+)"""
_CMD_FLAG = re.compile(
    r"""(?i)(?:^|(?<=\s))(?:--?|/)(p|pw|pwd|pass|passwd|password|secret|token|apikey|api-key)"""
    r"""(?:\s+|[:=])""" + _CMD_VALUE
)
_NOT_A_PASSWORD = re.compile(r"""^["']?(?:\d+|[/\\.~$%-].*)["']?$""")
_CMD_SECURE_STRING = re.compile(
    r"""(?i)\bConvertTo-SecureString\s+(?:-String\s+)?(\\"[^"]*"|\\'[^']*'|"[^"]*"|'[^']*'|[^\s"'|;]+)"""
)
# MySQL clients take the password glued to the flag: mysql -u root -pSECRET.
_CMD_MYSQL = re.compile(r"(?i)\bmysql(?:dump|admin)?(?:\.exe)?\b[^|&;]*?\s-p([^\s\"']+)")
_CMD_NET = re.compile(r"""(?i)\bnet1?(?:\.exe)?["']?\s+(use|user)\b""")
_TOKEN = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")
_DRIVE = re.compile(r"^(?:[A-Za-z]:|\*)$")


def redact_command_line(value: str) -> Redaction:
    """Redact a process command line: every secret redact_text finds, plus passwords given
    as command arguments, which carry no secret-shaped marker of their own."""
    if not value:
        return Redaction(value, ())
    return _render(value, _command_line_spans(value))


def redact_arguments(args: list[str]) -> tuple[list[str], tuple[str, ...]]:
    """Redact a command given as separate arguments, as Linux audit records log it.

    The arguments are read as one command line, so a password that follows its flag as
    the next argument is still found, and each argument keeps only its own part of what
    was masked.
    """
    joined = " ".join(args)
    spans = _command_line_spans(joined) if joined else []
    if not spans:
        return list(args), ()
    out: list[str] = []
    prints: list[str] = []
    start = 0
    for arg in args:
        end = start + len(arg)
        own = [(max(s, start) - start, min(e, end) - start, kind) for s, e, kind in spans if s < end and e > start]
        red = _render(arg, own)
        out.append(red.text)
        prints.extend(red.fingerprints)
        start = end + 1
    return out, tuple(prints)


def _command_line_spans(value: str) -> list[tuple[int, int, str]]:
    found = _secret_spans(value)
    spans: list[tuple[int, int, str]] = []
    lowered = value.lower()
    # Each pattern needs one of these substrings; checking first keeps ingest fast.
    if "-" in value or "/" in value:
        for match in _CMD_FLAG.finditer(value):
            # Judge an escaped quote by the value inside it, not by its backslash.
            candidate = match.group(2)
            if candidate.startswith(('\\"', "\\'")):
                candidate = candidate[1:]
            if match.group(1).lower() == "p" and _NOT_A_PASSWORD.match(candidate):
                continue
            spans.append((match.start(2), match.end(2), "password"))
        if "mysql" in lowered:
            for match in _CMD_MYSQL.finditer(value):
                spans.append((match.start(1), match.end(1), "password"))
    if "securestring" in lowered:
        for match in _CMD_SECURE_STRING.finditer(value):
            spans.append((match.start(1), match.end(1), "password"))
    if "net" in lowered:
        for match in _CMD_NET.finditer(value):
            spans.extend(_net_password(value, match.end(), match.group(1).lower()))
    return found + spans


_NET_MAX_TOKENS = 16


def _net_password(value: str, offset: int, verb: str) -> list[tuple[int, int, str]]:
    r"""The password in "net use [drive] \\host\share PASSWORD /user:NAME" or
    "net user NAME PASSWORD /add". A "*" asks for the password and is kept."""
    positional: list[tuple[int, int, str]] = []
    after_user = False
    for count, match in enumerate(_TOKEN.finditer(value, offset)):
        token = match.group(0)
        # The grammar needs at most three positionals and a few switches. Stopping there
        # keeps a command that repeats "net use" thousands of times linear to scan.
        if count >= _NET_MAX_TOKENS or len(positional) >= 3:
            break
        if token in {"&", "&&", "|", "||", ";"}:
            break
        if token.startswith("/"):
            after_user = token.lower().startswith("/user:")
            continue
        positional.append((match.start(), match.end(), token))
        if after_user and verb == "use" and token != "*":
            # "net use \\host /user:NAME PASSWORD" puts the password after the user.
            return [(match.start(), match.end(), "password")]
        after_user = False
    if verb == "user":
        if len(positional) >= 2 and positional[1][2] != "*":
            return [(positional[1][0], positional[1][1], "password")]
        return []
    # net use [drive | *] [resource [password | *]]: the resource can be a UNC path or a
    # WebDAV URL, so the password is whatever positional follows it.
    if positional and _DRIVE.match(positional[0][2].strip("\"'")):
        positional = positional[1:]
    if len(positional) >= 2 and positional[1][2].strip("\"'") not in {"", "*"}:
        return [(positional[1][0], positional[1][1], "password")]
    return []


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
            if key.lower() not in _UNPRINTED_KINDS:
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
