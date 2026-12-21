"""Sign-in for a UI bound outside loopback.

An access token protects the UI: one that everyone shares, or one for each operator
named in an operators file (ADR 0007). The operator signs in once with it and gets a
random session id in an HttpOnly, SameSite=Strict cookie, so the token itself is not
kept by the browser or sent on every request. Scripts can send the token as a bearer
header instead. Sessions live only in this process and end when the server stops.

An operators file holds a name, a role and the SHA-256 digest of a token for each
person. The tokens are 256 random bits, so a plain digest is enough: there is nothing
to guess faster than the token itself, which is not true of a password. The file is
read again whenever it changes, and a session is only as good as its operator's entry,
so removing a line ends that person's access at once and nobody else's.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

COOKIE = "hw_session"
MIN_TOKEN_LENGTH = 32
SESSION_SECONDS = 12 * 3600
MAX_SESSIONS = 64
# The token is long enough that guessing it is not practical; the cap keeps a flood of
# wrong guesses from costing anything and makes one stand out to whoever runs the server.
FAILURES_PER_MINUTE = 10
# Wrong tokens are counted for each sender, so one sender cannot lock the others out, and
# across all senders at a higher mark, so many senders together are still bounded.
ALL_FAILURES_PER_MINUTE = 200
MAX_TRACKED_SENDERS = 1024
ROLES = ("analyst", "viewer")
MAX_OPERATORS = 500
MAX_OPERATORS_FILE = 1024 * 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


class AccessError(ValueError):
    pass


@dataclass(frozen=True)
class Operator:
    """Who a request is from. The name is empty when the token is the shared one."""

    name: str
    role: str

    @property
    def can_write(self) -> bool:
        return self.role == "analyst"


# Whoever holds the shared token, or reaches a UI that asks for no sign-in.
UNNAMED = Operator("", "analyst")


def token_digest(token: str) -> str:
    """The value an operators file holds for a token."""
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def parse_operators(raw: bytes) -> dict[bytes, Operator]:
    """Operators by token digest. Anything unexpected in the file is an error, not skipped."""
    if len(raw) > MAX_OPERATORS_FILE:
        raise AccessError("the operators file is too large")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        raise AccessError("the operators file is not valid YAML") from None
    if not isinstance(data, dict) or set(data) != {"operators"} or not isinstance(data["operators"], list):
        raise AccessError("the operators file must hold one key, operators, with a list")
    entries = data["operators"]
    if not entries:
        raise AccessError("the operators file names nobody")
    if len(entries) > MAX_OPERATORS:
        raise AccessError(f"the operators file can name at most {MAX_OPERATORS} operators")
    found: dict[bytes, Operator] = {}
    names: set[str] = set()
    for number, entry in enumerate(entries, start=1):
        where = f"operator {number}"
        if not isinstance(entry, dict) or set(entry) != {"name", "role", "token_sha256"}:
            raise AccessError(f"{where} must have exactly name, role and token_sha256")
        name, role, digest = entry["name"], entry["role"], entry["token_sha256"]
        if not isinstance(name, str) or _NAME.fullmatch(name) is None:
            raise AccessError(f"{where}: a name is 1 to 64 letters, digits or . _ @ -, starting with a letter or digit")
        if role not in ROLES:
            raise AccessError(f"{where}: role must be one of: {', '.join(ROLES)}")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest.lower()) is None:
            raise AccessError(f"{where}: token_sha256 must be 64 hexadecimal characters")
        key = bytes.fromhex(digest)
        if name.lower() in names:
            raise AccessError(f"{where}: the name is used twice")
        if key in found:
            raise AccessError(f"{where}: the token is used twice")
        names.add(name.lower())
        found[key] = Operator(name, role)
    return found


class Operators:
    """An operators file, read again when it changes.

    A file that has gone missing or no longer parses leaves nobody able to sign in until
    it is fixed: keeping the last good list would keep a removed operator.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._stamp, raw = self._read()
        if raw is None:
            raise AccessError("cannot read the operators file")
        self._known = parse_operators(raw)

    def _read(self) -> tuple[tuple[int, int] | None, bytes | None]:
        try:
            stat = self._path.stat()
            return (stat.st_mtime_ns, stat.st_size), self._path.read_bytes()
        except OSError:
            return None, None

    def _current(self) -> dict[bytes, Operator]:
        with self._lock:
            try:
                stat = self._path.stat()
                stamp: tuple[int, int] | None = (stat.st_mtime_ns, stat.st_size)
            except OSError:
                stamp = None
            if stamp != self._stamp:
                self._stamp, raw = self._read()
                try:
                    if raw is None:
                        raise AccessError("cannot read the operators file")
                    self._known = parse_operators(raw)
                except AccessError as exc:
                    self._known = {}
                    print(f"warning: {exc}; nobody can sign in until it is fixed", file=sys.stderr, flush=True)
            return self._known

    def by_token(self, candidate: str) -> Operator | None:
        digest = _digest(candidate)
        found = None
        # Every entry is compared, so the time taken does not say which one matched.
        for key, operator in self._current().items():
            if hmac.compare_digest(key, digest):
                found = operator
        return found

    def by_name(self, name: str) -> Operator | None:
        for operator in self._current().values():
            if operator.name == name:
                return operator
        return None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def read_token(path: Path) -> str:
    """Read an access token from a file the operator controls."""
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise AccessError(f"cannot read the token file: {exc.__class__.__name__}") from None
    if len(token) < MIN_TOKEN_LENGTH:
        raise AccessError(f"the token file must hold a token of at least {MIN_TOKEN_LENGTH} characters")
    if any(ch.isspace() or not ch.isprintable() for ch in token):
        raise AccessError("the token must be one line with no spaces")
    return token


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).digest()


class Access:
    def __init__(
        self,
        token: str | None = None,
        *,
        operators: Operators | None = None,
        secure_cookie: bool,
        session_seconds: int = SESSION_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (token is None) == (operators is None):
            raise AccessError("sign-in needs either one access token or an operators file")
        if token is not None and len(token) < MIN_TOKEN_LENGTH:
            raise AccessError(f"the access token must be at least {MIN_TOKEN_LENGTH} characters")
        # Comparing fixed-length digests keeps the check's time independent of the token.
        self._token = _digest(token) if token is not None else None
        self._operators = operators
        self.secure_cookie = secure_cookie
        self._session_seconds = session_seconds
        self._clock = clock
        self._sessions: dict[str, tuple[float, str]] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def operator_for(self, candidate: str) -> Operator | None:
        """Whose token this is, or None when it is nobody's."""
        if self._operators is not None:
            return self._operators.by_token(candidate)
        assert self._token is not None
        return UNNAMED if hmac.compare_digest(self._token, _digest(candidate)) else None

    def token_matches(self, candidate: str) -> bool:
        return self.operator_for(candidate) is not None

    def throttled(self, sender: str = "") -> bool:
        """True when this sender, or all senders together, sent too many wrong tokens in the last minute."""
        with self._lock:
            now = self._clock()
            self._failures = {
                key: kept for key, times in self._failures.items() if (kept := [t for t in times if now - t < 60])
            }
            if len(self._failures.get(sender, ())) >= FAILURES_PER_MINUTE:
                return True
            return sum(len(times) for times in self._failures.values()) >= ALL_FAILURES_PER_MINUTE

    def failed(self, sender: str = "") -> None:
        with self._lock:
            if sender not in self._failures and len(self._failures) >= MAX_TRACKED_SENDERS:
                # Too many senders to keep apart: the rest are counted together.
                sender = ""
            self._failures.setdefault(sender, []).append(self._clock())

    def start(self, operator: Operator = UNNAMED) -> str:
        session = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._sessions = {key: item for key, item in self._sessions.items() if item[0] > now}
            while len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=lambda key: self._sessions[key][0])
                del self._sessions[oldest]
            self._sessions[session] = (now + self._session_seconds, operator.name)
        return session

    def who(self, session: str | None) -> Operator | None:
        """The operator a session belongs to, as the operators file has them now."""
        if not session:
            return None
        with self._lock:
            item = self._sessions.get(session)
            if item is None:
                return None
            if item[0] <= self._clock():
                del self._sessions[session]
                return None
            name = item[1]
        if self._operators is None:
            return UNNAMED
        # Looked up on every request, so a removed operator's session stops working and a
        # changed role applies without signing in again.
        return self._operators.by_name(name)

    def valid(self, session: str | None) -> bool:
        return self.who(session) is not None

    def end(self, session: str | None) -> None:
        if session:
            with self._lock:
                self._sessions.pop(session, None)

    def cookie(self, session: str) -> str:
        parts = [f"{COOKIE}={session}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={self._session_seconds}"]
        if self.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)

    def cleared_cookie(self) -> str:
        parts = [f"{COOKIE}=", "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"]
        if self.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)


def session_from(cookie_header: str | None) -> str | None:
    """The session id in a Cookie header, without trusting the rest of the header."""
    if not cookie_header or len(cookie_header) > 8192:
        return None
    for part in cookie_header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name == COOKIE and value:
            return value
    return None


def bearer_from(header: str | None) -> str | None:
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()
