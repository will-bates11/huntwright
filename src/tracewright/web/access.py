"""Sign-in for a UI bound outside loopback.

A single access token protects the UI. The operator signs in once with it and gets a
random session id in an HttpOnly, SameSite=Strict cookie, so the token itself is not
kept by the browser or sent on every request. Scripts can send the token as a bearer
header instead. Sessions live only in this process and end when the server stops.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from pathlib import Path

COOKIE = "tw_session"
MIN_TOKEN_LENGTH = 32
SESSION_SECONDS = 12 * 3600
MAX_SESSIONS = 64
# The token is long enough that guessing it is not practical; the cap keeps a flood of
# wrong guesses from costing anything and makes one stand out to whoever runs the server.
FAILURES_PER_MINUTE = 10


class AccessError(ValueError):
    pass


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
        token: str,
        *,
        secure_cookie: bool,
        session_seconds: int = SESSION_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if len(token) < MIN_TOKEN_LENGTH:
            raise AccessError(f"the access token must be at least {MIN_TOKEN_LENGTH} characters")
        # Comparing fixed-length digests keeps the check's time independent of the token.
        self._token = _digest(token)
        self.secure_cookie = secure_cookie
        self._session_seconds = session_seconds
        self._clock = clock
        self._sessions: dict[str, float] = {}
        self._failures: list[float] = []
        self._lock = threading.Lock()

    def token_matches(self, candidate: str) -> bool:
        return hmac.compare_digest(self._token, _digest(candidate))

    def throttled(self) -> bool:
        """True when too many wrong tokens arrived in the last minute."""
        with self._lock:
            now = self._clock()
            self._failures = [t for t in self._failures if now - t < 60]
            return len(self._failures) >= FAILURES_PER_MINUTE

    def failed(self) -> None:
        with self._lock:
            self._failures.append(self._clock())

    def start(self) -> str:
        session = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._sessions = {key: end for key, end in self._sessions.items() if end > now}
            while len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=self._sessions.__getitem__)
                del self._sessions[oldest]
            self._sessions[session] = now + self._session_seconds
        return session

    def valid(self, session: str | None) -> bool:
        if not session:
            return False
        with self._lock:
            end = self._sessions.get(session)
            if end is None:
                return False
            if end <= self._clock():
                del self._sessions[session]
                return False
            return True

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
