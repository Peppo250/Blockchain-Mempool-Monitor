"""Password hashing (bcrypt), JWTs with expiry, role checks and a login rate limiter."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

import bcrypt
import jwt

ROLES = ("viewer", "operator", "admin")
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
MIN_PASSWORD_LEN = 12

# Pre-computed hash used to equalise timing when the username does not exist.
_DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt()).decode()


def _pw_bytes(pw: str) -> bytes:
    b = pw.encode("utf-8")
    if len(b) > 72:  # bcrypt silently ignores bytes beyond 72; reject instead of truncating
        raise ValueError("password longer than 72 bytes")
    return b


def hash_password(pw: str) -> str:
    if len(pw) < MIN_PASSWORD_LEN:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    return bcrypt.hashpw(_pw_bytes(pw), bcrypt.gensalt(rounds=12)).decode()


def verify_password(pw: str, hashed: str | None) -> bool:
    try:
        return bcrypt.checkpw(_pw_bytes(pw), (hashed or _DUMMY_HASH).encode()) and hashed is not None
    except ValueError:
        return False


def create_token(secret: str, username: str, role: str, ttl_minutes: int) -> tuple[str, int]:
    now = int(time.time())
    exp = now + ttl_minutes * 60
    token = jwt.encode({"sub": username, "role": role, "iat": now, "exp": exp}, secret, algorithm="HS256")
    return token, exp


def decode_token(secret: str, token: str) -> dict:
    return jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["exp", "sub", "role"]})


def has_role(actual: str, required: str) -> bool:
    return ROLE_RANK.get(actual, -1) >= ROLE_RANK[required]


class RateLimiter:
    """Sliding-window limiter keyed by client (in-memory; use a shared store if you run >1 replica)."""

    def __init__(self, max_events: int, window_seconds: int):
        self.max, self.window = max_events, window_seconds
        self._events: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._events[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max:
                return False
            q.append(now)
            return True

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)
