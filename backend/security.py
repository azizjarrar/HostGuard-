"""HTTP security helpers for HostGuard's stdlib web server (zero external deps)."""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections import deque
from urllib.parse import urlparse

DEFAULT_MAX_LOGIN_ATTEMPTS = 5
DEFAULT_LOGIN_WINDOW_SECONDS = 300.0
DEFAULT_LOCKOUT_SECONDS = 300.0
# Per-account limit across ALL addresses: slows distributed guessing, but is high enough that
# one visitor (locked out by address after 5 attempts) cannot lock the real owner out.
DEFAULT_MAX_ACCOUNT_ATTEMPTS = 50
_MAX_TRACKED_KEYS = 5000

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    (
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'",
    ),
)


class LoginRateLimiter:
    """Thread-safe sliding-window login limiter preventing password brute-force."""

    def __init__(
        self,
        max_attempts: int = DEFAULT_MAX_LOGIN_ATTEMPTS,
        window_seconds: float = DEFAULT_LOGIN_WINDOW_SECONDS,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
        max_keys: int = _MAX_TRACKED_KEYS,
    ) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = float(window_seconds)
        self.lockout_seconds = float(lockout_seconds)
        self.max_keys = max(10, int(max_keys))
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        expired_locks = [k for k, until in self._locked_until.items() if until <= now]
        for k in expired_locks:
            self._locked_until.pop(k, None)
        cutoff = now - self.window_seconds
        empty_keys = []
        for k, dq in self._failures.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                empty_keys.append(k)
        for k in empty_keys:
            self._failures.pop(k, None)

        if len(self._failures) > self.max_keys:
            for k in list(self._failures.keys())[: len(self._failures) - self.max_keys]:
                self._failures.pop(k, None)
                self._locked_until.pop(k, None)

    def check(self, *keys: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds). Blocked if any key is locked out."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._prune(ts)
            max_wait = 0.0
            for key in keys:
                if not key:
                    continue
                until = self._locked_until.get(key, 0.0)
                if until > ts:
                    max_wait = max(max_wait, until - ts)
            if max_wait > 0:
                return False, max(1, int(max_wait + 0.999))
            return True, 0

    def record_failure(self, *keys: str, now: float | None = None) -> int:
        """Record a failed attempt; returns lockout seconds if threshold reached, else 0."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds
        locked_for = 0
        with self._lock:
            self._prune(ts)
            for key in keys:
                if not key:
                    continue
                dq = self._failures.setdefault(key, deque())
                while dq and dq[0] < cutoff:
                    dq.popleft()
                dq.append(ts)
                if len(dq) >= self.max_attempts:
                    self._locked_until[key] = ts + self.lockout_seconds
                    dq.clear()
                    locked_for = max(locked_for, int(self.lockout_seconds))
        return locked_for

    def record_success(self, *keys: str) -> None:
        """Clear failure counters and lockouts after a valid login."""
        with self._lock:
            for key in keys:
                if not key:
                    continue
                self._failures.pop(key, None)
                self._locked_until.pop(key, None)


def apply_security_headers(handler) -> None:
    """Attach baseline browser security headers to every HTTP response."""
    for name, value in SECURITY_HEADERS:
        handler.send_header(name, value)


def client_address_key(handler) -> str:
    """Return the visitor's network address for rate limiting, looking through a local reverse proxy.

    X-Forwarded-For is trusted only when the connection comes from this machine (Caddy/Nginx), and only
    its last entry, which is the one the proxy itself added.
    """
    address = str(handler.client_address[0])
    try:
        if ipaddress.ip_address(address).is_loopback:
            forwarded = str(handler.headers.get("X-Forwarded-For", "")).split(",")[-1].strip()
            if forwarded:
                address = str(ipaddress.ip_address(forwarded))
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        # One IPv6 customer controls a whole /64
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def is_https_request(handler) -> bool:
    """True when served behind HTTPS reverse proxy (Caddy/Nginx) or HOSTGUARD_SECURE_COOKIES=true."""
    forced = os.getenv("HOSTGUARD_SECURE_COOKIES", "").strip().lower()
    if forced in ("1", "true", "yes"):
        return True
    proto = str(handler.headers.get("X-Forwarded-Proto", "")).split(",")[0].strip().lower()
    return proto == "https"


def is_same_origin_post(handler) -> bool:
    """Reject cross-site browser POSTs when Origin header does not match Host (CSRF defense-in-depth)."""
    origin = str(handler.headers.get("Origin", "")).strip()
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    parsed = urlparse(origin)
    origin_host = (parsed.netloc or "").strip().lower()
    req_host = str(handler.headers.get("Host", "")).strip().lower()
    if not origin_host or not req_host:
        return False
    return origin_host == req_host
