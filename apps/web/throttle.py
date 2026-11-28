"""Failed-login limit for the web login form.

After ``WEB_LOGIN_MAX_FAILURES`` failed attempts for one username, that
username cannot log in for ``WEB_LOGIN_LOCKOUT_SECONDS`` (counted from the
first failure), even with the right password. The count is kept per username,
not per IP address: behind a proxy every visitor can share one address, so an
IP limit needs the proxy configuration of W-05.

The limit applies whether or not the username exists, so it does not reveal
which accounts exist. The cache key holds only a SHA-256 of the lower-cased
username, never the name itself.

The counter lives in Django's cache. Until ``CACHES`` points at Redis (W-05)
that is the per-process local-memory cache, so each web process counts on its
own; the limit is then "per process", still far below a brute-force rate.
"""

from __future__ import annotations

import hashlib

from django.conf import settings
from django.core.cache import cache

_PREFIX = "web:login-failures:"


def _key(username: str) -> str:
    digest = hashlib.sha256((username or "").strip().lower().encode("utf-8")).hexdigest()
    return _PREFIX + digest


def max_failures() -> int:
    return int(getattr(settings, "WEB_LOGIN_MAX_FAILURES", 5))


def lockout_seconds() -> int:
    return int(getattr(settings, "WEB_LOGIN_LOCKOUT_SECONDS", 900))


def failures(username: str) -> int:
    return int(cache.get(_key(username), 0))


def is_locked(username: str) -> bool:
    return failures(username) >= max_failures()


def record_failure(username: str) -> int:
    """Count one failed attempt and return the number in the current window."""
    key = _key(username)
    if cache.add(key, 1, timeout=lockout_seconds()):
        return 1
    try:
        return int(cache.incr(key))
    except ValueError:  # expired between add() and incr()
        cache.add(key, 1, timeout=lockout_seconds())
        return 1


def reset(username: str) -> None:
    cache.delete(_key(username))
