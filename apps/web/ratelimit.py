"""Small fixed-window counters in Django's cache (W-02).

Used for actions that cost us something or reach other people: DNS checks,
quick scans and the "send to my web person" e-mail. Keys hold only a
SHA-256 of their parts, never an e-mail address or a hostname. Like
:mod:`apps.web.throttle`, the cache is per process until ``CACHES`` points at
Redis (W-05), which only makes the limits stricter per process, never looser
in total than processes x limit.
"""

from __future__ import annotations

import hashlib

from django.core.cache import cache

_PREFIX = "web:rl:"


def _key(bucket: str, *parts: object) -> str:
    raw = "\x1f".join(str(p).strip().lower() for p in parts)
    return f"{_PREFIX}{bucket}:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hit(bucket: str, *parts: object, limit: int, window: int) -> bool:
    """Count one use; return False (and do not count) if the limit is reached."""
    key = _key(bucket, *parts)
    if cache.add(key, 1, timeout=window):
        return True
    try:
        current = int(cache.get(key, 0))
        if current >= limit:
            return False
        cache.incr(key)
        return True
    except ValueError:  # expired between add() and incr()
        cache.add(key, 1, timeout=window)
        return True
