"""Shared fixed-window request limits (W-02, moved to Redis in W-05).

The counters live in Django's ``default`` cache, which is Redis outside the
test runner (``CACHES`` in ``mercuryward/settings.py``). Every web process
and every worker therefore shares one count per key; before W-05 each
process counted on its own.

Keys hold only a SHA-256 of their parts, never a user name, an e-mail
address, an IP address or a hostname.

Counting is atomic: a key is created with ``add`` (``SET NX`` in Redis) and
then raised with ``incr`` (``INCRBY``), so two processes can never both see
"one left" and both pass. A use over the limit is refused; it still raises
the counter, which does not matter for a fixed window.

**Fail closed.** If the cache cannot be reached (Redis down, network error)
the use is refused and a warning is logged. A limit that silently stops
working would be worse than a short outage of the limited actions; login,
page views and reading results do not depend on these counters, only the
actions that cost something or reach other people do.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger("apps.core.ratelimit")

_PREFIX = "rl:"


class LimitUnavailable(Exception):
    """The counter store could not be reached; callers treat this as "refuse"."""


def key(bucket: str, *parts: object) -> str:
    raw = "\x1f".join(str(p).strip().lower() for p in parts)
    return f"{_PREFIX}{bucket}:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _incr(cache_key: str, amount: int, window: int) -> int:
    """Raise ``cache_key`` by ``amount`` inside a ``window``-second window."""
    try:
        if cache.add(cache_key, amount, timeout=window):
            return amount
        try:
            return int(cache.incr(cache_key, amount))
        except ValueError:  # expired between add() and incr()
            if cache.add(cache_key, amount, timeout=window):
                return amount
            return int(cache.incr(cache_key, amount))
    except ValueError:
        raise
    except Exception as exc:  # redis.ConnectionError, TimeoutError, ...
        logger.warning("rate limit store unavailable: %s", type(exc).__name__)
        raise LimitUnavailable() from exc


def _decr(cache_key: str, amount: int) -> None:
    try:
        cache.decr(cache_key, amount)
    except Exception:  # expired meanwhile or store down: nothing to give back
        pass


def count(bucket: str, *parts: object, window: int, amount: int = 1) -> int:
    """Add ``amount`` uses and return the new total (raises :class:`LimitUnavailable`)."""
    return _incr(key(bucket, *parts), amount, window)


def current(bucket: str, *parts: object) -> int:
    """Uses counted in the current window (0 if none, or if the store is down)."""
    try:
        return int(cache.get(key(bucket, *parts), 0) or 0)
    except Exception as exc:
        logger.warning("rate limit store unavailable: %s", type(exc).__name__)
        return 0


def reset(bucket: str, *parts: object) -> None:
    try:
        cache.delete(key(bucket, *parts))
    except Exception as exc:
        logger.warning("rate limit store unavailable: %s", type(exc).__name__)


def hit(bucket: str, *parts: object, limit: int, window: int, amount: int = 1) -> bool:
    """Count ``amount`` uses; False if that goes over ``limit`` or the store is down."""
    return consume([Rule(bucket, tuple(parts), limit, window)], amount=amount) is None


@dataclass(frozen=True)
class Rule:
    bucket: str
    parts: Tuple[object, ...]
    limit: int
    window: int


UNAVAILABLE = "unavailable"


def consume(rules: Sequence[Rule], *, amount: int = 1) -> Optional[str]:
    """Count ``amount`` uses against every rule, all or nothing.

    Returns ``None`` if every rule allowed it, otherwise the bucket of the
    first rule that refused (or :data:`UNAVAILABLE`). When a rule refuses,
    the uses already added to the earlier rules are taken back, so a refused
    request does not eat into the other limits.
    """
    done = []
    for rule in rules:
        cache_key = key(rule.bucket, *rule.parts)
        try:
            total = _incr(cache_key, amount, rule.window)
        except LimitUnavailable:
            for k in done:
                _decr(k, amount)
            return UNAVAILABLE
        done.append(cache_key)
        if total > rule.limit:
            for k in done:
                _decr(k, amount)
            return rule.bucket
    return None


# ---------------------------------------------------------------------------
# Scan requests: per user, per target and per client IP address
# ---------------------------------------------------------------------------

SCAN_WINDOW_SECONDS = 3600


def _setting(name: str, default: int) -> int:
    return int(getattr(settings, name, default))


def scan_rules(*, user_id, hostname: str, ip: Optional[str]) -> Sequence[Rule]:
    """The three limits every scan request passes (web interface and API).

    * per user: one account cannot start more than ``SCAN_LIMIT_PER_USER``
      scans an hour;
    * per target: all accounts together cannot start more than
      ``SCAN_LIMIT_PER_TARGET`` scans an hour on one hostname, so a site is
      never hammered by many accounts;
    * per IP address: ``SCAN_LIMIT_PER_IP`` an hour from one client address
      (see :func:`apps.core.clientip.client_ip`), so many accounts from one
      place do not add up.

    A quick check counts each of its scans. Scheduled monitoring (W-06) has
    no client and passes ``ip=None``: the per-user and per-target limits
    still apply.
    """
    owner = user_id if user_id is not None else "anonymous"
    rules = [
        Rule("scan-user", (owner,), _setting("SCAN_LIMIT_PER_USER", 120), SCAN_WINDOW_SECONDS),
        Rule("scan-target", (hostname,), _setting("SCAN_LIMIT_PER_TARGET", 60),
             SCAN_WINDOW_SECONDS),
    ]
    if ip is not None:
        rules.append(Rule("scan-ip", (ip,), _setting("SCAN_LIMIT_PER_IP", 240),
                          SCAN_WINDOW_SECONDS))
    return rules


SCAN_LIMIT_MESSAGES = {
    "scan-user": "You have started the maximum number of checks for this hour. "
                 "Please try again later.",
    "scan-target": "This website has been checked many times in the last hour. "
                   "Please try again later.",
    "scan-ip": "Too many checks have been started from your network in the last hour. "
               "Please try again later.",
    UNAVAILABLE: "Checks cannot be started right now. Please try again in a few minutes.",
}


def allow_scans(*, user_id, hostname: str, ip: Optional[str],
                amount: int = 1) -> Optional[str]:
    """Count ``amount`` scans; ``None`` if allowed, else the refusing bucket."""
    return consume(scan_rules(user_id=user_id, hostname=hostname, ip=ip), amount=amount)
