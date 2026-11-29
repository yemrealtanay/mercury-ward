"""Failed-login limits for the web login form and the admin login (W-01, W-05).

Two counters, both kept in the shared Redis cache (``apps.core.ratelimit``):

* **per username:** after ``WEB_LOGIN_MAX_FAILURES`` failed attempts for one
  username, that username cannot log in for ``WEB_LOGIN_LOCKOUT_SECONDS``
  (counted from the first failure), even with the right password. The web
  login and ``/admin/login/`` share this counter, so an attacker does not get
  two sets of attempts.
* **per client IP address** (:func:`apps.core.clientip.client_ip`): after
  ``WEB_LOGIN_MAX_FAILURES_PER_IP`` failures from one address in the same
  window, no login from that address is accepted, whatever the username.
  This stops one source trying a few passwords on many accounts.

The limits apply whether or not the username exists, so they do not reveal
which accounts exist. Keys hold only SHA-256 digests, never the name or the
address.

If the cache cannot be reached, logins are refused (fail closed): a lockout
that silently stops working under an outage would invite exactly the attack
it is there to stop.
"""

from __future__ import annotations

from typing import Optional

from django.conf import settings

from apps.core import ratelimit

USER_BUCKET = "login-user"
IP_BUCKET = "login-ip"


def _key(username: str) -> str:
    return ratelimit.key(USER_BUCKET, username or "")


def max_failures() -> int:
    return int(getattr(settings, "WEB_LOGIN_MAX_FAILURES", 5))


def max_failures_per_ip() -> int:
    return int(getattr(settings, "WEB_LOGIN_MAX_FAILURES_PER_IP", 30))


def lockout_seconds() -> int:
    return int(getattr(settings, "WEB_LOGIN_LOCKOUT_SECONDS", 900))


def failures(username: str) -> int:
    return ratelimit.current(USER_BUCKET, username or "")


def ip_failures(ip: str) -> int:
    return ratelimit.current(IP_BUCKET, ip or "")


LOCKED_USER = "user"
LOCKED_IP = "ip"
UNAVAILABLE = "unavailable"


def lock_reason(username: str, ip: Optional[str] = None) -> Optional[str]:
    """Why a login must be refused now, or ``None`` if it may be tried."""
    from django.core.cache import cache

    keys = [_key(username)]
    if ip is not None:
        keys.append(ratelimit.key(IP_BUCKET, ip))
    try:
        values = cache.get_many(keys)
    except Exception:  # store down: fail closed
        return UNAVAILABLE
    if int(values.get(keys[0], 0) or 0) >= max_failures():
        return LOCKED_USER
    if ip is not None and int(values.get(keys[1], 0) or 0) >= max_failures_per_ip():
        return LOCKED_IP
    return None


def is_locked(username: str, ip: Optional[str] = None) -> bool:
    return lock_reason(username, ip) is not None


def record_failure(username: str, ip: Optional[str] = None) -> int:
    """Count one failed attempt; return the username's count in the window."""
    window = lockout_seconds()
    try:
        if ip is not None:
            ratelimit.count(IP_BUCKET, ip, window=window)
        return ratelimit.count(USER_BUCKET, username or "", window=window)
    except ratelimit.LimitUnavailable:
        return max_failures()


def reset(username: str) -> None:
    """Forget the username's failures after a successful login (the IP count stays)."""
    ratelimit.reset(USER_BUCKET, username or "")
