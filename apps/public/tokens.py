"""Confirmation links: signed, single-use, valid for a limited time.

A token is ``TimestampSigner`` output over ``{"r": <request id>, "n": <nonce>}``
(salted with :data:`SALT`, keyed with ``SECRET_KEY``). Only the SHA-256 of the
nonce is stored on the request, and it is cleared when the link is used, so:

* a changed or forged token fails the signature;
* a token older than ``PUBLIC_CONFIRMATION_HOURS`` fails ``max_age`` (and the
  request's own ``confirm_expires_at``);
* a token can be used once: the switch ``pending -> scanning`` is one
  conditional UPDATE on the stored hash;
* a token belongs to one request: the request id is inside the signature and
  the nonce must match that request's hash, so a token cannot confirm another
  person's request.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import timedelta

from django.conf import settings
from django.core import signing
from django.utils import timezone

from .models import PublicScanRequest

SALT = "apps.public.confirm.v1"


class InvalidToken(Exception):
    """The link is unknown, changed, used or expired."""


def confirmation_hours() -> int:
    return max(1, int(getattr(settings, "PUBLIC_CONFIRMATION_HOURS", 24)))


def _digest(nonce: str) -> str:
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()


def issue(req: PublicScanRequest) -> str:
    """New token for ``req``; stores the nonce hash and expiry on the row (saved)."""
    nonce = secrets.token_urlsafe(24)
    req.confirm_token_hash = _digest(nonce)
    req.confirm_expires_at = timezone.now() + timedelta(hours=confirmation_hours())
    req.save(update_fields=["confirm_token_hash", "confirm_expires_at"])
    return signing.TimestampSigner(salt=SALT).sign_object({"r": str(req.pk), "n": nonce})


def _parse(token: str):
    try:
        value = signing.TimestampSigner(salt=SALT).unsign_object(
            token or "", max_age=confirmation_hours() * 3600)
    except (signing.BadSignature, ValueError, TypeError):  # SignatureExpired included
        raise InvalidToken() from None
    if not isinstance(value, dict) or not isinstance(value.get("r"), str) \
            or not isinstance(value.get("n"), str):
        raise InvalidToken()
    return value["r"], value["n"]


def lookup(token: str) -> PublicScanRequest:
    """The pending request ``token`` confirms (nothing is changed)."""
    request_id, nonce = _parse(token)
    try:
        req = PublicScanRequest.objects.get(pk=request_id, status=PublicScanRequest.Status.PENDING)
    except (PublicScanRequest.DoesNotExist, ValueError, signing.BadSignature):
        raise InvalidToken() from None
    except Exception:  # malformed UUID (ValidationError)
        raise InvalidToken() from None
    if not req.confirm_token_hash or not hmac.compare_digest(req.confirm_token_hash,
                                                             _digest(nonce)):
        raise InvalidToken()
    if req.confirm_expires_at is None or req.confirm_expires_at <= timezone.now():
        raise InvalidToken()
    return req


def consume(token: str) -> PublicScanRequest:
    """Use ``token`` once: the request switches to ``scanning``. Raises :class:`InvalidToken`."""
    req = lookup(token)
    now = timezone.now()
    changed = PublicScanRequest.objects.filter(
        pk=req.pk, status=PublicScanRequest.Status.PENDING,
        confirm_token_hash=req.confirm_token_hash, confirm_expires_at__gt=now,
    ).update(status=PublicScanRequest.Status.SCANNING, confirm_token_hash="", confirmed_at=now)
    if not changed:  # used at the same moment by another request
        raise InvalidToken()
    req.refresh_from_db()
    return req
