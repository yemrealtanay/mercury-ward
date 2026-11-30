"""Domain ownership verification (B4: S1-02/03/04).

Flow
----
1. :func:`request_verification` creates (or returns) the user's
   :class:`~apps.scans.models.DomainVerification` row with a random token.
2. The user publishes a TXT record ``_mercuryward.<hostname>`` with the value
   ``mw-verify=<token>`` (see :func:`txt_record_name` / :func:`txt_record_value`).
3. :func:`verify` looks the record up and updates the row.
4. :func:`rotate_token` replaces a lost or leaked token; the verification is
   dropped until the new record is published and checked.

The policy gate re-runs the same check right before every active scan
(:func:`recheck`), so removing the record revokes the permission.

Outcomes (``VerificationResult.reason``):

* ``ok`` - a TXT string equals ``mw-verify=<token>`` exactly; row verified.
* ``record_missing`` - no TXT record at ``_mercuryward.<hostname>``
  (NXDOMAIN / no answer); verification is dropped.
* ``token_mismatch`` - TXT strings exist but none is an exact match;
  verification is dropped.
* ``dns_error`` - the lookup itself failed (timeout, no nameservers, ...);
  the row is left as it was, but callers must not treat it as a success.
* ``not_requested`` - the user has no verification row for that hostname.
* ``not_public`` - the hostname resolves to an internal / private address
  (or does not resolve); checked through ``netguard.public_addresses`` before
  the TXT lookup. The row is left as it was; never a success.

The token is never put in a result, log line, audit entry or error message.
"""

from __future__ import annotations

import hmac
import logging
import secrets
from dataclasses import dataclass

import dns.exception
import dns.resolver
from django.db import IntegrityError, transaction
from django.utils import timezone

from scanners import netguard
from scanners.base import ScannerValidationError

from .models import AuditLog, DomainVerification, normalize_hostname

logger = logging.getLogger(__name__)

TXT_PREFIX = "_mercuryward."
VALUE_PREFIX = "mw-verify="
#: Total time budget for one TXT lookup (seconds).
DNS_TIMEOUT = 5.0

OK = "ok"
RECORD_MISSING = "record_missing"
TOKEN_MISMATCH = "token_mismatch"
DNS_ERROR = "dns_error"
NOT_REQUESTED = "not_requested"
NOT_PUBLIC = "not_public"


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of one check. Holds no token, only the hostname and a reason."""

    ok: bool
    reason: str
    hostname: str = ""


def new_token() -> str:
    return secrets.token_urlsafe(24)


def txt_record_name(hostname: str) -> str:
    return f"{TXT_PREFIX}{normalize_hostname(hostname)}"


def txt_record_value(token: str) -> str:
    return f"{VALUE_PREFIX}{token}"


def _operator(user) -> str:
    try:
        return user.get_username()
    except AttributeError:
        return ""


def request_verification(user, hostname: str, *, operator: str | None = None
                         ) -> DomainVerification:
    """Return the user's verification row for ``hostname``, creating it if needed.

    The caller shows ``row.token`` to the user once, out of band (CLI / UI);
    it is not logged here. ``operator`` overrides the audit operator name
    (default: the user's username; the CLI passes ``cli:<username>``).
    """
    host = normalize_hostname(hostname)
    if not host:
        raise ValueError("A hostname is required.")
    row = DomainVerification.objects.filter(user=user, hostname=host).first()
    if row is not None:
        return row
    try:
        with transaction.atomic():
            row = DomainVerification.objects.create(
                user=user, hostname=host, token=new_token(),
                method=DomainVerification.Method.DNS_TXT,
            )
    except IntegrityError:  # concurrent request created it first
        return DomainVerification.objects.get(user=user, hostname=host)
    AuditLog.record(
        AuditLog.Event.DOMAIN_VERIFICATION_REQUESTED,
        target_value=host, operator=operator or _operator(user),
        detail=f"TXT record expected at {txt_record_name(host)}",
    )
    return row


def rotate_token(user, hostname: str, *, operator: str | None = None
                 ) -> DomainVerification:
    """Issue a new token for the user's existing row and drop its verification.

    Use when the token was lost or may have leaked. The old TXT value stops
    matching at once, so active scans are refused until the new record is
    published and checked. Other users' rows for the same hostname are not
    touched. Raises ``DomainVerification.DoesNotExist`` if the user has no
    row for ``hostname`` (start with :func:`request_verification`).

    As with :func:`request_verification`, the caller shows the new token once;
    it is not logged here.
    """
    host = normalize_hostname(hostname)
    if not host:
        raise ValueError("A hostname is required.")
    with transaction.atomic():
        row = DomainVerification.objects.select_for_update().get(user=user, hostname=host)
        was_verified = row.is_verified
        row.token = new_token()
        row.verified_at = None
        row.last_checked_at = None
        row.save(update_fields=["token", "verified_at", "last_checked_at"])
    AuditLog.record(
        AuditLog.Event.DOMAIN_TOKEN_ROTATED,
        target_value=host, operator=operator or _operator(user),
        detail=("New token issued; previous verification dropped" if was_verified
                else "New token issued (was not verified)")
        + f". TXT record expected at {txt_record_name(host)}",
    )
    return row


def _lookup_txt(name: str) -> list[str]:
    """Return the TXT strings at ``name`` (multi-string records joined).

    Raises ``dns.resolver.NXDOMAIN`` / ``NoAnswer`` when there is no record and
    other ``dns.exception.DNSException`` subclasses on lookup failure.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT
    answer = resolver.resolve(name, "TXT", lifetime=DNS_TIMEOUT)
    values = []
    for rdata in answer:
        chunks = getattr(rdata, "strings", None) or ()
        values.append(b"".join(chunks).decode("utf-8", errors="replace"))
    return values


def _check_dns(row: DomainVerification) -> str:
    try:
        values = _lookup_txt(txt_record_name(row.hostname))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return RECORD_MISSING
    except dns.exception.DNSException as exc:
        logger.warning("TXT lookup for %s failed: %s", row.hostname, type(exc).__name__)
        return DNS_ERROR
    except Exception as exc:  # noqa: BLE001 - resolver config errors and the like
        logger.warning("TXT lookup for %s failed: %s", row.hostname, type(exc).__name__)
        return DNS_ERROR
    if not values:
        return RECORD_MISSING
    expected = txt_record_value(row.token).encode()
    for value in values:
        if hmac.compare_digest(value.encode(), expected):
            return OK
    return TOKEN_MISMATCH


def _check_public(hostname: str) -> bool:
    """True if ``hostname`` resolves, and only to public addresses.

    Uses the scanners' own SSRF guard so verification and scanning agree on
    what "internal" means (and SCAN_ALLOW_PRIVATE_TARGETS works for the lab).
    """
    try:
        netguard.public_addresses(hostname)
    except (ScannerValidationError, OSError, UnicodeError, ValueError):
        return False
    return True


def check(row: DomainVerification, *, operator: str | None = None,
          audit_unchanged_failures: bool = True) -> VerificationResult:
    """Look up the TXT record for ``row`` and update it; audit state changes.

    A hostname that resolves to an internal/private address (or not at all)
    is refused before the TXT record is looked at: nobody can claim
    ownership of ``intranet.example.com -> 10.0.0.5``. The row is left as it
    was (a DNS hiccup must not wipe a good verification), but the result is
    not ``ok``, so the policy gate blocks active scans. ``operator``
    overrides the audit operator name (default: the row owner's username).

    ``audit_unchanged_failures=False`` is for the automatic re-checks of a
    pending verification (W-07, every few minutes): a failure that changes
    nothing (the row was not verified and still is not) is then not written
    to the audit log, so it is not filled with "record not there yet".
    Every change of state (verified, revoked) is always audited.
    """
    operator = operator or _operator(row.user)
    if not _check_public(row.hostname):
        if not audit_unchanged_failures:
            return VerificationResult(ok=False, reason=NOT_PUBLIC, hostname=row.hostname)
        AuditLog.record(
            AuditLog.Event.DOMAIN_VERIFICATION_FAILED, target_value=row.hostname,
            operator=operator,
            detail=f"{NOT_PUBLIC} (existing verification state unchanged)",
        )
        return VerificationResult(ok=False, reason=NOT_PUBLIC, hostname=row.hostname)

    reason = _check_dns(row)
    was_verified = row.is_verified
    now = timezone.now()

    if reason == OK:
        row.last_checked_at = now
        if not was_verified:
            row.verified_at = now
        # Only mark the row verified if its token is still the one we matched:
        # a rotate_token() during the DNS lookup must not let the old record
        # verify the new token.
        updated = DomainVerification.objects.filter(pk=row.pk, token=row.token).update(
            verified_at=row.verified_at, last_checked_at=now,
        )
        if not updated:
            row.refresh_from_db()
            AuditLog.record(
                AuditLog.Event.DOMAIN_VERIFICATION_FAILED, target_value=row.hostname,
                operator=operator, detail=f"{TOKEN_MISMATCH} (token rotated during check)",
            )
            return VerificationResult(ok=False, reason=TOKEN_MISMATCH, hostname=row.hostname)
        if not was_verified:
            AuditLog.record(AuditLog.Event.DOMAIN_VERIFIED, target_value=row.hostname,
                            operator=operator, detail="TXT record matched")
    elif reason in (RECORD_MISSING, TOKEN_MISMATCH):
        row.verified_at = None
        row.last_checked_at = now
        row.save(update_fields=["verified_at", "last_checked_at"])
        event = (AuditLog.Event.DOMAIN_VERIFICATION_REVOKED if was_verified
                 else AuditLog.Event.DOMAIN_VERIFICATION_FAILED)
        if was_verified or audit_unchanged_failures:
            AuditLog.record(event, target_value=row.hostname, operator=operator, detail=reason)
    elif audit_unchanged_failures:  # DNS_ERROR: row kept as it is; the check did not happen
        AuditLog.record(
            AuditLog.Event.DOMAIN_VERIFICATION_FAILED, target_value=row.hostname,
            operator=operator,
            detail=f"{reason} (existing verification state unchanged)",
        )
    return VerificationResult(ok=reason == OK, reason=reason, hostname=row.hostname)


def verify(user, hostname: str, *, operator: str | None = None) -> VerificationResult:
    """Check the TXT record for the user's own verification of ``hostname``.

    Only the user's own row (and therefore their own token) is ever checked;
    a record holding someone else's token is a ``token_mismatch``.
    """
    host = normalize_hostname(hostname)
    row = None
    if host and getattr(user, "pk", None) is not None:
        row = (DomainVerification.objects.select_related("user")
               .filter(user=user, hostname=host).first())
    if row is None:
        return VerificationResult(ok=False, reason=NOT_REQUESTED, hostname=host)
    return check(row, operator=operator)
