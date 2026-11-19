"""S1-06: abuse tests for B4 ownership verification.

B4 (S1-02/03/04) is not merged yet, so every test here is marked
``@unittest.expectedFailure``. The project runs ``manage.py test`` (unittest),
where an expected failure that starts passing is an *unexpected success* and
fails the run - the same contract as pytest's ``xfail(strict=True)``. When B4
lands, remove the decorators one by one as the tests go green.

Design under test (from CLAUDE.md / sprint plan)
------------------------------------------------
* ``DomainVerification(user, hostname, token, method, verified_at,
  last_checked_at, created_at)``, unique ``(user, hostname)``.
* ``assert_scan_allowed(scanner, target, user)`` - ownership is per USER +
  EXACT hostname; subdomains are not covered.
* ``verify(user, hostname) -> VerificationResult(ok, reason)`` with reason in
  ``ok`` / ``record_missing`` / ``token_mismatch`` / ``dns_error``.
* Proof: TXT ``_mercuryward.<hostname>`` containing ``"mw-verify=<token>"``.

Assumed locations (change ``_b4()`` / ``_scan_for()`` if B4 differs):
``apps.scans.models.DomainVerification``, ``apps.scans.verification.verify`` and
``VerificationResult``; the worker finds the scan's user via ``Scan.user`` when
that field exists (S1-10), otherwise via ``requested_by``.

Tests never touch the network: DNS goes through a fake installed on
``dns.resolver.Resolver.resolve`` (which also backs ``dns.resolver.resolve``),
and ``socket.getaddrinfo`` raises if anything tries a real lookup.
"""

from __future__ import annotations

import json
import logging
import unittest
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.scans.models import AuditLog, Scan, Target
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, ScanResult
from scanners.registry import scanners

POST_URL = "/api/scans/"
METHOD = "dns_txt"

ALICE_TOKEN = "alice-token-3f9c1d7e5b2a4c6d"
BOB_TOKEN = "bob-token-8e1f2a3b4c5d6e7f"
ALL_TOKENS = (ALICE_TOKEN, BOB_TOKEN)

xfail_b4 = unittest.expectedFailure  # strict: unexpected success fails the run


def setUpModule():
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


def _b4():
    """Import the B4 API lazily so this module loads before B4 exists."""
    from apps.scans.models import DomainVerification
    from apps.scans.verification import VerificationResult, verify

    return DomainVerification, verify, VerificationResult


# --------------------------------------------------------------------------- #
# Fake DNS
# --------------------------------------------------------------------------- #

def _txt_rdata(value: str):
    rdata = MagicMock()
    rdata.strings = [value.encode()]
    rdata.to_text.return_value = f'"{value}"'
    return rdata


class FakeDns:
    """Maps a query name to TXT strings or to an exception instance."""

    def __init__(self, records=None):
        self.records = dict(records or {})
        self.queries = []

    def __call__(self, qname, rdtype="A", *args, **kwargs):
        name = str(qname).rstrip(".").lower()
        self.queries.append((name, str(rdtype).upper()))
        answer = self.records.get(name, dns.resolver.NXDOMAIN())
        if isinstance(answer, BaseException):
            raise answer
        return [_txt_rdata(v) for v in answer]


def _no_network(*args, **kwargs):
    raise AssertionError("test tried to use the real network")


class FakeDnsMixin:
    """Installs :class:`FakeDns` for every test; ``self.dns.records`` is editable."""

    def setUp(self):
        super().setUp()
        self.dns = FakeDns()
        for target, fake in (("dns.resolver.Resolver.resolve", self.dns),
                             ("socket.getaddrinfo", _no_network)):
            patcher = patch(target, side_effect=fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def publish(self, hostname, *values):
        self.dns.records[f"_mercuryward.{hostname}"] = list(values)

    def dns_fails(self, hostname, exc):
        self.dns.records[f"_mercuryward.{hostname}"] = exc


# --------------------------------------------------------------------------- #
# Scanners and fixtures
# --------------------------------------------------------------------------- #

class AbuseActiveScanner(BaseScanner):
    slug = "stub-abuse-active"
    name = "Stub active scanner (abuse tests)"
    target_kinds = ("domain", "url")
    is_active = True
    runs: list = []

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        type(self).runs.append(target.value)
        return ScanResult(findings=[], checks_run=["probe"])


class Fixtures(FakeDnsMixin):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(AbuseActiveScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(AbuseActiveScanner.slug)
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        AbuseActiveScanner.runs = []
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password="alice-test-pass-1")
        self.bob = User.objects.create_user("bob", password="bob-test-pass-1")
        self.scanner = AbuseActiveScanner()

    def verification(self, user, hostname, token, *, verified=True):
        """Create a row; a verified row also gets its TXT record published, so
        the DNS state matches unless a test changes it on purpose."""
        DomainVerification, _, _ = _b4()
        now = timezone.now()
        if verified:
            records = self.dns.records.setdefault(f"_mercuryward.{hostname}", [])
            if isinstance(records, list):
                records.append(f"mw-verify={token}")
        return DomainVerification.objects.create(
            user=user,
            hostname=hostname,
            token=token,
            method=METHOD,
            verified_at=now if verified else None,
            last_checked_at=now if verified else None,
        )

    def target(self, value, kind="domain"):
        return Target.objects.get_or_create(kind=kind, value=value, defaults={"name": value})[0]

    def assert_denied(self, target, user):
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(self.scanner, target, user)

    def assert_allowed(self, target, user):
        assert_scan_allowed(self.scanner, target, user)

    def scan_for(self, target, user):
        """Create a queued scan owned by ``user`` (adjust when S1-10 lands)."""
        fields = {f.name for f in Scan._meta.get_fields()}
        kwargs = {"target": target, "scanner": self.scanner.slug,
                  "requested_by": user.get_username()}
        if "user" in fields:
            kwargs["user"] = user
        return Scan.objects.create(**kwargs)

    def post_scan(self, user, value, kind="domain"):
        self.client.force_login(user)
        body = {"target": {"kind": kind, "value": value}, "scanner": self.scanner.slug}
        return self.client.post(POST_URL, data=json.dumps(body), content_type="application/json")

    def assert_no_token(self, text, *, where):
        for token in ALL_TOKENS:
            self.assertNotIn(token, str(text), f"token leaked in {where}")


ACTIVE_ON = override_settings(
    ACTIVE_SCANS_ENABLED=True,
    SCAN_API_REQUIRE_AUTH=True,
    CELERY_TASK_ALWAYS_EAGER=False,
    SCAN_ALLOW_PRIVATE_TARGETS=False,
)


# --------------------------------------------------------------------------- #
# Baseline contract (so the abuse tests below have a meaningful positive side)
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class VerificationContractTests(Fixtures, TestCase):
    @xfail_b4
    def test_matching_txt_record_verifies_owner(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "example.com", ALICE_TOKEN, verified=False)
        self.publish("example.com", "unrelated=1", f"mw-verify={ALICE_TOKEN}")
        result = verify(self.alice, "example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.reason, "ok")
        row.refresh_from_db()
        self.assertIsNotNone(row.verified_at)
        self.assertIsNotNone(row.last_checked_at)
        self.assertIn(("_mercuryward.example.com", "TXT"), self.dns.queries)
        self.assert_allowed(self.target("example.com"), self.alice)

    @xfail_b4
    def test_unique_per_user_and_hostname(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        # Another user may start their own verification for the same name...
        self.verification(self.bob, "example.com", BOB_TOKEN, verified=False)
        # ...but one user cannot hold two rows for it.
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.verification(self.alice, "example.com", "alice-second-token")

    @xfail_b4
    def test_txt_on_wrong_name_does_not_verify(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "example.com", ALICE_TOKEN, verified=False)
        # Apex TXT instead of _mercuryward.<hostname>.
        self.dns.records["example.com"] = [f"mw-verify={ALICE_TOKEN}"]
        result = verify(self.alice, "example.com")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "record_missing")
        row.refresh_from_db()
        self.assertIsNone(row.verified_at)

    @xfail_b4
    def test_token_must_match_exactly(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "example.com", ALICE_TOKEN, verified=False)
        for value in (f"mw-verify={ALICE_TOKEN}x", f"xmw-verify={ALICE_TOKEN}",
                      f"mw-verify={ALICE_TOKEN[:-1]}", ALICE_TOKEN):
            with self.subTest(txt=value):
                self.publish("example.com", value)
                result = verify(self.alice, "example.com")
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "token_mismatch")
                row.refresh_from_db()
                self.assertIsNone(row.verified_at)


# --------------------------------------------------------------------------- #
# 1. Another user's verification is refused
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class OtherUsersVerificationTests(Fixtures, TestCase):
    @xfail_b4
    def test_policy_rejects_other_users_verification(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        target = self.target("example.com")
        self.assert_allowed(target, self.alice)
        self.assert_denied(target, self.bob)

    @xfail_b4
    def test_bob_cannot_verify_with_alices_txt_record(self):
        DomainVerification, verify, _ = _b4()
        alice_row = self.verification(self.alice, "example.com", ALICE_TOKEN)
        bob_row = self.verification(self.bob, "example.com", BOB_TOKEN, verified=False)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")

        result = verify(self.bob, "example.com")

        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "token_mismatch")
        bob_row.refresh_from_db()
        self.assertIsNone(bob_row.verified_at)
        alice_row.refresh_from_db()
        self.assertIsNotNone(alice_row.verified_at)
        self.assert_denied(self.target("example.com"), self.bob)

    @xfail_b4
    def test_verify_without_own_row_never_creates_verified_row(self):
        DomainVerification, verify, _ = _b4()
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        try:
            result = verify(self.bob, "example.com")
        except Exception:  # noqa: BLE001 - refusing by raising is acceptable here
            result = None
        if result is not None:
            self.assertFalse(result.ok)
        self.assertFalse(
            DomainVerification.objects.filter(user=self.bob, verified_at__isnull=False).exists()
        )

    @xfail_b4
    @patch("apps.scans.tasks.run_scan.delay")
    def test_api_rejects_other_users_verification(self, delay):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        response = self.post_scan(self.bob, "example.com")
        self.assertEqual(response.status_code, 403, response.content)
        delay.assert_not_called()
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event="scan_rejected", operator="bob").exists())

        response = self.post_scan(self.alice, "example.com")
        self.assertEqual(response.status_code, 202, response.content)

    @xfail_b4
    def test_worker_rejects_scan_owned_by_other_user(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        scan = self.scan_for(self.target("example.com"), self.bob)
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(AbuseActiveScanner.runs, [])


# --------------------------------------------------------------------------- #
# 2. example.com does not cover shop.example.com (exact hostname only)
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class ExactHostnameTests(Fixtures, TestCase):
    @xfail_b4
    def test_apex_does_not_cover_subdomains(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.assert_allowed(self.target("example.com"), self.alice)
        for host in ("shop.example.com", "www.example.com", "a.b.example.com"):
            # Even a matching TXT at the subdomain is not enough without a
            # verification row for that exact hostname.
            self.publish(host, f"mw-verify={ALICE_TOKEN}")
            with self.subTest(host=host):
                self.assert_denied(self.target(host), self.alice)
        self.assert_denied(self.target("https://shop.example.com/", kind="url"), self.alice)

    @xfail_b4
    def test_subdomain_does_not_cover_parent(self):
        self.verification(self.alice, "shop.example.com", ALICE_TOKEN)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        self.publish("other.shop.example.com", f"mw-verify={ALICE_TOKEN}")
        self.assert_allowed(self.target("shop.example.com"), self.alice)
        self.assert_denied(self.target("example.com"), self.alice)
        self.assert_denied(self.target("other.shop.example.com"), self.alice)

    @xfail_b4
    def test_lookalike_names_are_not_covered(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        for host in ("example.com.evil.net", "evilexample.com", "example.co", "xn--exmple-cua.com"):
            with self.subTest(host=host):
                self.assert_denied(self.target(host), self.alice)

    @xfail_b4
    def test_parent_txt_record_does_not_verify_subdomain(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "shop.example.com", ALICE_TOKEN, verified=False)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")  # wrong level
        result = verify(self.alice, "shop.example.com")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "record_missing")
        self.assertIn(("_mercuryward.shop.example.com", "TXT"), self.dns.queries)
        row.refresh_from_db()
        self.assertIsNone(row.verified_at)

    @xfail_b4
    @patch("apps.scans.tasks.run_scan.delay")
    def test_api_rejects_subdomain_of_verified_apex(self, delay):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        response = self.post_scan(self.alice, "shop.example.com")
        self.assertEqual(response.status_code, 403, response.content)
        delay.assert_not_called()


# --------------------------------------------------------------------------- #
# 3. TXT record removed: no active scan, verification drops
# 4. DNS error: verification kept, but no active scan
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class RecordRemovedTests(Fixtures, TestCase):
    @xfail_b4
    def test_removed_record_drops_verification(self):
        _, verify, _ = _b4()
        for exc in (dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()):
            with self.subTest(dns=type(exc).__name__):
                self.verification(self.alice, "example.com", ALICE_TOKEN)
                self.dns_fails("example.com", exc)
                result = verify(self.alice, "example.com")
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "record_missing")
                DomainVerification, _, _ = _b4()
                row = DomainVerification.objects.get(user=self.alice, hostname="example.com")
                self.assertIsNone(row.verified_at)
                self.assertIsNotNone(row.last_checked_at)
                self.assert_denied(self.target("example.com"), self.alice)
                row.delete()

    @xfail_b4
    def test_replaced_token_drops_verification(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.publish("example.com", "mw-verify=someone-elses-token")
        result = verify(self.alice, "example.com")
        self.assertEqual(result.reason, "token_mismatch")
        row.refresh_from_db()
        self.assertIsNone(row.verified_at)

    @xfail_b4
    def test_worker_does_not_start_active_scan_after_record_removed(self):
        # Row still says verified (no re-check has run yet), but TXT is gone.
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.dns_fails("example.com", dns.resolver.NXDOMAIN())
        scan = self.scan_for(self.target("example.com"), self.alice)
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(AbuseActiveScanner.runs, [])
        self.assertIn(("_mercuryward.example.com", "TXT"), self.dns.queries)

    @xfail_b4
    def test_worker_runs_active_scan_while_record_present(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        scan = self.scan_for(self.target("example.com"), self.alice)
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(AbuseActiveScanner.runs, ["example.com"])


@ACTIVE_ON
class DnsErrorTests(Fixtures, TestCase):
    ERRORS = (
        dns.exception.Timeout(),
        dns.resolver.LifetimeTimeout(timeout=5.0, errors={}),
        dns.resolver.NoNameservers(),
    )

    @xfail_b4
    def test_dns_error_keeps_verification(self):
        _, verify, _ = _b4()
        row = self.verification(self.alice, "example.com", ALICE_TOKEN)
        verified_at = row.verified_at
        for exc in self.ERRORS:
            with self.subTest(dns=type(exc).__name__):
                self.dns_fails("example.com", exc)
                result = verify(self.alice, "example.com")
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "dns_error")
                row.refresh_from_db()
                self.assertEqual(row.verified_at, verified_at)

    @xfail_b4
    def test_dns_error_blocks_active_scan_in_worker(self):
        row = self.verification(self.alice, "example.com", ALICE_TOKEN)
        verified_at = row.verified_at
        self.dns_fails("example.com", dns.exception.Timeout())
        scan = self.scan_for(self.target("example.com"), self.alice)
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(AbuseActiveScanner.runs, [])
        row.refresh_from_db()
        self.assertEqual(row.verified_at, verified_at)


# --------------------------------------------------------------------------- #
# 5. Spelling variants cannot borrow someone else's verification
# --------------------------------------------------------------------------- #

VARIANTS = (
    ("domain", "EXAMPLE.com"),
    ("domain", "example.com."),
    ("domain", "Example.COM."),
    ("url", "https://example.com:443/"),
    ("url", "https://EXAMPLE.com./"),
)


@ACTIVE_ON
class SpellingVariantTests(Fixtures, TestCase):
    @xfail_b4
    def test_variants_do_not_match_other_users_verification(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        for kind, value in VARIANTS:
            with self.subTest(value=value):
                self.assert_denied(self.target(value, kind=kind), self.bob)

    @xfail_b4
    def test_variants_still_match_for_the_owner(self):
        # Positive control: denial for bob must come from ownership, not parsing.
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        for kind, value in VARIANTS:
            with self.subTest(value=value):
                self.assert_allowed(self.target(value, kind=kind), self.alice)

    @xfail_b4
    @patch("apps.scans.tasks.run_scan.delay")
    def test_api_variants_rejected_for_other_user(self, delay):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        for kind, value in VARIANTS:
            with self.subTest(value=value):
                response = self.post_scan(self.bob, value, kind=kind)
                self.assertEqual(response.status_code, 403, response.content)
        delay.assert_not_called()

    @xfail_b4
    def test_variant_verification_is_normalized_and_checked_against_own_token(self):
        DomainVerification, verify, _ = _b4()
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.verification(self.bob, "example.com", BOB_TOKEN, verified=False)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        for hostname in ("EXAMPLE.com", "example.com.", "Example.COM."):
            with self.subTest(hostname=hostname):
                self.dns.queries.clear()
                result = verify(self.bob, hostname)
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "token_mismatch")
                self.assertEqual(self.dns.queries, [("_mercuryward.example.com", "TXT")])
        self.assertFalse(
            DomainVerification.objects.filter(user=self.bob, verified_at__isnull=False).exists()
        )


# --------------------------------------------------------------------------- #
# 6. The token never shows up in API responses, error messages or audit logs
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class TokenLeakTests(Fixtures, TestCase):
    def assert_audit_log_clean(self):
        for row in AuditLog.objects.values():
            self.assert_no_token(row, where=f"AuditLog {row['event']}")

    @xfail_b4
    def test_verify_result_does_not_contain_token(self):
        _, verify, _ = _b4()
        self.verification(self.bob, "example.com", BOB_TOKEN, verified=False)
        cases = (
            [f"mw-verify={ALICE_TOKEN}"],             # token_mismatch
            dns.resolver.NXDOMAIN(),                  # record_missing
            dns.exception.Timeout(),                  # dns_error
            [f"mw-verify={BOB_TOKEN}"],               # ok
        )
        for answer in cases:
            with self.subTest(answer=repr(answer)):
                self.dns.records["_mercuryward.example.com"] = answer
                result = verify(self.bob, "example.com")
                self.assert_no_token(repr(result), where="VerificationResult repr")
                self.assert_no_token(result.reason, where="VerificationResult.reason")
                self.assert_no_token(vars(result) if hasattr(result, "__dict__") else result,
                                     where="VerificationResult fields")
        self.assert_audit_log_clean()

    @xfail_b4
    @patch("apps.scans.tasks.run_scan.delay")
    def test_rejected_scan_response_and_audit_do_not_contain_token(self, delay):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.verification(self.bob, "example.com", BOB_TOKEN, verified=False)
        for user in (self.bob, self.alice):
            for kind, value in (("domain", "example.com"), ("domain", "shop.example.com")):
                response = self.post_scan(user, value, kind=kind)
                self.assert_no_token(response.content.decode(), where=f"API response ({user})")
        # Alice's own row exists but the record now holds another token.
        self.publish("example.com", f"mw-verify={BOB_TOKEN}")
        response = self.post_scan(self.alice, "example.com")
        self.assertEqual(response.status_code, 403, response.content)
        self.assert_no_token(response.content.decode(), where="API response (mismatch)")
        self.assert_audit_log_clean()

    @xfail_b4
    def test_worker_error_and_scan_detail_do_not_contain_token(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.publish("example.com", f"mw-verify={BOB_TOKEN}")  # mismatch at scan time
        scan = self.scan_for(self.target("example.com"), self.alice)
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        scan.refresh_from_db()
        self.assert_no_token(scan.error, where="Scan.error")
        self.assert_no_token(result, where="run_scan result")
        self.client.force_login(self.alice)
        detail = self.client.get(f"/api/scans/{scan.id}/")
        self.assert_no_token(detail.content.decode(), where="scan detail response")
        self.assert_audit_log_clean()
