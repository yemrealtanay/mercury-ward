"""S1-10: scan ownership and the leftovers from the B4 review.

1. ``Scan.user``: the API stores the requesting account, the worker runs the
   policy for ``Scan.user`` only (no fallback to ``requested_by``).
2. ``GET /api/scans/<id>/`` is visible to the owner and staff only; anyone
   else gets the same 404 as for a scan that does not exist.
3. Target normalisation: spelling variants map to one ``Target``.
4. Every rejected POST (401, bad JSON, unknown scanner, kind mismatch, ...)
   is audit-logged as ``scan_rejected``.
5. Queue safety: the task is sent on commit; ``run_scan`` only runs a queued
   scan, so a duplicate delivery does not write findings twice.
6. Verification refuses hostnames that resolve to internal addresses.

No test touches the network: DNS TXT goes through ``FakeDns``, A/AAAA lookups
through a fake ``socket.getaddrinfo`` or a mocked ``netguard.resolve_host``.
"""

from __future__ import annotations

import json
import logging
import socket
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import TestCase, TransactionTestCase, override_settings

from apps.scans.models import (
    AuditLog,
    DomainVerification,
    Finding,
    Scan,
    Target,
    bare_https_hostname,
    normalize_target_value,
)
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed
from apps.scans.tasks import enqueue_scan, run_scan
from scanners import netguard
from scanners.base import BaseScanner, FindingData, ScanResult
from scanners.registry import scanners
from tests.test_verification_abuse import ACTIVE_ON, ALICE_TOKEN, Fixtures

POST_URL = "/api/scans/"
REAL_RESOLVE_HOST = netguard.resolve_host


def setUpModule():
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


class OwnershipPassiveScanner(BaseScanner):
    slug = "stub-s110-passive"
    name = "Stub passive scanner (S1-10)"
    target_kinds = ("domain", "url")
    runs: list = []

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        type(self).runs.append(target.value)
        return ScanResult(
            findings=[FindingData(severity="low", title="One", code="stub.one"),
                      FindingData(severity="info", title="Two", code="stub.two")],
            checks_run=["check"],
        )


class OwnershipUrlOnlyScanner(OwnershipPassiveScanner):
    slug = "stub-s110-url-only"
    name = "Stub URL-only scanner (S1-10)"
    target_kinds = ("url",)


class RegisterStubs:
    STUBS = (OwnershipPassiveScanner, OwnershipUrlOnlyScanner)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for stub in cls.STUBS:
            scanners.register(stub)

    @classmethod
    def tearDownClass(cls):
        for stub in cls.STUBS:
            scanners.unregister(stub.slug)
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        OwnershipPassiveScanner.runs = []


def _user(username, **extra):
    return get_user_model().objects.create_user(username, password=f"{username}-pass-1", **extra)


def _body(scanner, value, kind="domain"):
    return json.dumps({"target": {"kind": kind, "value": value}, "scanner": scanner})


# --------------------------------------------------------------------------- #
# 1. Scan.user
# --------------------------------------------------------------------------- #

@override_settings(SCAN_API_REQUIRE_AUTH=True, CELERY_TASK_ALWAYS_EAGER=False)
class ScanUserApiTests(RegisterStubs, TestCase):
    @patch("apps.scans.tasks.run_scan.delay")
    def test_api_stores_requesting_user(self, _delay):
        alice = _user("alice")
        self.client.force_login(alice)
        response = self.client.post(POST_URL, data=_body(OwnershipPassiveScanner.slug,
                                                         "example.com"),
                                    content_type="application/json")
        self.assertEqual(response.status_code, 202, response.content)
        scan = Scan.objects.get(pk=response.json()["id"])
        self.assertEqual(scan.user, alice)
        self.assertEqual(scan.requested_by, "alice")

    @override_settings(SCAN_API_REQUIRE_AUTH=False)
    @patch("apps.scans.tasks.run_scan.delay")
    def test_anonymous_dev_scan_has_no_user(self, _delay):
        response = self.client.post(POST_URL, data=_body(OwnershipPassiveScanner.slug,
                                                         "example.com"),
                                    content_type="application/json")
        self.assertEqual(response.status_code, 202, response.content)
        self.assertIsNone(Scan.objects.get().user)

    def test_scan_user_is_nullable_for_old_rows(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="http-headers", requested_by="legacy")
        self.assertIsNone(scan.user)


@ACTIVE_ON
class WorkerUsesScanUserTests(Fixtures, TestCase):
    def test_requested_by_is_not_used_to_find_the_user(self):
        # The old stop-gap looked the user up by requested_by; it is gone.
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        scan = Scan.objects.create(target=self.target("example.com"),
                                   scanner=self.scanner.slug, requested_by="alice")
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(type(self.scanner).runs, [])

    def test_worker_runs_for_scan_user_whatever_requested_by_says(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        scan = Scan.objects.create(target=self.target("example.com"),
                                   scanner=self.scanner.slug, user=self.alice,
                                   requested_by="bob")
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(type(self.scanner).runs, ["example.com"])

    def test_scan_owned_by_unverified_user_is_refused(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        scan = Scan.objects.create(target=self.target("example.com"),
                                   scanner=self.scanner.slug, user=self.bob,
                                   requested_by="alice")
        result = run_scan(str(scan.id))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(type(self.scanner).runs, [])


# --------------------------------------------------------------------------- #
# 2. Scan detail: owner and staff only, 404 for everyone else
# --------------------------------------------------------------------------- #

@override_settings(SCAN_API_REQUIRE_AUTH=True)
class ScanDetailOwnershipTests(TestCase):
    def setUp(self):
        self.alice = _user("alice")
        self.bob = _user("bob")
        self.staff = _user("admin", is_staff=True)
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        self.scan = Scan.objects.create(target=target, scanner="http-headers",
                                        user=self.alice, requested_by="alice")
        Finding.objects.create(scan=self.scan, severity="high", title="Secret-ish finding")
        self.legacy = Scan.objects.create(target=target, scanner="http-headers",
                                          requested_by="alice")

    def get(self, scan_id, user=None):
        if user is not None:
            self.client.force_login(user)
        return self.client.get(f"/api/scans/{scan_id}/")

    def test_owner_can_read(self):
        response = self.get(self.scan.id, self.alice)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["findings"][0]["title"], "Secret-ish finding")

    def test_staff_can_read(self):
        self.assertEqual(self.get(self.scan.id, self.staff).status_code, 200)
        self.assertEqual(self.get(self.legacy.id, self.staff).status_code, 200)

    def test_other_user_gets_404_not_403(self):
        response = self.get(self.scan.id, self.bob)
        self.assertEqual(response.status_code, 404)
        missing = self.get(uuid.uuid4(), self.bob)
        # Indistinguishable from a scan that does not exist.
        self.assertEqual(response.content, missing.content)
        self.assertNotIn(b"Secret-ish", response.content)

    def test_legacy_scan_without_user_is_staff_only(self):
        self.assertEqual(self.get(self.legacy.id, self.alice).status_code, 404)

    def test_anonymous_gets_401(self):
        self.assertEqual(self.get(self.scan.id).status_code, 401)

    @override_settings(SCAN_API_REQUIRE_AUTH=False)
    def test_anonymous_dev_mode_cannot_read_users_scans(self):
        self.assertEqual(self.get(self.scan.id).status_code, 404)
        self.assertEqual(self.get(self.legacy.id).status_code, 200)


# --------------------------------------------------------------------------- #
# 3. Target normalisation
# --------------------------------------------------------------------------- #

class NormalizeTargetValueTests(TestCase):
    def test_domain(self):
        for raw in ("example.com", "EXAMPLE.com", "Example.COM.", "  example.com.  ",
                    "example.com\t"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_target_value("domain", raw), "example.com")

    def test_url(self):
        cases = {
            "https://Example.com/": "https://example.com",
            "HTTPS://EXAMPLE.com.:443/": "https://example.com",
            "https://example.com#frag": "https://example.com",
            "http://Example.com:80/": "http://example.com",
            "https://Example.com:8443/": "https://example.com:8443",
            "https://Example.com/Path/?Q=A": "https://example.com/Path/?Q=A",
            "  https://example.com/  ": "https://example.com",
            "https://[2001:DB8::1]:443/": "https://[2001:db8::1]",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalize_target_value("url", raw), expected)

    def test_unparseable_url_is_only_stripped(self):
        for raw in ("has space", "93.184.216.34", "https://user@example.com/",
                    "https://example.com:99999/"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_target_value("url", f" {raw} "), raw)

    def test_bare_https_hostname(self):
        self.assertEqual(bare_https_hostname("url", "https://Example.com/"), "example.com")
        self.assertEqual(bare_https_hostname("url", "https://example.com:443"), "example.com")
        for raw in ("http://example.com/", "https://example.com/a", "https://example.com/?q=1",
                    "https://example.com:8443/", "https://[2001:db8::1]/", "example.com"):
            with self.subTest(raw=raw):
                self.assertEqual(bare_https_hostname("url", raw), "")
        self.assertEqual(bare_https_hostname("domain", "example.com"), "")


@override_settings(SCAN_API_REQUIRE_AUTH=False, CELERY_TASK_ALWAYS_EAGER=False)
@patch("apps.scans.tasks.run_scan.delay")
class TargetNormalizationApiTests(RegisterStubs, TestCase):
    def post(self, value, kind="domain", scanner=OwnershipPassiveScanner.slug):
        response = self.client.post(POST_URL, data=_body(scanner, value, kind),
                                    content_type="application/json")
        self.assertEqual(response.status_code, 202, response.content)
        return Scan.objects.get(pk=response.json()["id"]).target

    def test_https_root_url_and_domain_are_one_target(self, _delay):
        first = self.post("example.com")
        for kind, value in (("url", "https://Example.com/"), ("domain", "EXAMPLE.com."),
                            ("domain", " example.com "), ("url", "https://example.com:443")):
            with self.subTest(value=value):
                self.assertEqual(self.post(value, kind=kind).pk, first.pk)
        self.assertEqual(Target.objects.count(), 1)
        self.assertEqual((first.kind, first.value), ("domain", "example.com"))

    def test_url_with_path_or_plain_http_stays_url(self, _delay):
        a = self.post("http://Example.com/", kind="url")
        b = self.post("https://example.com/Login", kind="url")
        self.assertEqual((a.kind, a.value), ("url", "http://example.com"))
        self.assertEqual((b.kind, b.value), ("url", "https://example.com/Login"))
        self.assertEqual(self.post("HTTP://example.com.:80", kind="url").pk, a.pk)

    def test_url_only_scanner_keeps_url_kind_but_normalises(self, _delay):
        a = self.post("https://Example.com/", kind="url", scanner=OwnershipUrlOnlyScanner.slug)
        b = self.post("https://example.com", kind="url", scanner=OwnershipUrlOnlyScanner.slug)
        self.assertEqual(a.pk, b.pk)
        self.assertEqual((a.kind, a.value), ("url", "https://example.com"))


# --------------------------------------------------------------------------- #
# 4. Audit gaps: every rejected POST is a scan_rejected row
# --------------------------------------------------------------------------- #

@override_settings(SCAN_API_REQUIRE_AUTH=True, CELERY_TASK_ALWAYS_EAGER=False)
class RejectedRequestAuditTests(RegisterStubs, TestCase):
    def setUp(self):
        super().setUp()
        self.alice = _user("alice")

    def post(self, data, *, login=True):
        if login:
            self.client.force_login(self.alice)
        return self.client.post(POST_URL, data=data, content_type="application/json")

    def rejected(self):
        return list(AuditLog.objects.filter(event="scan_rejected"))

    def test_unauthenticated_request_is_audited(self):
        response = self.post(_body(OwnershipPassiveScanner.slug, "example.com"), login=False)
        self.assertEqual(response.status_code, 401)
        [row] = self.rejected()
        self.assertIn("401", row.detail)
        self.assertEqual(row.operator, "")

    def test_malformed_json_is_audited(self):
        response = self.post("{not json")
        self.assertEqual(response.status_code, 400)
        [row] = self.rejected()
        self.assertEqual(row.operator, "alice")
        self.assertIn("valid JSON", row.detail)
        self.assertNotIn("{not json", row.detail)

    def test_unknown_scanner_is_audited(self):
        response = self.post(_body("no-such-scanner", "example.com"))
        self.assertEqual(response.status_code, 400)
        [row] = self.rejected()
        self.assertEqual((row.scanner, row.target_value, row.operator),
                         ("no-such-scanner", "example.com", "alice"))
        self.assertIn("Unknown scanner", row.detail)

    def test_kind_mismatch_is_audited(self):
        response = self.post(_body(OwnershipUrlOnlyScanner.slug, "example.com", kind="domain"))
        self.assertEqual(response.status_code, 400)
        [row] = self.rejected()
        self.assertEqual(row.scanner, OwnershipUrlOnlyScanner.slug)
        self.assertIn("does not support", row.detail)

    def test_other_malformed_bodies_are_audited(self):
        bodies = ("[]", json.dumps({"target": {"kind": "url", "value": "x"}}),
                  json.dumps({"scanner": OwnershipPassiveScanner.slug}),
                  _body(OwnershipPassiveScanner.slug, "x", kind="nonsense"))
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(self.post(body).status_code, 400)
        self.assertEqual(len(self.rejected()), len(bodies))
        self.assertFalse(Scan.objects.exists())

    @patch("apps.scans.tasks.run_scan.delay")
    def test_accepted_request_is_not_a_rejection(self, _delay):
        response = self.post(_body(OwnershipPassiveScanner.slug, "example.com"))
        self.assertEqual(response.status_code, 202)
        self.assertEqual(self.rejected(), [])


# --------------------------------------------------------------------------- #
# 5. Queue safety
# --------------------------------------------------------------------------- #

def _queued_scan(scanner=OwnershipPassiveScanner.slug, **extra):
    target, _ = Target.objects.get_or_create(kind="domain", value="example.com",
                                             defaults={"name": "x"})
    return Scan.objects.create(target=target, scanner=scanner, **extra)


@override_settings(CELERY_TASK_ALWAYS_EAGER=False)
class EnqueueOnCommitTests(RegisterStubs, TestCase):
    @patch("apps.scans.tasks.run_scan.delay")
    def test_task_is_sent_only_after_commit(self, delay):
        scan = _queued_scan()
        with self.captureOnCommitCallbacks() as callbacks:
            enqueue_scan(scan)
            delay.assert_not_called()
        delay.assert_not_called()
        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        delay.assert_called_once_with(str(scan.id))

    @override_settings(SCAN_API_REQUIRE_AUTH=False)
    @patch("apps.scans.tasks.run_scan.delay")
    def test_api_enqueues_on_commit(self, delay):
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = self.client.post(POST_URL, data=_body(OwnershipPassiveScanner.slug,
                                                             "example.com"),
                                        content_type="application/json")
        self.assertEqual(response.status_code, 202)
        delay.assert_not_called()
        self.assertEqual(len(callbacks), 1)


@override_settings(CELERY_TASK_ALWAYS_EAGER=False)
class EnqueueRollbackTests(RegisterStubs, TransactionTestCase):
    @patch("apps.scans.tasks.run_scan.delay")
    def test_rolled_back_transaction_sends_nothing(self, delay):
        with self.assertRaises(RuntimeError), transaction.atomic():
            enqueue_scan(_queued_scan())
            raise RuntimeError("roll back")
        delay.assert_not_called()

    @patch("apps.scans.tasks.run_scan.delay")
    def test_committed_transaction_sends_once(self, delay):
        with transaction.atomic():
            scan = _queued_scan()
            enqueue_scan(scan)
            delay.assert_not_called()
        delay.assert_called_once_with(str(scan.id))

    def test_broker_failure_marks_scan_failed_and_audits(self):
        scan = _queued_scan()
        with patch("apps.scans.tasks.run_scan.delay", side_effect=RuntimeError("no broker")):
            with self.assertRaises(RuntimeError):
                enqueue_scan(scan)  # autocommit: sent (and failed) immediately
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertIn("Could not enqueue", scan.error)
        self.assertTrue(AuditLog.objects.filter(scan=scan, event="scan_failed").exists())


class RunScanIdempotencyTests(RegisterStubs, TestCase):
    def test_duplicate_delivery_does_not_duplicate_findings(self):
        scan = _queued_scan()
        first = run_scan(str(scan.id))
        second = run_scan(str(scan.id))
        self.assertEqual(first["status"], "succeeded")
        self.assertEqual(second["status"], "skipped")
        self.assertEqual(second["scan_status"], "succeeded")
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 2)
        self.assertEqual(OwnershipPassiveScanner.runs, ["example.com"])
        self.assertEqual(AuditLog.objects.filter(scan=scan, event="scan_started").count(), 1)

    def test_scan_that_is_not_queued_is_left_alone(self):
        for status in (Scan.Status.RUNNING, Scan.Status.SUCCEEDED, Scan.Status.FAILED):
            with self.subTest(status=status):
                scan = _queued_scan(status=status, error="kept")
                result = run_scan(str(scan.id))
                self.assertEqual(result["status"], "skipped")
                scan.refresh_from_db()
                self.assertEqual((scan.status, scan.error), (status, "kept"))
                self.assertIsNone(scan.started_at)
        self.assertEqual(OwnershipPassiveScanner.runs, [])
        self.assertFalse(Finding.objects.exists())

    def test_failed_run_is_not_retried_by_redelivery(self):
        scan = _queued_scan(scanner="no-such-scanner")
        self.assertEqual(run_scan(str(scan.id))["status"], "failed")
        self.assertEqual(run_scan(str(scan.id))["status"], "skipped")
        self.assertEqual(AuditLog.objects.filter(scan=scan, event="scan_failed").count(), 1)


# --------------------------------------------------------------------------- #
# 6. Verification refuses hostnames that resolve to internal addresses
# --------------------------------------------------------------------------- #

def _fake_getaddrinfo(answers):
    """Fake A/AAAA resolver: ``answers`` maps hostname -> list of IPs."""

    def getaddrinfo(host, port, *args, **kwargs):
        ips = answers.get(str(host).rstrip(".").lower())
        if not ips:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [
            (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM,
             socket.IPPROTO_TCP, "", (ip, 0))
            for ip in ips
        ]

    return getaddrinfo


@ACTIVE_ON
class VerifyRefusesInternalAddressTests(Fixtures, TestCase):
    def resolve(self, answers):
        """Use the real netguard resolver backed by fake DNS answers."""
        for target, kwargs in (("scanners.netguard.resolve_host", {"new": REAL_RESOLVE_HOST}),
                               ("socket.getaddrinfo",
                                {"side_effect": _fake_getaddrinfo(answers)})):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def verify(self, hostname):
        from apps.scans.verification import verify

        return verify(self.alice, hostname)

    def test_private_addresses_are_refused(self):
        for ips in (["10.0.0.5"], ["127.0.0.1"], ["192.168.1.10"], ["169.254.169.254"],
                    ["fd00::1"], ["::1"], ["93.184.216.34", "10.0.0.7"]):
            with self.subTest(ips=ips):
                self.dns.queries.clear()
                row = self.verification(self.alice, "intranet.example.com", ALICE_TOKEN,
                                        verified=False)
                self.publish("intranet.example.com", f"mw-verify={ALICE_TOKEN}")
                self.resolve({"intranet.example.com": ips})
                result = self.verify("intranet.example.com")
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "not_public")
                row.refresh_from_db()
                self.assertIsNone(row.verified_at)
                # Refused before the TXT record is even looked at.
                self.assertEqual(self.dns.queries, [])
                row.delete()

    def test_unresolvable_hostname_is_refused(self):
        self.verification(self.alice, "nowhere.example.com", ALICE_TOKEN, verified=False)
        self.publish("nowhere.example.com", f"mw-verify={ALICE_TOKEN}")
        self.resolve({})
        self.assertEqual(self.verify("nowhere.example.com").reason, "not_public")

    def test_internal_names_are_refused_without_lookup(self):
        self.verification(self.alice, "db.internal", ALICE_TOKEN, verified=False)
        self.publish("db.internal", f"mw-verify={ALICE_TOKEN}")
        self.resolve({"db.internal": ["93.184.216.34"]})
        self.assertEqual(self.verify("db.internal").reason, "not_public")

    def test_public_address_still_verifies(self):
        row = self.verification(self.alice, "example.com", ALICE_TOKEN, verified=False)
        self.publish("example.com", f"mw-verify={ALICE_TOKEN}")
        self.resolve({"example.com": ["93.184.216.34", "2606:2800:220:1::1"]})
        result = self.verify("example.com")
        self.assertTrue(result.ok, result)
        row.refresh_from_db()
        self.assertIsNotNone(row.verified_at)

    def test_verified_host_moved_to_private_address_blocks_active_scan(self):
        row = self.verification(self.alice, "example.com", ALICE_TOKEN)
        verified_at = row.verified_at
        self.resolve({"example.com": ["10.0.0.5"]})
        with self.assertRaisesMessage(ScanNotAllowed, "public address"):
            assert_scan_allowed(self.scanner, self.target("example.com"), self.alice,
                                recheck_dns=True)
        scan = Scan.objects.create(target=self.target("example.com"),
                                   scanner=self.scanner.slug, user=self.alice)
        self.assertEqual(run_scan(str(scan.id))["status"], "failed")
        self.assertEqual(type(self.scanner).runs, [])
        row.refresh_from_db()
        self.assertEqual(row.verified_at, verified_at)  # state unchanged, scan blocked
        self.assertTrue(AuditLog.objects.filter(event="domain_verification_failed",
                                                detail__startswith="not_public").exists())

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
    def test_local_lab_setting_allows_private_addresses(self):
        self.verification(self.alice, "juice.lab", ALICE_TOKEN, verified=False)
        self.publish("juice.lab", f"mw-verify={ALICE_TOKEN}")
        self.resolve({"juice.lab": ["172.18.0.5"]})
        self.assertTrue(self.verify("juice.lab").ok)

    def test_refusal_does_not_leak_token(self):
        self.verification(self.alice, "intranet.example.com", ALICE_TOKEN, verified=False)
        self.resolve({"intranet.example.com": ["10.0.0.5"]})
        result = self.verify("intranet.example.com")
        self.assert_no_token(repr(result), where="VerificationResult")
        for row in AuditLog.objects.values():
            self.assert_no_token(row, where="AuditLog")
        self.assertFalse(DomainVerification.objects.filter(verified_at__isnull=False).exists())
