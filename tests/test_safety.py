"""Tests for Mercuryward's safety rules (SSRF guard, active gate, auth, audit)."""

import json
import logging
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.scans.models import AuditLog, Scan, Target
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, FindingData, ScannerValidationError, ScanResult
from scanners.netguard import assert_public_host, safe_get
from scanners.registry import scanners

POST_URL = "/api/scans/"


def setUpModule():
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


class StubActiveScanner(BaseScanner):
    slug = "stub-active"
    name = "Stub active scanner"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult(findings=[], checks_run=["probe"])


class StubPassiveScanner(BaseScanner):
    slug = "stub-passive"
    name = "Stub passive scanner"
    target_kinds = ("domain", "url")

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult(
            findings=[FindingData(severity="low", title="Something")],
            checks_run=["check-a", "check-b"],
            checks_skipped=[{"check": "check-c", "reason": "not applicable"}],
            metadata={"status_code": 200},
        )


class _RegisterStubs:
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubActiveScanner)
        scanners.register(StubPassiveScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubActiveScanner.slug)
        scanners.unregister(StubPassiveScanner.slug)
        super().tearDownClass()


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class NetGuardTests(TestCase):
    def test_blocks_private_and_internal_hosts(self):
        for host in [
            "127.0.0.1", "localhost", "10.0.0.5", "192.168.1.1", "172.16.0.1",
            "169.254.169.254", "::1", "0.0.0.0", "db.internal", "[::1]",
        ]:
            with self.subTest(host=host), self.assertRaises(ScannerValidationError):
                assert_public_host(host)

    def test_allows_public_ip(self):
        assert_public_host("93.184.216.34")

    @patch("scanners.netguard.resolve_host", return_value=["10.1.2.3"])
    def test_blocks_hostname_resolving_to_private_ip(self, _resolve):
        with self.assertRaises(ScannerValidationError):
            assert_public_host("evil.example.com")

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
    def test_private_allowed_only_when_setting_is_on(self):
        assert_public_host("127.0.0.1")

    @patch("scanners.netguard.requests.get")
    def test_redirect_to_private_address_is_blocked(self, get):
        redirect = MagicMock(is_redirect=True, headers={"location": "http://169.254.169.254/"})
        get.return_value = redirect
        with self.assertRaises(ScannerValidationError):
            safe_get("http://93.184.216.34/")
        self.assertEqual(get.call_count, 1)

    @patch("scanners.netguard.requests.get")
    def test_sends_identifying_user_agent(self, get):
        get.return_value = MagicMock(is_redirect=False, headers={})
        safe_get("http://93.184.216.34/")
        self.assertIn("Mercuryward", get.call_args.kwargs["headers"]["User-Agent"])


class PolicyTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.com", name="x")

    def test_passive_scanner_always_allowed(self):
        assert_scan_allowed(StubPassiveScanner(), self.target)

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    def test_active_blocked_when_disabled_even_if_verified(self):
        self.target.verified_at = timezone.now()
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(StubActiveScanner(), self.target)

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_blocked_when_not_verified(self):
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(StubActiveScanner(), self.target)

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_allowed_when_enabled_and_verified(self):
        self.target.verified_at = timezone.now()
        assert_scan_allowed(StubActiveScanner(), self.target)


@override_settings(CELERY_TASK_ALWAYS_EAGER=False, SCAN_API_REQUIRE_AUTH=False)
class ApiSafetyTests(_RegisterStubs, TestCase):
    def _post(self, scanner, value="example.com"):
        body = {"target": {"kind": "domain", "value": value}, "scanner": scanner}
        return self.client.post(POST_URL, data=json.dumps(body), content_type="application/json")

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    @patch("apps.scans.tasks.run_scan.delay")
    def test_active_scan_rejected_and_audited(self, delay):
        response = self._post("stub-active")
        self.assertEqual(response.status_code, 403)
        delay.assert_not_called()
        self.assertEqual(Scan.objects.count(), 0)
        self.assertTrue(AuditLog.objects.filter(event="scan_rejected").exists())

    @patch("apps.scans.tasks.run_scan.delay")
    def test_passive_scan_request_is_audited(self, delay):
        response = self._post("stub-passive")
        self.assertEqual(response.status_code, 202)
        log = AuditLog.objects.get(event="scan_requested")
        self.assertEqual(log.target_value, "example.com")
        self.assertEqual(log.scanner, "stub-passive")

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
    @patch("apps.scans.tasks.run_scan.delay")
    def test_http_headers_rejects_internal_target(self, delay):
        response = self._post("http-headers", value="http://169.254.169.254/latest/meta-data")
        self.assertEqual(response.status_code, 400)
        delay.assert_not_called()


class ApiAuthTests(TestCase):
    @override_settings(SCAN_API_REQUIRE_AUTH=True)
    def test_post_requires_login(self):
        response = self.client.post(POST_URL, data="{}", content_type="application/json")
        self.assertEqual(response.status_code, 401)

    @override_settings(SCAN_API_REQUIRE_AUTH=True)
    @patch("apps.scans.tasks.run_scan.delay")
    def test_operator_is_logged_in_user_not_body(self, delay):
        user = get_user_model().objects.create_user("goktug", password="x-strong-pass-1")
        self.client.force_login(user)
        body = {"target": {"kind": "url", "value": "93.184.216.34"},
                "scanner": "http-headers", "requested_by": "someone-else"}
        response = self.client.post(POST_URL, data=json.dumps(body), content_type="application/json")
        self.assertEqual(response.status_code, 202)
        self.assertEqual(Scan.objects.get().requested_by, "goktug")


class WorkerSafetyTests(_RegisterStubs, TestCase):
    def _scan(self, scanner):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        return Scan.objects.create(target=target, scanner=scanner)

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    def test_worker_refuses_active_scan_created_elsewhere(self):
        scan = self._scan("stub-active")
        result = run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(result["status"], "failed")
        self.assertIn("ACTIVE_SCANS_ENABLED", scan.error)
        self.assertTrue(AuditLog.objects.filter(scan=scan, event="scan_failed").exists())

    def test_worker_saves_coverage_metadata_and_audit(self):
        scan = self._scan("stub-passive")
        run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(scan.status, "succeeded")
        self.assertEqual(scan.coverage["checks_run"], ["check-a", "check-b"])
        self.assertEqual(scan.coverage["checks_skipped"][0]["check"], "check-c")
        self.assertEqual(scan.metadata["status_code"], 200)
        events = set(AuditLog.objects.filter(scan=scan).values_list("event", flat=True))
        self.assertEqual(events, {"scan_started", "scan_succeeded"})
        self.assertEqual(
            AuditLog.objects.get(scan=scan, event="scan_succeeded").checks,
            ["check-a", "check-b"],
        )
