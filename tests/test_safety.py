"""Tests for Mercuryward's safety rules (SSRF guard, active gate, auth, audit)."""

import json
import logging
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.scans.models import AuditLog, DomainVerification, Scan, Target
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, FindingData, ScannerValidationError, ScanResult
from scanners.netguard import assert_public_host, assert_public_url, safe_get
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

    @patch("scanners.netguard._open")
    def test_redirect_to_private_address_is_blocked(self, op):
        op.return_value = (MagicMock(), _raw(302, {"Location": "http://169.254.169.254/"}))
        with self.assertRaises(ScannerValidationError):
            safe_get("http://93.184.216.34/")
        self.assertEqual(op.call_count, 1)

    @patch("scanners.netguard._open")
    def test_sends_identifying_user_agent(self, op):
        op.return_value = (MagicMock(), _raw(200, {}))
        safe_get("http://93.184.216.34/")
        self.assertIn("Mercuryward", op.call_args.kwargs["user_agent"])


def _raw(status, headers, body=b""):
    raw = MagicMock()
    raw.status = status
    raw.headers.items.return_value = list(headers.items())
    chunks = [body[i:i + 65536] for i in range(0, len(body), 65536)] + [b""]
    raw.read.side_effect = chunks
    return raw


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class DnsPinningTests(TestCase):
    """The resolved IP is checked once and then used for the connection."""

    @patch("scanners.netguard._open")
    @patch("scanners.netguard.resolve_host")
    def test_rebinding_answer_is_never_used(self, resolve, op):
        # A TTL=0 attacker domain: public on the first lookup, internal after.
        resolve.side_effect = [["93.184.216.34"], ["169.254.169.254"]]
        op.return_value = (MagicMock(), _raw(200, {}))
        safe_get("https://rebind.example.com/")
        self.assertEqual(resolve.call_count, 1)
        args = op.call_args.args
        self.assertEqual(args[1], "93.184.216.34")      # connect to the checked IP
        self.assertEqual(args[2], "rebind.example.com")  # Host header / SNI

    @patch("scanners.netguard._open")
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34", "10.0.0.7"])
    def test_any_private_address_blocks(self, _resolve, op):
        with self.assertRaises(ScannerValidationError):
            safe_get("https://mixed.example.com/")
        op.assert_not_called()

    @patch("scanners.netguard._open")
    @patch("scanners.netguard.resolve_host")
    def test_each_redirect_hop_is_resolved_and_checked(self, resolve, op):
        resolve.side_effect = [["93.184.216.34"], ["10.0.0.5"]]
        op.return_value = (MagicMock(), _raw(301, {"Location": "https://inner.example.com/"}))
        with self.assertRaises(ScannerValidationError):
            safe_get("https://outer.example.com/")
        self.assertEqual(op.call_count, 1)

    @patch("scanners.netguard._open")
    @patch("scanners.netguard.resolve_host", return_value=["2a0e:ac00::1", "93.184.216.34"])
    def test_ipv4_first_and_fallback_between_checked_addresses(self, _resolve, op):
        import urllib3
        calls = []

        def fake_open(scheme, ip, host, port, path, **kw):
            calls.append(ip)
            if ip == "93.184.216.34":
                raise urllib3.exceptions.NewConnectionError(None, "network is unreachable")
            return MagicMock(), _raw(200, {})

        op.side_effect = fake_open
        resp = safe_get("https://dual.example.com/")
        self.assertEqual(calls, ["93.184.216.34", "2a0e:ac00::1"])
        self.assertEqual(resp.ip, "2a0e:ac00::1")

    @patch("scanners.netguard._open")
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_all_addresses_unreachable_fails_clearly(self, _resolve, op):
        import urllib3
        from scanners.base import ScannerRunError
        op.side_effect = urllib3.exceptions.NewConnectionError(None, "unreachable")
        with self.assertRaises(ScannerRunError) as ctx:
            safe_get("https://down.example.com/")
        self.assertIn("no address could be reached", str(ctx.exception))

    def test_connect_order_puts_ipv4_first(self):
        from scanners.netguard import connect_order
        self.assertEqual(connect_order(["2001:db8::1", "93.184.216.34", "2001:db8::2", "1.1.1.1"]),
                         ["93.184.216.34", "1.1.1.1", "2001:db8::1", "2001:db8::2"])

    def test_ipv4_mapped_ipv6_is_not_public(self):
        with self.assertRaises(ScannerValidationError):
            assert_public_host("::ffff:127.0.0.1")
        with self.assertRaises(ScannerValidationError):
            assert_public_host("::ffff:169.254.169.254")


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class PortAndSizeLimitTests(TestCase):
    def test_non_default_ports_are_rejected(self):
        for url in ["https://93.184.216.34:22/", "http://93.184.216.34:6379/",
                    "https://93.184.216.34:8443/", "http://93.184.216.34:443/"]:
            with self.subTest(url=url), self.assertRaises(ScannerValidationError):
                assert_public_url(url)

    def test_default_ports_are_allowed(self):
        assert_public_url("https://93.184.216.34:443/")
        assert_public_url("http://93.184.216.34/")

    def test_other_schemes_are_rejected(self):
        for url in ["ftp://93.184.216.34/", "gopher://93.184.216.34/", "file:///etc/passwd"]:
            with self.subTest(url=url), self.assertRaises(ScannerValidationError):
                assert_public_url(url)

    @patch("scanners.netguard._open")
    def test_body_is_capped(self, op):
        op.return_value = (MagicMock(), _raw(200, {}, b"x" * 300_000))
        resp = safe_get("http://93.184.216.34/", max_bytes=100_000)
        self.assertEqual(len(resp.content), 100_000)
        self.assertTrue(resp.truncated)

    @patch("scanners.netguard._open")
    def test_max_bytes_zero_reads_no_body(self, op):
        raw = _raw(200, {"X-Test": "1"}, b"secret body")
        op.return_value = (MagicMock(), raw)
        resp = safe_get("http://93.184.216.34/", max_bytes=0)
        self.assertEqual(resp.content, b"")
        raw.read.assert_not_called()

    @patch("scanners.netguard.time.monotonic")
    @patch("scanners.netguard._open")
    def test_slow_body_hits_the_deadline(self, op, clock):
        clock.side_effect = [0, 0, 0, 100, 100, 100]
        op.return_value = (MagicMock(), _raw(200, {}, b"y" * 200_000))
        from scanners.base import ScannerRunError
        with self.assertRaises(ScannerRunError):
            safe_get("http://93.184.216.34/", timeout=10)


class PolicyTests(TestCase):
    """Basic gate checks; ownership abuse cases live in test_verification_abuse."""

    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.com", name="x")
        self.user = get_user_model().objects.create_user("owner", password="owner-test-pass-1")

    def _verify(self):
        DomainVerification.objects.create(
            user=self.user, hostname="example.com", token="policy-test-token",
            verified_at=timezone.now(),
        )

    def test_passive_scanner_always_allowed(self):
        assert_scan_allowed(StubPassiveScanner(), self.target)
        assert_scan_allowed(StubPassiveScanner(), self.target, None)

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    def test_active_blocked_when_disabled_even_if_verified(self):
        self._verify()
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(StubActiveScanner(), self.target, self.user)

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_blocked_when_not_verified(self):
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(StubActiveScanner(), self.target, self.user)
        self._verify()
        with self.assertRaises(ScanNotAllowed):  # verified, but no user given
            assert_scan_allowed(StubActiveScanner(), self.target, None)

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_allowed_when_enabled_and_verified(self):
        self._verify()
        assert_scan_allowed(StubActiveScanner(), self.target, self.user)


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
