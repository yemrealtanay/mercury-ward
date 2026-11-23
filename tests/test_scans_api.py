import json
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, TransactionTestCase, override_settings

from apps.scans.models import AuditLog, Finding, Scan, Target
from scanners.base import BaseScanner, FindingData, ScanResult
from scanners.registry import scanners

POST_URL = "/api/scans/"


class StubApiScanner(BaseScanner):
    slug = "stub-api"
    name = "Stub API scanner"
    target_kinds = ("url",)

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult(
            findings=[
                FindingData(
                    severity="medium",
                    title="Stub API finding",
                    description="From the stub.",
                    location=target.value,
                    evidence={"header": "x-test", "observed": "yes"},
                )
            ]
        )


@override_settings(CELERY_TASK_ALWAYS_EAGER=False, SCAN_API_REQUIRE_AUTH=False)
class CreateScanApiTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubApiScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubApiScanner.slug)
        super().tearDownClass()

    def _post(self, payload):
        # S1-10: the task is sent on transaction commit; TestCase never
        # commits, so run the on_commit callbacks explicitly.
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(
                POST_URL, data=json.dumps(payload), content_type="application/json"
            )

    @patch("apps.scans.tasks.run_scan.delay")
    def test_post_creates_scan_and_enqueues(self, delay):
        response = self._post(
            {
                "target": {
                    "kind": "url",
                    "value": "https://example.com",
                    "name": "Example",
                },
                "scanner": "stub-api",
                "requested_by": "tester",
            }
        )
        self.assertEqual(response.status_code, 202, response.content)
        body = response.json()
        self.assertEqual(body["status"], "queued")
        self.assertEqual(body["scanner"], "stub-api")
        uuid.UUID(body["id"])

        scan = Scan.objects.get(pk=body["id"])
        self.assertEqual(scan.target.value, "https://example.com")
        self.assertEqual(scan.target.name, "Example")
        self.assertEqual(scan.requested_by, "tester")
        delay.assert_called_once_with(str(scan.id))

    @patch("apps.scans.tasks.run_scan.delay")
    def test_post_reuses_existing_target(self, delay):
        target = Target.objects.create(
            kind=Target.Kind.URL, value="https://example.com", name="Existing"
        )
        response = self._post(
            {"target": {"kind": "url", "value": "https://example.com"}, "scanner": "stub-api"}
        )
        self.assertEqual(response.status_code, 202, response.content)
        self.assertEqual(Target.objects.count(), 1)
        scan = Scan.objects.get(pk=response.json()["id"])
        self.assertEqual(scan.target_id, target.pk)
        # The stored name is kept; the request does not overwrite it.
        self.assertEqual(scan.target.name, "Existing")

    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_post_uses_http_headers_scanner_from_registry(self, _resolve):
        with patch("apps.scans.tasks.run_scan.delay") as delay:
            response = self._post(
                {"target": {"kind": "domain", "value": "example.com"}, "scanner": "http-headers"}
            )
        self.assertEqual(response.status_code, 202, response.content)
        delay.assert_called_once()

    def test_unknown_scanner_returns_400(self):
        response = self._post(
            {"target": {"kind": "url", "value": "https://example.com"}, "scanner": "nope"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Unknown scanner", response.json()["error"])

    def test_scanner_kind_mismatch_returns_400(self):
        response = self._post(
            {"target": {"kind": "repository", "value": "git@example.com/x"}, "scanner": "stub-api"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("does not support", response.json()["error"])

    def test_missing_scanner_returns_400(self):
        response = self._post({"target": {"kind": "url", "value": "https://example.com"}})
        self.assertEqual(response.status_code, 400)

    def test_missing_target_returns_400(self):
        response = self._post({"scanner": "stub-api"})
        self.assertEqual(response.status_code, 400)

    def test_blank_value_returns_400(self):
        response = self._post(
            {"target": {"kind": "url", "value": "   "}, "scanner": "stub-api"}
        )
        self.assertEqual(response.status_code, 400)

    def test_invalid_json_returns_400(self):
        response = self.client.post(
            POST_URL, data="{not json", content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)

    def test_invalid_kind_returns_400(self):
        response = self._post(
            {"target": {"kind": "nonsense", "value": "x"}, "scanner": "stub-api"}
        )
        self.assertEqual(response.status_code, 400)

    def test_invalid_target_for_real_scanner_returns_400(self):
        response = self._post(
            {"target": {"kind": "url", "value": "has space"}, "scanner": "http-headers"}
        )
        self.assertEqual(response.status_code, 400)

    def test_get_requires_get_method(self):
        response = self.client.delete(POST_URL)
        self.assertEqual(response.status_code, 405)

    # The view is CSRF-exempt, so a body that parses as JSON must not be
    # accepted under a content type an HTML form can send (text/plain,
    # urlencoded, multipart).
    FORM_BODY = json.dumps(
        {"target": {"kind": "url", "value": "https://example.com"}, "scanner": "stub-api"}
    )

    @patch("apps.scans.tasks.run_scan.delay")
    def test_non_json_content_types_return_415_and_are_audited(self, delay):
        for content_type in ("text/plain", "application/x-www-form-urlencoded",
                             "multipart/form-data; boundary=x", "application/jsonx"):
            with self.subTest(content_type=content_type):
                with self.captureOnCommitCallbacks(execute=True):
                    response = self.client.post(
                        POST_URL, data=self.FORM_BODY, content_type=content_type
                    )
                self.assertEqual(response.status_code, 415, response.content)
        self.assertFalse(Scan.objects.exists())
        delay.assert_not_called()
        rejected = AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED)
        self.assertEqual(rejected.count(), 4)
        self.assertTrue(all("HTTP 415" in entry.detail for entry in rejected))

    @patch("apps.scans.tasks.run_scan.delay")
    def test_json_with_charset_is_accepted(self, delay):
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                POST_URL, data=self.FORM_BODY,
                content_type="application/json; charset=utf-8",
            )
        self.assertEqual(response.status_code, 202, response.content)
        delay.assert_called_once()


@override_settings(CELERY_TASK_ALWAYS_EAGER=False, SCAN_API_REQUIRE_AUTH=True)
class CreateScanContentTypeAuthTests(TestCase):
    """The CSRF case itself: a logged-in user's browser posting a form."""

    @patch("apps.scans.tasks.run_scan.delay")
    def test_logged_in_text_plain_post_is_rejected(self, delay):
        user = get_user_model().objects.create_user("victim", password="pw")
        self.client.force_login(user)
        body = '{"scanner": "http-headers", "target": {"value": "example.com"}, "x": "="}'
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(POST_URL, data=body, content_type="text/plain")
        self.assertEqual(response.status_code, 415, response.content)
        self.assertFalse(Scan.objects.exists())
        delay.assert_not_called()
        entry = AuditLog.objects.get(event=AuditLog.Event.SCAN_REJECTED)
        self.assertEqual(entry.operator, "victim")

    def test_anonymous_still_gets_401_first(self):
        response = self.client.post(POST_URL, data="{}", content_type="text/plain")
        self.assertEqual(response.status_code, 401)


@override_settings(CELERY_TASK_ALWAYS_EAGER=False, SCAN_API_REQUIRE_AUTH=False)
class EnqueueFailureApiTests(TransactionTestCase):
    """Moved out of CreateScanApiTests in S1-10: the broker call now runs on
    commit, which only happens synchronously inside the request when the
    request is not wrapped in a test transaction (TransactionTestCase)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubApiScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubApiScanner.slug)
        super().tearDownClass()

    def test_enqueue_failure_marks_scan_failed_and_returns_503(self):
        with patch("apps.scans.tasks.run_scan.delay", side_effect=RuntimeError("no broker")):
            response = self.client.post(
                POST_URL,
                data=json.dumps({"target": {"kind": "url", "value": "https://example.com"},
                                 "scanner": "stub-api"}),
                content_type="application/json",
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("scan_id", response.json()["details"])
        scan = Scan.objects.get(pk=response.json()["details"]["scan_id"])
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertIsNotNone(scan.finished_at)


@override_settings(CELERY_TASK_ALWAYS_EAGER=False, SCAN_API_REQUIRE_AUTH=False)
class ScanDetailApiTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(
            kind=Target.Kind.URL, value="https://example.com", name="Example"
        )
        self.scan = Scan.objects.create(
            target=self.target, scanner="http-headers", requested_by="tester"
        )
        Finding.objects.create(
            scan=self.scan, severity="low", title="Low one", location="https://example.com"
        )
        Finding.objects.create(
            scan=self.scan,
            severity="critical",
            title="Critical one",
            description="Very bad.",
            evidence={"header": "x", "observed": "y"},
        )

    def test_detail_returns_scan_with_findings(self):
        response = self.client.get(f"/api/scans/{self.scan.id}/")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["id"], str(self.scan.id))
        self.assertEqual(body["status"], Scan.Status.QUEUED)
        self.assertEqual(body["scanner"], "http-headers")
        self.assertEqual(body["target"]["value"], "https://example.com")
        self.assertEqual(body["requested_by"], "tester")
        self.assertIsNone(body["finished_at"])
        self.assertEqual(body["error"], "")
        self.assertEqual(len(body["findings"]), 2)
        self.assertEqual(body["findings"][0]["severity"], "critical")
        self.assertEqual(body["findings"][0]["evidence"], {"header": "x", "observed": "y"})

    def test_detail_unknown_uuid_returns_404(self):
        response = self.client.get(f"/api/scans/{uuid.uuid4()}/")
        self.assertEqual(response.status_code, 404)

    def test_detail_malformed_uuid_returns_404(self):
        response = self.client.get("/api/scans/not-a-uuid/")
        self.assertEqual(response.status_code, 404)
