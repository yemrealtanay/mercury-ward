"""The browser service (apps.browserd) and its worker-side client.

No network and no browser: the scanners' run() is mocked, DNS is mocked, and
the client's HTTP call is either mocked or routed into the Django test client
(end-to-end test), so request and answer really are signed and checked.
"""

import json
from unittest import mock

import requests
from django.test import Client, SimpleTestCase, TestCase, override_settings

from apps.browserd import client, protocol
from scanners.base import FindingData, ScannerRunError, ScannerValidationError, ScanResult

TOKEN = "t" * 20 + "Kp3-Vx9_Qm2Lw7Rz4Nb8" + "y" * 10
assert len(TOKEN) >= 32
PUBLIC_IP = ["93.184.216.34"]


def request_body(**changes):
    data = {"version": 1, "scanner": "privacy-trackers",
            "target": {"kind": "domain", "value": "example.co.uk"},
            "nonce": "n" * 24}
    data.update(changes)
    return json.dumps(data).encode()


def sample_result():
    return ScanResult(
        findings=[FindingData(severity="high", title="Ad pixel before consent",
                              description="d", location="https://example.co.uk/",
                              evidence={"host": "t.example"}, code="")],
        metadata={"pages": 1},
        checks_run=["tracker-requests"],
        checks_skipped=[{"check": "other-pages", "reason": "home page only"}],
    )


class ProtocolTests(SimpleTestCase):
    def test_signature_round_trip(self):
        headers = protocol.sign(TOKEN, "request", b"{}", now=1000)
        self.assertTrue(protocol.verify(TOKEN, "request", b"{}", headers, now=1000))

    def test_wrong_token_body_direction_or_time_is_refused(self):
        headers = protocol.sign(TOKEN, "request", b"{}", now=1000)
        self.assertFalse(protocol.verify("x" * 40, "request", b"{}", headers, now=1000))
        self.assertFalse(protocol.verify(TOKEN, "request", b"{ }", headers, now=1000))
        self.assertFalse(protocol.verify(TOKEN, "response", b"{}", headers, now=1000))
        self.assertFalse(protocol.verify(TOKEN, "request", b"{}", headers,
                                         now=1000 + protocol.MAX_SKEW_SECONDS + 1))
        self.assertFalse(protocol.verify("", "request", b"{}", headers, now=1000))
        self.assertFalse(protocol.verify(TOKEN, "request", b"{}", {}, now=1000))

    def test_result_round_trip(self):
        result = protocol.result_from_dict(
            json.loads(json.dumps(protocol.result_to_dict(sample_result()))))
        self.assertEqual(result.findings[0].title, "Ad pixel before consent")
        self.assertEqual(result.findings[0].severity, "high")
        self.assertEqual(result.coverage, sample_result().coverage)
        self.assertEqual(result.metadata, {"pages": 1})

    def test_invalid_findings_are_refused(self):
        data = protocol.result_to_dict(sample_result())
        data["findings"][0]["severity"] = "catastrophic"
        with self.assertRaises(ValueError):
            protocol.result_from_dict(data)
        with self.assertRaises(ValueError):
            protocol.result_from_dict(["not", "an", "object"])


@override_settings(ROOT_URLCONF="apps.browserd.urls", BROWSER_REMOTE_TOKEN=TOKEN,
                   ALLOWED_HOSTS=["testserver"], SCAN_ALLOW_PRIVATE_TARGETS=False)
class ServiceTests(TestCase):
    def setUp(self):
        from apps.browserd import views

        views._NONCES.clear()
        dns = mock.patch("scanners.netguard.resolve_host", return_value=PUBLIC_IP)
        dns.start()
        self.addCleanup(dns.stop)
        run_patch = mock.patch("scanners.privacy_trackers.PrivacyTrackersScanner.run",
                               return_value=sample_result())
        self.scanner_run = run_patch.start()
        self.addCleanup(run_patch.stop)

    def post(self, body, *, sign=True, token=TOKEN):
        headers = protocol.sign(token, "request", body) if sign else {}
        return self.client.post("/v1/scan", data=body, content_type="application/json",
                                headers=headers)

    def test_signed_request_runs_the_scanner_and_signs_the_answer(self):
        response = self.post(request_body())
        self.assertEqual(response.status_code, 200)
        self.assertTrue(protocol.verify(TOKEN, "response", response.content, response.headers))
        payload = json.loads(response.content)
        self.assertEqual(payload["status"], protocol.STATUS_OK)
        self.assertEqual(payload["result"]["checks_run"], ["tracker-requests"])
        target = self.scanner_run.call_args.args[0]
        self.assertEqual((target.kind, target.value), ("domain", "example.co.uk"))

    def test_unsigned_or_wrongly_signed_requests_run_nothing(self):
        self.assertEqual(self.post(request_body(), sign=False).status_code, 401)
        self.assertEqual(self.post(request_body(), token="w" * 40).status_code, 401)
        self.scanner_run.assert_not_called()

    def test_a_replayed_request_is_refused(self):
        body = request_body()
        self.assertEqual(self.post(body).status_code, 200)
        self.assertEqual(self.post(body).status_code, 409)
        self.assertEqual(self.scanner_run.call_count, 1)

    def test_only_browser_scanners_and_web_targets(self):
        cases = [request_body(scanner="http-headers", nonce="a" * 24),
                 request_body(scanner="tls-check", nonce="b" * 24),
                 request_body(target={"kind": "ip", "value": "93.184.216.34"}, nonce="c" * 24),
                 request_body(version=2, nonce="d" * 24),
                 request_body(nonce="short"),
                 b"not json"]
        for body in cases:
            with self.subTest(body=body[:60]):
                self.assertEqual(self.post(body).status_code, 400)
        self.scanner_run.assert_not_called()

    def test_oversized_request_is_refused(self):
        body = request_body(padding="x" * protocol.MAX_REQUEST_BYTES)
        self.assertEqual(self.post(body).status_code, 413)

    def test_private_target_is_rejected_by_the_scanner(self):
        with mock.patch("scanners.netguard.resolve_host", return_value=["10.0.0.5"]):
            response = self.post(request_body())
        self.assertEqual(json.loads(response.content)["status"], protocol.STATUS_REJECTED)
        self.scanner_run.assert_not_called()

    def test_scanner_failure_keeps_the_skipped_checks(self):
        self.scanner_run.side_effect = ScannerRunError(
            "page did not load", checks_skipped=[{"check": "tracker-requests", "reason": "x"}])
        payload = json.loads(self.post(request_body()).content)
        self.assertEqual(payload["status"], protocol.STATUS_FAILED)
        self.assertEqual(payload["checks_skipped"][0]["check"], "tracker-requests")

    def test_get_and_the_website_are_not_served(self):
        self.assertEqual(self.client.get("/v1/scan").status_code, 405)
        for path in ("/login/", "/check/", "/admin/", "/api/scans/"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        self.assertEqual(self.client.get("/healthz").status_code, 200)


class FakeResponse:
    def __init__(self, status, payload, *, token=TOKEN, signed=True):
        self.status_code = status
        self.content = json.dumps(payload).encode()
        self.headers = protocol.sign(token, "response", self.content) if signed else {}
        self.raw = mock.Mock()
        self.raw.read.side_effect = lambda n, decode_content=True: self.content[:n]

    def close(self):
        pass


class _Target:
    kind = "domain"
    value = "example.co.uk"


@override_settings(BROWSER_REMOTE_URL="https://browser.example.com", BROWSER_REMOTE_TOKEN=TOKEN,
                   BROWSER_REMOTE_TIMEOUT=240)
class ClientTests(SimpleTestCase):
    def call(self, response=None, side_effect=None):
        with mock.patch("apps.browserd.client.requests.post",
                        return_value=response, side_effect=side_effect) as post:
            try:
                return client.run_remote("privacy-trackers", _Target())
            finally:
                self.post = post

    def test_ok_answer_becomes_a_scan_result(self):
        result = self.call(FakeResponse(200, {
            "status": "ok", "result": protocol.result_to_dict(sample_result())}))
        self.assertEqual(result.coverage, sample_result().coverage)
        url = self.post.call_args.args[0]
        kwargs = self.post.call_args.kwargs
        self.assertEqual(url, "https://browser.example.com/v1/scan")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(protocol.verify(TOKEN, "request", kwargs["data"], kwargs["headers"]))
        self.assertEqual(json.loads(kwargs["data"])["target"],
                         {"kind": "domain", "value": "example.co.uk"})

    def test_failed_and_rejected_answers_become_the_same_exceptions(self):
        with self.assertRaises(ScannerRunError) as ctx:
            self.call(FakeResponse(200, {"status": "failed", "error": "no page",
                                         "checks_skipped": [{"check": "a", "reason": "b"}]}))
        self.assertEqual(ctx.exception.checks_skipped, [{"check": "a", "reason": "b"}])
        with self.assertRaises(ScannerValidationError):
            self.call(FakeResponse(200, {"status": "rejected", "error": "private address"}))

    def test_unsigned_or_wrongly_signed_answers_are_not_used(self):
        for response in (FakeResponse(200, {"status": "ok", "result": {}}, signed=False),
                         FakeResponse(200, {"status": "ok", "result": {}}, token="w" * 40)):
            with self.subTest(), self.assertRaisesMessage(ScannerRunError, "wrong signature"):
                self.call(response)

    def test_transport_problems_have_plain_reasons(self):
        with self.assertRaisesMessage(ScannerRunError, "within 240 seconds"):
            self.call(side_effect=requests.Timeout())
        with self.assertRaisesMessage(ScannerRunError, "could not be reached"):
            self.call(side_effect=requests.ConnectionError())
        with self.assertRaisesMessage(ScannerRunError, "HTTP 500"):
            self.call(FakeResponse(500, {"status": "error"}))

    @override_settings(BROWSER_REMOTE_URL="", BROWSER_REMOTE_TOKEN="")
    def test_missing_configuration(self):
        with self.assertRaisesMessage(ScannerRunError, "not configured"):
            self.call(side_effect=AssertionError("no request expected"))


@override_settings(ROOT_URLCONF="apps.browserd.urls", BROWSER_REMOTE_TOKEN=TOKEN,
                   BROWSER_REMOTE_URL="https://testserver", ALLOWED_HOSTS=["testserver"],
                   SCAN_ALLOW_PRIVATE_TARGETS=False)
class EndToEndTests(TestCase):
    """The real client against the real service view, through the test client."""

    def test_client_and_service_agree(self):
        from apps.browserd import views

        views._NONCES.clear()
        django_client = Client()

        def fake_post(url, *, data, headers, **kwargs):
            response = django_client.post(url.replace("https://testserver", ""), data=data,
                                          content_type="application/json",
                                          headers={k: v for k, v in headers.items()
                                                   if k.startswith("X-MW-")})
            fake = FakeResponse(response.status_code, {})
            fake.content = response.content
            fake.headers = response.headers
            return fake

        with mock.patch("scanners.netguard.resolve_host", return_value=PUBLIC_IP), \
                mock.patch("scanners.privacy_trackers.PrivacyTrackersScanner.run",
                           return_value=sample_result()), \
                mock.patch("apps.browserd.client.requests.post", side_effect=fake_post):
            result = client.run_remote("privacy-trackers", _Target())
        self.assertEqual(result.findings[0].title, "Ad pixel before consent")
        self.assertEqual(result.coverage, sample_result().coverage)
