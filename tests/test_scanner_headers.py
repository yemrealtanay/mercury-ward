from unittest.mock import patch
from django.test import SimpleTestCase

from scanners.http_headers import HttpHeadersScanner, check_headers


HARDENED_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Server": "nginx",
}

BARE_HEADERS = {"Server": "nginx"}


class CheckHeadersTests(SimpleTestCase):
    def test_hardened_response_has_no_findings(self):
        self.assertEqual(check_headers(HARDENED_HEADERS, url="https://example.com"), [])

    def test_header_lookup_is_case_insensitive(self):
        lowercase = {k.lower(): v for k, v in HARDENED_HEADERS.items()}
        self.assertEqual(check_headers(lowercase), [])

    def test_bare_response_reports_the_expected_findings(self):
        findings = check_headers(BARE_HEADERS, url="https://example.com")
        titles = {finding.title for finding in findings}
        expected = {
            "Missing Strict-Transport-Security header",
            "Missing Content-Security-Policy header",
            "Missing clickjacking protection",
            "Missing Referrer-Policy header",
        }
        self.assertTrue(expected.issubset(titles), titles)
        # X-Content-Type-Options is reported for a wrong/missing value.
        self.assertTrue(any("X-Content-Type-Options" in t for t in titles), titles)
        self.assertEqual(len(findings), 5)

    def test_no_headers_at_all_reports_the_same_five(self):
        findings = check_headers({}, url="https://example.com")
        self.assertEqual(len(findings), 5)
        headers = {f.evidence["header"] for f in findings}
        self.assertEqual(
            headers,
            {
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            },
        )

    def test_severities(self):
        findings = {f.evidence["header"]: f for f in check_headers({})}
        self.assertEqual(findings["strict-transport-security"].severity, "medium")
        self.assertEqual(findings["content-security-policy"].severity, "medium")
        self.assertEqual(findings["x-content-type-options"].severity, "low")
        self.assertEqual(findings["x-frame-options"].severity, "low")
        self.assertEqual(findings["referrer-policy"].severity, "low")

    def test_version_leaking_server_header_is_flagged(self):
        headers = dict(HARDENED_HEADERS)
        headers["Server"] = "nginx/1.25.3"
        findings = check_headers(headers)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertIn("Server", finding.title)
        self.assertEqual(finding.evidence["header"], "server")
        self.assertEqual(finding.evidence["observed"], "nginx/1.25.3")

    def test_version_leak_with_comment_is_flagged(self):
        findings = check_headers({"Server": "Apache/2.4.58 (Ubuntu)"})
        self.assertTrue(any(f.evidence.get("header") == "server" for f in findings))

    def test_bare_server_product_is_not_flagged(self):
        findings = check_headers(HARDENED_HEADERS)
        self.assertFalse(any(f.evidence.get("header") == "server" for f in findings))

    def test_csp_frame_ancestors_replaces_x_frame_options(self):
        headers = dict(HARDENED_HEADERS)
        headers.pop("X-Frame-Options")
        findings = check_headers(headers)
        self.assertEqual(findings, [])

    def test_weak_x_frame_options_is_flagged(self):
        headers = dict(HARDENED_HEADERS)
        headers["X-Frame-Options"] = "ALLOW-FROM https://other.example"
        headers["Content-Security-Policy"] = "default-src 'self'"
        findings = check_headers(headers)
        self.assertEqual(len(findings), 1)
        self.assertIn("X-Frame-Options", findings[0].title)

    def test_hsts_max_age_zero_is_flagged_as_low(self):
        headers = dict(HARDENED_HEADERS)
        headers["Strict-Transport-Security"] = "max-age=0"
        findings = check_headers(headers)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")

    def test_report_only_csp_does_not_count_as_enforced(self):
        headers = dict(HARDENED_HEADERS)
        headers.pop("Content-Security-Policy")
        headers["Content-Security-Policy-Report-Only"] = "default-src 'self'"
        findings = check_headers(headers)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")


@patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
class HttpHeadersScannerTests(SimpleTestCase):
    def test_registered_metadata(self, _resolve):
        self.assertEqual(HttpHeadersScanner.slug, "http-headers")
        self.assertEqual(HttpHeadersScanner.target_kinds, ("url", "domain"))

    def test_build_url_adds_scheme(self, _resolve):
        self.assertEqual(
            HttpHeadersScanner.build_url("example.com"), "https://example.com"
        )
        self.assertEqual(
            HttpHeadersScanner.build_url("http://example.com"), "http://example.com"
        )

    def test_validate_rejects_whitespace_and_missing_host(self, _resolve):
        scanner = HttpHeadersScanner()

        class T:
            def __init__(self, value):
                self.value = value

        from scanners.base import ScannerValidationError

        scanner.validate(T("https://example.com"))
        for bad in ("exa mple.com", "https://", "   "):
            with self.assertRaises(ScannerValidationError):
                scanner.validate(T(bad))
