"""Tests for the tls-certificate scanner (no internet)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.test import SimpleTestCase

from scanners.base import ScannerValidationError
from scanners.tls_certificate import (
    CHECKS,
    WEAK_SKIPPED,
    TlsCertificateScanner,
    check_tls_certificate,
)

NOW = datetime.now(timezone.utc)


def _cert(**overrides):
    base = {
        "not_before": NOW - timedelta(days=30),
        "not_after": NOW + timedelta(days=90),
        "subject_cn": "example.com",
        "san": ["example.com"],
        "issuer_cn": "Let's Encrypt",
        "is_self_signed": False,
        "chain_trusted": True,
        "protocol": "TLSv1.3",
        "hostname": "example.com",
    }
    base.update(overrides)
    return base


class CheckTlsCertificateTests(SimpleTestCase):
    def test_good_certificate_has_no_findings(self):
        self.assertEqual(check_tls_certificate(**_cert()), [])

    def test_expired(self):
        findings = check_tls_certificate(**_cert(not_after=NOW - timedelta(days=1)))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("expired", findings[0].title.lower())

    def test_expires_within_14_days(self):
        findings = check_tls_certificate(**_cert(not_after=NOW + timedelta(days=10)))
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("14 days", findings[0].title)

    def test_expires_within_30_days(self):
        findings = check_tls_certificate(**_cert(not_after=NOW + timedelta(days=20)))
        self.assertEqual(findings[0].severity, "medium")
        self.assertIn("30 days", findings[0].title)

    def test_hostname_mismatch(self):
        findings = check_tls_certificate(**_cert(hostname="other.example", san=["example.com"]))
        self.assertTrue(any("mismatch" in f.title.lower() for f in findings))
        self.assertEqual(findings[0].severity, "high")

    def test_wildcard_matches(self):
        findings = check_tls_certificate(
            **_cert(hostname="www.example.com", subject_cn="*.example.com", san=["*.example.com"])
        )
        self.assertEqual(findings, [])

    def test_self_signed(self):
        findings = check_tls_certificate(**_cert(is_self_signed=True, chain_trusted=False))
        self.assertTrue(any("self-signed" in f.title.lower() or "untrusted" in f.title.lower() for f in findings))

    def test_old_protocol(self):
        findings = check_tls_certificate(**_cert(protocol="TLSv1.0"))
        self.assertTrue(any("older than TLS 1.2" in f.title for f in findings))
        self.assertEqual(findings[0].severity, "medium")

    def test_checks_and_skipped(self):
        self.assertEqual(CHECKS, ["certificate-expiry", "hostname-match", "certificate-chain", "negotiated-protocol"])
        self.assertEqual(WEAK_SKIPPED["check"], "weak-protocols-and-ciphers")
        self.assertIn("testssl.sh", WEAK_SKIPPED["reason"])


class TlsCertificateScannerTests(SimpleTestCase):
    def test_registered(self):
        self.assertEqual(TlsCertificateScanner.slug, "tls-certificate")
        self.assertIn("domain", TlsCertificateScanner.target_kinds)
        self.assertIn("url", TlsCertificateScanner.target_kinds)
        self.assertFalse(TlsCertificateScanner.is_active)

    @patch("scanners.netguard.resolve_host", return_value=["10.0.0.1"])
    def test_validate_rejects_private_host(self, _resolve):
        scanner = TlsCertificateScanner()

        class T:
            value = "internal.example"

        with self.assertRaises(ScannerValidationError):
            scanner.validate(T())

    @patch("scanners.tls_certificate.TlsCertificateScanner._connect")
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_run_includes_skipped_check(self, _resolve, mock_connect):
        mock_connect.return_value = (
            {
                "not_before": NOW - timedelta(days=1),
                "not_after": NOW + timedelta(days=90),
                "subject_cn": "example.com",
                "san": ["example.com"],
                "issuer_cn": "LE",
                "is_self_signed": False,
                "chain_trusted": True,
            },
            "TLSv1.3",
        )
        scanner = TlsCertificateScanner()

        class T:
            value = "example.com"

        result = scanner.run(T())
        self.assertEqual(result.checks_run, CHECKS)
        self.assertEqual(result.checks_skipped, [WEAK_SKIPPED])
        self.assertEqual(result.metadata["ip"], "93.184.216.34")
        self.assertEqual(result.metadata["protocol"], "TLSv1.3")
