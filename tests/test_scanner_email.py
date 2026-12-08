"""Tests for the email-security scanner (no internet)."""

from datetime import datetime, timezone
from unittest.mock import patch

from django.test import SimpleTestCase

from scanners.base import ScannerValidationError
from scanners.email_security import (
    CHECKS,
    DKIM_SKIPPED,
    EmailSecurityScanner,
    check_email_security,
)


class CheckEmailSecurityTests(SimpleTestCase):
    def test_missing_everything(self):
        findings = check_email_security(domain="example.com")
        titles = {f.title for f in findings}
        self.assertIn("Missing SPF record", titles)
        self.assertIn("Missing DMARC record", titles)
        self.assertIn("Missing MTA-STS policy", titles)
        self.assertEqual(len(findings), 3)

    def test_spf_plus_all(self):
        spf = {
            "valid": True,
            "record": "v=spf1 +all",
            "parsed": {"all": "pass"},
            "dns_lookups": 0,
        }
        findings = check_email_security(spf=spf, domain="example.com")
        self.assertTrue(any(f.title.startswith("SPF record allows any sender") for f in findings))
        self.assertEqual(findings[0].severity, "high")

    def test_spf_question_all(self):
        spf = {
            "valid": True,
            "record": "v=spf1 ?all",
            "parsed": {"all": "neutral"},
            "dns_lookups": 1,
        }
        findings = check_email_security(spf=spf)
        self.assertTrue(any("neutral" in f.title for f in findings))

    def test_spf_too_many_lookups(self):
        spf = {
            "valid": True,
            "record": "v=spf1 include:a include:b -all",
            "parsed": {"all": "fail"},
            "dns_lookups": 12,
        }
        findings = check_email_security(spf=spf)
        self.assertTrue(any("10 DNS lookups" in f.title for f in findings))

    def test_spf_multiple_records(self):
        spf = {
            "valid": False,
            "error": "Multiple SPF records found",
            "record": "v=spf1 -all",
        }
        findings = check_email_security(spf=spf)
        self.assertTrue(any("Multiple SPF records" in f.title for f in findings))

    def test_dmarc_p_none_and_no_rua(self):
        dmarc = {
            "valid": True,
            "record": "v=DMARC1; p=none",
            "tags": {"p": {"value": "none"}},
        }
        findings = check_email_security(dmarc=dmarc)
        titles = {f.title for f in findings}
        self.assertIn("DMARC policy is p=none", titles)
        self.assertIn("DMARC record has no rua reporting address", titles)

    def test_good_records_produce_no_findings(self):
        spf = {
            "valid": True,
            "record": "v=spf1 include:_spf.example.com -all",
            "parsed": {"all": "fail"},
            "dns_lookups": 2,
        }
        dmarc = {
            "valid": True,
            "record": "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
            "tags": {
                "p": {"value": "reject"},
                "rua": {"value": [{"scheme": "mailto", "address": "dmarc@example.com"}]},
            },
        }
        mta_sts = {"valid": True, "policy": {"mode": "enforce"}}
        findings = check_email_security(spf=spf, dmarc=dmarc, mta_sts=mta_sts)
        self.assertEqual(findings, [])

    def test_checks_run_and_skipped(self):
        self.assertEqual(CHECKS, ["spf", "dmarc", "mta-sts"])
        self.assertEqual(DKIM_SKIPPED["check"], "dkim")
        self.assertIn("selector unknown", DKIM_SKIPPED["reason"])


class EmailSecurityScannerTests(SimpleTestCase):
    def test_registered(self):
        self.assertEqual(EmailSecurityScanner.slug, "email-security")
        self.assertEqual(EmailSecurityScanner.target_kinds, ("domain",))
        self.assertFalse(EmailSecurityScanner.is_active)

    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_validate_rejects_private_host(self, _resolve):
        scanner = EmailSecurityScanner()

        class T:
            value = "127.0.0.1"

        with self.assertRaises(ScannerValidationError):
            scanner.validate(T())

    @patch("scanners.email_security.cname_target", new=lambda _host: "")
    @patch("scanners.email_security.has_mx_records", return_value=True)
    @patch("scanners.email_security.check_spf", return_value={"valid": False, "error": "none"})
    @patch("scanners.email_security.check_dmarc", return_value={"valid": False, "error": "none"})
    @patch("scanners.email_security.check_mta_sts", return_value={"valid": False, "error": "none"})
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_run_always_skips_dkim(self, _resolve, _mta, _dmarc, _spf, _mx):
        scanner = EmailSecurityScanner()

        class T:
            value = "example.com"

        result = scanner.run(T())
        self.assertEqual(result.checks_run, CHECKS)
        self.assertEqual(result.checks_skipped, [DKIM_SKIPPED])
        self.assertTrue(any("Missing SPF" in f.title for f in result.findings))
