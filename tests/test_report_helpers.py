"""Public row helpers of reports/ (finding_context, skipped_context)."""

from __future__ import annotations

from django.test import TestCase

from apps.scans.api import serialize_scan
from reports import business, technical

from .test_reports import ReportFixtures

SECRET = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"

FINDINGS = (
    {
        "code": "http-headers.missing-hsts", "severity": "medium",
        "title": f"HSTS missing {SECRET}", "location": f"https://example.com/?key={SECRET}",
        "description": f"No HSTS header, token {SECRET}",
        "evidence": {"header": "absent", "api_key": SECRET},
    },
    {
        "code": "unknown.not-in-library", "severity": "weird",
        "title": "", "location": "", "description": "", "evidence": {},
    },
)

SKIPPED = [
    {"check": "cookie-flags", "reason": "no Set-Cookie header seen"},
    {"check": "x", "reason": f"token {SECRET}"},
    "bare-string-check",
    {},
]


class RowHelperTests(ReportFixtures, TestCase):
    def setUp(self):
        super().setUp()
        scan = self.make_scan(findings=FINDINGS)
        self.items = serialize_scan(scan)["findings"]
        self.assertEqual(len(self.items), 2)

    def test_technical_finding_context_matches_old_name(self):
        self.assertIs(technical._finding, technical.finding_context)
        for item in self.items:
            self.assertEqual(technical.finding_context(item), technical._finding(item))

    def test_technical_skipped_context_matches_old_name(self):
        self.assertIs(technical._skipped, technical.skipped_context)
        for item in SKIPPED:
            self.assertEqual(technical.skipped_context(item), technical._skipped(item))

    def test_business_finding_context_matches_old_name(self):
        self.assertIs(business._finding, business.finding_context)
        for item in self.items:
            self.assertEqual(business.finding_context(item), business._finding(item))

    def test_business_finding_context_has_no_scanner_text(self):
        for item in self.items:
            row = business.finding_context(item)
            for key in ("evidence", "location", "description", "code"):
                self.assertNotIn(key, row)
            self.assertNotIn(SECRET, repr(row))
            self.assertNotIn("HSTS missing", repr(row))

    def test_technical_finding_context_is_redacted(self):
        for item in self.items:
            self.assertNotIn(SECRET, repr(technical.finding_context(item)))
        for item in SKIPPED:
            self.assertNotIn(SECRET, repr(technical.skipped_context(item)))
