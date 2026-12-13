"""Combined reports (reports.combined): one report for a group of scans of one target.

No network: the browser-free image test mocks DNS and refuses every fetch.
"""

import os
from unittest import mock

from django.test import TestCase, override_settings

from apps.scans.models import Finding, Scan, Target
from apps.scans.tasks import run_scan
from reports import (
    ReportNotReady,
    combined_summary,
    render_combined_report,
    render_report,
    report_summary,
)
from reports import business, combined
from scanners import browser, privacy_trackers

EVIDENCE_MARKER = "EVIDENCE-MARKER-123"
QUERY_MARKER = "QUERY-MARKER-XYZ"
LOCATION_MARKER = f"https://example.co.uk/page?token={QUERY_MARKER}"
#: The only part of the location the technical report may show ("what we checked").
CHECKED_LINE = ("Checked https://example.co.uk/page: the Strict-Transport-Security "
                "header was not present.")
DESCRIPTION_MARKER = "SCANNER-DESCRIPTION-XYZ"
PERSONAL_EMAIL = "jane.doe@victim-mail.co.uk"


def make_scan(target, scanner, status=Scan.Status.SUCCEEDED, *, run=(), skipped=(), error=""):
    return Scan.objects.create(
        target=target, scanner=scanner, status=status, error=error,
        coverage={"checks_run": list(run), "checks_skipped": list(skipped)},
    )


class CombinedReportTestCase(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.co.uk",
                                            name="example.co.uk")
        self.headers = make_scan(self.target, "http-headers",
                                 run=["http-headers:hsts", "http-headers:csp"])
        Finding.objects.create(
            scan=self.headers, severity="high", code="http-headers.hsts-missing",
            title="Scanner title HSTS", description=DESCRIPTION_MARKER,
            location=LOCATION_MARKER,
            evidence={"header": EVIDENCE_MARKER, "contact": PERSONAL_EMAIL})
        self.tls = make_scan(self.target, "tls-certificate", run=["tls-certificate:expiry"],
                             skipped=[{"check": "tls-certificate:chain",
                                       "reason": "request failed: connection refused"}])
        Finding.objects.create(scan=self.tls, severity="medium",
                               code="http-headers.csp-missing", title="CSP missing")
        self.browser = make_scan(
            self.target, "privacy-trackers", Scan.Status.FAILED,
            skipped=[{"check": c, "reason": f"not run: {browser.NO_BROWSER_IMAGE_REASON}"}
                     for c in privacy_trackers.CHECKS],
            error="ScannerRunError: Browser not available")
        self.broken = make_scan(self.target, "email-security", Scan.Status.FAILED,
                                error=f"ScannerRunError: lookup failed for {PERSONAL_EMAIL}")
        self.late = make_scan(self.target, "cookie-flags", Scan.Status.RUNNING)
        self.scans = [self.headers, self.tls, self.browser, self.broken, self.late]


class GroupRulesTests(CombinedReportTestCase):
    def test_empty_group_is_refused(self):
        with self.assertRaises(ValueError):
            render_combined_report([], "business", "html")

    def test_scans_of_different_targets_are_refused(self):
        other = Target.objects.create(kind="domain", value="other.co.uk", name="other.co.uk")
        with self.assertRaises(ValueError):
            render_combined_report([self.headers, make_scan(other, "http-headers")],
                                   "technical", "html")

    def test_no_succeeded_scan_is_not_ready(self):
        with self.assertRaises(ReportNotReady):
            render_combined_report([self.browser, self.late], "business", "html")

    def test_unknown_kind_and_format(self):
        with self.assertRaises(ValueError):
            render_combined_report(self.scans, "sales", "html")
        with self.assertRaises(ValueError):
            render_combined_report(self.scans, "business", "docx")


class CoverageTests(CombinedReportTestCase):
    def test_coverage_merges_every_scan(self):
        coverage = combined.combined_coverage(self.scans)
        self.assertEqual(coverage["checks_run"],
                         ["http-headers:hsts", "http-headers:csp", "tls-certificate:expiry"])
        skipped = {item["check"] for item in coverage["checks_skipped"]}
        self.assertIn("tls-certificate:chain", skipped)
        self.assertTrue(set(privacy_trackers.CHECKS) <= skipped)
        self.assertIn("email-security (all checks)", skipped)  # failed, no coverage
        self.assertIn("cookie-flags (all checks)", skipped)  # not finished in time

    def test_findings_come_only_from_succeeded_scans(self):
        Finding.objects.create(scan=self.browser, severity="critical",
                               code="http-headers.hsts-missing", title="must not appear")
        summary = combined_summary(self.scans)
        self.assertEqual(summary["counts"]["total"], 2)
        self.assertEqual(summary["counts"]["critical"], 0)

    def test_summary_has_the_single_scan_keys(self):
        single = report_summary(self.headers)
        group = combined_summary(self.scans)
        self.assertEqual(set(group), set(single))
        self.assertIsNone(group["changes_since_last"])
        self.assertEqual(group["light"], "red")
        self.assertLessEqual(len(group["top_actions"]), 3)
        self.assertIn("We ran 3 checks.", group["coverage_note"])
        # Refused request, browser-free image, failed scan, scan not finished in time:
        # checks that really could not run.
        failed = 1 + len(privacy_trackers.CHECKS) + 2
        self.assertIn(f"{failed} checks could not run.", group["coverage_note"])
        self.assertNotIn("could not be carried out", group["coverage_note"])
        self.assertNotIn("outside what this check covers", group["coverage_note"])


class BusinessReportTests(CombinedReportTestCase):
    def html(self):
        return render_combined_report(self.scans, "business", "html").decode()

    def test_no_scanner_text_reaches_the_business_report(self):
        html = self.html()
        for marker in (EVIDENCE_MARKER, QUERY_MARKER, "?token=", DESCRIPTION_MARKER,
                       PERSONAL_EMAIL, "Scanner title HSTS", "http-headers.hsts-missing",
                       "http-headers:hsts", "tls-certificate:chain", "lookup failed",
                       "ScannerRunError"):
            self.assertNotIn(marker, html)

    def test_business_report_has_no_checked_line(self):
        html = self.html()
        self.assertNotIn('class="checked"', html)
        self.assertNotIn(CHECKED_LINE, html)
        self.assertNotIn("Strict-Transport-Security", html)

    def test_technical_report_has_the_checked_line(self):
        html = render_combined_report(self.scans, "technical", "html").decode()
        self.assertIn(CHECKED_LINE, html)
        self.assertEqual(html.count('<p class="checked">'), 1)

    def test_checks_that_could_not_run_are_one_counted_line(self):
        html = self.html()
        # Refused request, browser-free image, failed scan, scan not finished in time.
        failed = 1 + len(privacy_trackers.CHECKS) + 2
        self.assertIn(f"{failed} checks could not finish this time", html)
        self.assertIn(business.COMBINED_LIMITS_SENTENCE, html)
        self.assertNotIn("We ran", html)
        self.assertNotIn("skipped <strong>", html)
        self.assertNotIn("need our test browser", html)

    def test_known_limits_are_one_sentence_without_counts(self):
        limits = [{"check": c, "reason": "only the given page is loaded, not the rest of the "
                                         "website"} for c in ("a", "b", "c")]
        self.tls.coverage = {"checks_run": ["tls-certificate:expiry"], "checks_skipped": limits}
        self.tls.save()
        coverage = combined.plain_coverage([self.headers, self.tls])
        self.assertEqual(coverage, {"reported": True,
                                    "limits": business.COMBINED_LIMITS_SENTENCE,
                                    "failed_count": 0, "failed": ""})
        html = render_combined_report([self.headers, self.tls], "business", "html").decode()
        self.assertIn(business.COMBINED_LIMITS_SENTENCE, html)
        self.assertNotIn("could not finish", html)
        self.assertNotIn("could not be carried out", html)
        # The technical report still lists every skipped check.
        technical = render_combined_report([self.headers, self.tls], "technical", "html").decode()
        self.assertIn("only the given page is loaded", technical)

    def test_traffic_light_and_library_texts(self):
        html = self.html()
        self.assertIn("lamp-red", html)
        self.assertIn("example.co.uk", html)


class TechnicalReportTests(CombinedReportTestCase):
    def html(self):
        return render_combined_report(self.scans, "technical", "html").decode()

    def test_evidence_is_masked(self):
        html = self.html()
        self.assertIn(EVIDENCE_MARKER, html)  # ordinary evidence stays
        self.assertNotIn(PERSONAL_EMAIL, html)
        self.assertIn("[REDACTED:email]", html)

    def test_scope_lists_run_and_skipped_checks_with_reasons(self):
        html = self.html()
        for check in ("http-headers:hsts", "tls-certificate:expiry", "tls-certificate:chain",
                      *privacy_trackers.CHECKS):
            self.assertIn(check, html)
        self.assertIn("runs without a browser", html)
        self.assertIn(combined.REASON_NOT_FINISHED, html)
        self.assertIn("did not finish", html)

    def test_every_scanner_is_listed(self):
        html = self.html()
        for slug in ("http-headers", "tls-certificate", "privacy-trackers", "email-security",
                     "cookie-flags"):
            self.assertIn(f"<code>{slug}</code>", html)

    def test_pdf_is_rendered_without_network(self):
        for kind in ("business", "technical"):
            pdf = render_combined_report(self.scans, kind, "pdf")
            self.assertTrue(pdf.startswith(b"%PDF"), kind)


class SingleScanReportsUnchangedTests(CombinedReportTestCase):
    def test_single_scan_reports_still_render(self):
        business = render_report(self.headers, "business", "html").decode()
        technical = render_report(self.headers, "technical", "html").decode()
        self.assertIn("Website security check", business)
        self.assertIn("Technical report", technical)
        self.assertNotIn("tls-certificate", technical)  # only its own scan
        with self.assertRaises(ReportNotReady):
            render_report(self.browser, "business", "html")


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False, BROWSER_SCANS="local")
class BrowserFreeImageTests(TestCase):
    """The browser checks really run in the browser-free image (no browser, no network)
    and the combined report says they were not carried out."""

    def test_browser_scanner_in_browser_free_image(self):
        target = Target.objects.create(kind="domain", value="example.co.uk", name="example.co.uk")
        ok = make_scan(target, "http-headers", Scan.Status.SUCCEEDED, run=["http-headers:hsts"])
        scan = Scan.objects.create(target=target, scanner="privacy-trackers")
        with mock.patch.dict(os.environ, {"MW_IMAGE_VARIANT": "app"}), \
                mock.patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"]), \
                mock.patch.object(browser, "fetch_once",
                                  side_effect=AssertionError("no fetch expected")):
            outcome = run_scan(str(scan.pk))
        self.assertEqual(outcome["status"], "failed")
        scan.refresh_from_db()
        business = render_combined_report([ok, scan], "business", "html").decode()
        technical = render_combined_report([ok, scan], "technical", "html").decode()
        # The browser checks did not run: counted on the "could not finish" line.
        n = len(privacy_trackers.CHECKS)
        self.assertIn(f"{n} check{'s' if n != 1 else ''} could not finish this time", business)
        for check in privacy_trackers.CHECKS:
            self.assertIn(check, technical)
        self.assertIn("runs without a browser", technical)
