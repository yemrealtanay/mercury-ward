"""One severity scale everywhere (mentor feedback, Dec 2026).

The same finding once read "Fix soon" (red) in the business report and
"medium" in the technical report. Now every technical severity has exactly one
plain label and one colour, defined only in ``reports/severity.py``, and the
technical report, the business report (single scan and combined), the public
check e-mail, the result page and the scan page all read it from there.
"""

import re
from pathlib import Path
from unittest import mock

from django.core import mail
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from apps.scans.models import Finding, Scan
from reports import business, combined, render_report, technical
from reports import severity as scale
from tests.test_public_check import ResultTestCase
from tests.test_reports import ReportFixtures
from tests.test_web_checks import CheckTestCase

ROOT = Path(__file__).resolve().parent.parent
CODE = "http-headers.csp-missing"


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class ScaleTests(SimpleTestCase):
    def test_every_severity_has_one_label_and_one_colour(self):
        self.assertEqual(tuple(scale.LEVELS), scale.SEVERITY_ORDER)
        from apps.scans.models import Finding as F

        self.assertEqual(set(scale.LEVELS), set(dict(F.Severity.choices)))
        plains = [level.plain for level in scale.LEVELS.values()]
        colours = [level.color for level in scale.LEVELS.values()]
        self.assertEqual(len(set(plains)), len(plains), "one plain label per severity")
        self.assertEqual(len(set(colours)), len(colours), "one colour per severity")
        for level in scale.LEVELS.values():
            self.assertRegex(level.color, r"^#[0-9a-f]{6}$")
            self.assertRegex(level.text_color, r"^#[0-9a-f]{6}$")

    def test_badges_are_readable(self):
        for level in scale.LEVELS.values():
            self.assertGreaterEqual(contrast(level.color, level.text_color), 4.5, level)

    def test_technical_label_shows_both_names(self):
        self.assertEqual(scale.level("medium").both, "Medium · Good to fix")
        self.assertEqual(scale.level("nonsense").severity, "info")

    def test_css_has_one_rule_per_severity(self):
        css = scale.severity_css()
        for severity, level in scale.LEVELS.items():
            self.assertIn(f".sev-{severity} {{ background: {level.color};", css)
            self.assertIn(f".sev-border-{severity} {{ border-left-color: {level.color}; }}", css)

    def test_no_copy_of_the_scale_elsewhere(self):
        """The old priorities and severity chips are gone; no template spells a label."""
        files = [*ROOT.glob("reports/*.py"), *ROOT.glob("reports/templates/reports/*.html"),
                 *ROOT.glob("apps/**/templates/**/*.html"), *ROOT.glob("apps/**/templates/**/*.txt"),
                 *ROOT.glob("apps/**/static/**/*.css"), *ROOT.glob("apps/**/*.py")]
        self.assertTrue(files)
        old = re.compile(r"fix_now|fix_soon|good_to_fix|chip-(critical|high|medium|low)\b"
                         r"|--critical|PRIORITY_LABELS")
        for path in files:
            if path.name == "severity.py":
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(old.search(text), path)
            if path.suffix == ".html":
                for level in scale.LEVELS.values():
                    self.assertNotIn(f">{level.plain}<", text, path)


class ReportConsistencyTests(ReportFixtures, TestCase):
    def test_business_and_technical_report_agree_for_every_severity(self):
        for severity, level in scale.LEVELS.items():
            scan = self.make_scan(findings=[{"severity": severity, "code": CODE, "title": "x"}])
            tech = render_report(scan, "technical", "html").decode()
            biz = render_report(scan, "business", "html").decode()
            self.assertIn(f'<span class="badge sev-{severity}">{level.both}</span>', tech)
            self.assertIn(f'<span class="tag sev-{severity}">{level.plain}</span>', biz)
            for html in (tech, biz):
                self.assertIn(f".sev-{severity} {{ background: {level.color};", html)
            for other in scale.LEVELS.values():
                if other.severity != severity:
                    self.assertNotIn(f'<span class="tag sev-{severity}">{other.plain}<', biz)

    def test_rows_of_both_reports_use_the_same_level(self):
        item = {"code": CODE, "severity": "medium", "title": "t", "location": "",
                "description": "", "evidence": {}}
        tech = technical.finding_context(item)
        biz = business.finding_context(item)
        self.assertEqual(tech["severity"], biz["severity"])
        self.assertEqual(tech["severity_label"], "Medium · Good to fix")
        self.assertEqual(biz["priority_label"], "Good to fix")

    def test_combined_reports_use_the_scale(self):
        scan = self.make_scan(findings=[{"severity": "high", "code": CODE, "title": "x"}])
        tech = combined.render_technical_html([scan])
        biz = combined.render_business_html([scan])
        self.assertIn('<span class="badge sev-high">High · Fix soon</span>', tech)
        self.assertIn('<span class="tag sev-high">Fix soon</span>', biz)


class EmailConsistencyTests(ResultTestCase):
    def test_e_mail_uses_the_plain_label_of_the_severity(self):
        req = self.scanning_request()
        scan = self.add_scan(req, "tls-certificate",
                             coverage={"checks_run": ["a"], "checks_skipped": []})
        Finding.objects.create(scan=scan, severity="medium", code="tls-certificate.self-signed",
                               title="x")
        from apps.public import service

        with mock.patch("reports.pdf.html_to_pdf", return_value=b"%PDF-1.7 test"):
            service.finalize(req.pk)
        self.assertIn("1. [Good to fix]", mail.outbox[0].body)


class WebConsistencyTests(CheckTestCase):
    def test_stylesheet_is_the_scale(self):
        response = self.client.get(reverse("web:severity-css"))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Type"].startswith("text/css"))
        self.assertEqual(response.content.decode(), scale.severity_css())

    def test_pages_link_the_stylesheet(self):
        page = self.client.get(reverse("web:domains")).content.decode()
        self.assertIn(f'<link rel="stylesheet" href="{reverse("web:severity-css")}">', page)

    def test_result_page_shows_the_plain_label_with_its_colour(self):
        check = self.make_check()
        self.add_finding(check, severity="high")
        page = self.page(check).content.decode()
        self.assertIn('<span class="chip sev-high">Fix soon</span>', page)

    def test_scan_page_groups_by_severity_with_both_names(self):
        check = self.make_check()
        self.add_finding(check, severity="medium")
        scan = check.scans.get(scanner="http-headers")
        page = self.client.get(reverse("web:scan-detail", args=[scan.id])).content.decode()
        self.assertIn('<span class="chip sev-medium">Medium · Good to fix</span>', page)
        self.assertIn("Good to fix · Who fixes it", page)
