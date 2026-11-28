"""S2-06: the reports/ contract and the technical report (HTML and PDF).

No test touches the network: the report reads only the database and
``explanations/findings.yaml``; the PDF tests also block every socket.
"""

from __future__ import annotations

import inspect
import io
import logging
import os
import re
import socket
import tempfile
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from django.utils import timezone
from django.utils.html import escape

import reports
from apps.scans.models import Finding, Scan, Target
from explanations.loader import get_explanation
from reports import REPORT_FORMATS, REPORT_KINDS, ReportNotReady, available_reports, render_report
from reports.pdf import ReportFetchBlocked, html_to_pdf

EXPLAINED_CODE = "http-headers.hsts-missing"
RAW_BEARER = "Bearer abcdefghijklmnopqrstuvwxyz0123456789"


def setUpModule():
    logging.disable(logging.CRITICAL)  # WeasyPrint logs the refused fetches


def tearDownModule():
    logging.disable(logging.NOTSET)


def _no_network(*args, **kwargs):
    raise AssertionError("report rendering tried to open a network connection")


NO_SOCKETS = patch.multiple(
    socket.socket, connect=_no_network, connect_ex=_no_network, sendto=_no_network,
)


class ReportFixtures:
    def setUp(self):
        super().setUp()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password="alice-test-pass-1")
        self.bob = User.objects.create_user("bob", password="bob-test-pass-1")
        self.target = Target.objects.create(kind="domain", value="example.com", name="example.com")

    def make_scan(self, *, status=Scan.Status.SUCCEEDED, findings=(), coverage=None,
                  user=None, scanner="http-headers", target=None):
        started = timezone.now() - timedelta(seconds=75)
        scan = Scan.objects.create(
            target=target or self.target, scanner=scanner, user=user or self.alice, status=status,
            requested_by="alice", started_at=started,
            finished_at=started + timedelta(seconds=72.5) if status == Scan.Status.SUCCEEDED else None,
            coverage=coverage if coverage is not None else {
                "checks_run": ["hsts", "csp"],
                "checks_skipped": [{"check": "cookie-flags", "reason": "no Set-Cookie header seen"}],
            },
        )
        for data in findings:
            Finding.objects.create(scan=scan, **data)
        return scan

    def html(self, scan) -> str:
        return render_report(scan, "technical", "html").decode("utf-8")


# --------------------------------------------------------------------------- #
# Contract (parallel work plan, section 3)
# --------------------------------------------------------------------------- #

class ContractTests(ReportFixtures, TestCase):
    def test_constants(self):
        self.assertEqual(REPORT_KINDS, ("technical", "business"))
        self.assertEqual(REPORT_FORMATS, ("html", "pdf"))
        self.assertTrue(issubclass(ReportNotReady, Exception))
        for name in ("REPORT_KINDS", "REPORT_FORMATS", "render_report", "available_reports",
                     "ReportNotReady"):
            self.assertTrue(hasattr(reports, name), name)

    def test_signatures(self):
        self.assertEqual(list(inspect.signature(render_report).parameters), ["scan", "kind", "fmt"])
        self.assertEqual(list(inspect.signature(available_reports).parameters), ["scan"])

    def test_available_reports(self):
        done = self.make_scan()
        self.assertEqual(available_reports(done), [("technical", "html"), ("technical", "pdf")])
        for status in (Scan.Status.QUEUED, Scan.Status.RUNNING, Scan.Status.FAILED):
            self.assertEqual(available_reports(self.make_scan(status=status)), [], status)

    def test_business_report_is_not_ready(self):
        scan = self.make_scan()
        for fmt in REPORT_FORMATS:
            with self.assertRaises(ReportNotReady):
                render_report(scan, "business", fmt)

    def test_unfinished_scan_is_not_ready(self):
        for status in (Scan.Status.QUEUED, Scan.Status.RUNNING, Scan.Status.FAILED):
            with self.assertRaises(ReportNotReady):
                render_report(self.make_scan(status=status), "technical", "html")

    def test_unknown_kind_or_format(self):
        scan = self.make_scan()
        with self.assertRaises(ValueError):
            render_report(scan, "executive", "html")
        with self.assertRaises(ValueError):
            render_report(scan, "technical", "docx")

    def test_returns_bytes(self):
        scan = self.make_scan()
        self.assertIsInstance(render_report(scan, "technical", "html"), bytes)


# --------------------------------------------------------------------------- #
# Technical report content
# --------------------------------------------------------------------------- #

class TechnicalReportTests(ReportFixtures, TestCase):
    def test_scan_with_findings(self):
        scan = self.make_scan(findings=[
            {"severity": "medium", "code": EXPLAINED_CODE, "title": "No HSTS header",
             "location": "https://example.com/",
             "evidence": {"status_code": 200, "header": "missing"}},
            {"severity": "high", "code": "stub.unexplained", "title": "Odd thing",
             "location": "https://example.com/x"},
        ])
        html = self.html(scan)
        explanation = get_explanation(EXPLAINED_CODE)
        # Cover
        self.assertIn("example.com", html)
        self.assertIn("http-headers", html)
        self.assertIn("1 min 12 s", html)
        self.assertIn(scan.started_at.strftime("%d %B %Y"), html)
        # Finding fields
        for text in (EXPLAINED_CODE, "No HSTS header", "https://example.com/", "status_code",
                     "missing", "Medium"):
            self.assertIn(text, html)
        for field in ("technical", "why_it_matters", "fix"):
            self.assertIn(escape(explanation[field]), html)
        for ref in explanation["references"]:
            self.assertIn(f'href="{ref}"', html)
        # Unknown code: neutral placeholder, no error.
        self.assertIn("stub.unexplained", html)
        self.assertIn("No explanation available yet.", html)
        # Most severe first.
        self.assertLess(html.index("stub.unexplained"), html.index(EXPLAINED_CODE + "</code>"))

    def test_summary_counts_by_severity(self):
        scan = self.make_scan(findings=[
            {"severity": "high", "code": EXPLAINED_CODE, "title": "a"},
            {"severity": "high", "code": EXPLAINED_CODE, "title": "b"},
            {"severity": "info", "code": EXPLAINED_CODE, "title": "c"},
        ])
        from reports.technical import build_context

        counts = {row["severity"]: row["count"] for row in build_context(scan)["summary"]}
        self.assertEqual(counts, {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 1})
        self.assertIn("3 findings", self.html(scan))

    def test_scan_without_findings_is_not_called_clean(self):
        html = self.html(self.make_scan())
        self.assertIn("found no issues", html)
        self.assertIn("does not mean the target", html)
        self.assertNotRegex(html.lower(), r"\b(all clear|no vulnerabilities|fully secure|passed all)\b")

    def test_skipped_checks_are_listed_with_reason(self):
        html = self.html(self.make_scan())
        self.assertIn("cookie-flags", html)
        self.assertIn("no Set-Cookie header seen", html)
        self.assertIn("not performed", html)
        self.assertIn("<code>hsts</code>", html)
        self.assertIn("<code>csp</code>", html)

    def test_missing_coverage_makes_no_claim(self):
        html = self.html(self.make_scan(coverage={}))
        self.assertIn("did not report which checks it ran", html)

    def test_disclaimer(self):
        html = self.html(self.make_scan())
        self.assertIn("automated scan, not a penetration test", html.lower())

    def test_masked_value_stays_masked(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": EXPLAINED_CODE, "title": "Token in page",
             "evidence": {"match": "token=[REDACTED:secret]"}},
            # A row written before S2-04 (never went through run_scan's
            # redaction): the report masks it on the way out.
            {"severity": "low", "code": EXPLAINED_CODE, "title": "Old row",
             "description": f"Authorization: {RAW_BEARER}",
             "evidence": {"authorization": RAW_BEARER, "note": f"seen {RAW_BEARER}"}},
        ])
        for fmt in ("html",):
            html = render_report(scan, "technical", fmt).decode("utf-8")
            self.assertIn("token=[REDACTED:secret]", html)
            self.assertNotIn("abcdefghijklmnopqrstuvwxyz0123456789", html)
            self.assertIn("[REDACTED:", html)

    def test_untrusted_text_is_escaped(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": EXPLAINED_CODE, "title": "<script>alert(1)</script>",
             "location": "https://example.com/\"><img src=x>",
             "evidence": {"<b>": "<iframe src=//evil>"}},
        ])
        html = self.html(scan)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x>", html)
        self.assertNotIn("<iframe", html)
        self.assertIn("&lt;script&gt;", html)

    def test_html_loads_no_external_resources(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": EXPLAINED_CODE, "title": "x",
             "evidence": {"url": "https://cdn.example.net/a.js"}},
        ])
        html = self.html(scan)
        self.assertNotRegex(html, r"(?i)<(link|script|img|iframe|object|embed|video|audio|source)\b")
        self.assertNotRegex(html, r"(?i)\bsrc\s*=")
        self.assertNotRegex(html, r"(?i)@import|url\s*\(")
        # CSS is embedded.
        self.assertIn("<style>", html)
        # The only URLs in attributes are the reference links (never loaded).
        for attr in re.findall(r'(?i)\b(\w+)\s*=\s*"(?:https?:)?//', html):
            self.assertEqual(attr.lower(), "href")


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #

class PdfTests(ReportFixtures, TestCase):
    def test_pdf_is_produced_without_network(self):
        scan = self.make_scan(findings=[
            {"severity": "medium", "code": EXPLAINED_CODE, "title": "No HSTS header",
             "evidence": {"match": "token=[REDACTED:secret]"}},
        ])
        with NO_SOCKETS:
            pdf = render_report(scan, "technical", "pdf")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1000)

    def test_pdf_renderer_refuses_every_fetch(self):
        html = ('<html><head><link rel="stylesheet" href="https://cdn.example.net/x.css">'
                '</head><body><img src="https://cdn.example.net/x.png">'
                '<p style="background:url(http://cdn.example.net/y.png)">x</p></body></html>')
        calls = []

        def recording_refuse(url, *args, **kwargs):
            calls.append(url)
            raise ReportFetchBlocked(url)

        with NO_SOCKETS, patch("reports.pdf.refuse_fetch", recording_refuse):
            pdf = html_to_pdf(html)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertTrue(calls, "WeasyPrint should have asked the fetcher (and been refused)")
        self.assertTrue(all("cdn.example.net" in url for url in calls))


# --------------------------------------------------------------------------- #
# Target with credentials in the URL
# --------------------------------------------------------------------------- #

def _pdf_layout_text(html: str):
    """The text WeasyPrint lays out on the PDF pages (footers included) and
    the PDF title, i.e. what ends up in the PDF. The PDF itself has
    compressed streams and subsetted fonts, so its bytes are not searchable."""
    from weasyprint import HTML

    from reports.pdf import _no_fetch_fetcher

    document = HTML(string=html, base_url=None, url_fetcher=_no_fetch_fetcher()).render()
    parts = []

    def walk(box):
        text = getattr(box, "text", None)
        if isinstance(text, str):
            parts.append(text)
        for child in getattr(box, "children", None) or ():
            walk(child)

    for page in document.pages:
        walk(page._page_box)
    return "\n".join(parts), document.metadata.title or ""


class TargetMaskingTests(ReportFixtures, TestCase):
    TARGET_URL = "https://alice:hunter2@example.com/"

    def setUp(self):
        super().setUp()
        url_target = Target.objects.create(kind="url", value=self.TARGET_URL, name=self.TARGET_URL)
        self.scan = self.make_scan(target=url_target)

    def test_target_is_masked_in_context(self):
        from reports.technical import build_context

        target = build_context(self.scan)["target"]
        self.assertEqual(target["value"], "https://alice:[REDACTED:password]@example.com/")
        self.assertNotIn("hunter2", target["name"])

    def test_target_password_not_in_html(self):
        html = self.html(self.scan)
        self.assertNotIn("hunter2", html)
        self.assertIn("[REDACTED:password]", html)
        # <title>, cover subtitle (feeds the PDF footer) and the Target row.
        title = re.search(r"<title>(.*?)</title>", html, re.S).group(1)
        self.assertIn("[REDACTED:password]", title)
        self.assertIn('<div class="subtitle">https://alice:[REDACTED:password]@example.com/</div>', html)
        self.assertIn('<span class="mono">https://alice:[REDACTED:password]@example.com/</span>', html)

    def test_target_password_not_in_pdf(self):
        with NO_SOCKETS:
            pdf = render_report(self.scan, "technical", "pdf")
            text, title = _pdf_layout_text(self.html(self.scan))
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertNotIn(b"hunter2", pdf)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("hunter2", title)
        self.assertIn("[REDACTED:password]", text)
        self.assertIn("[REDACTED:password]", title)
        # The footer (from string-set) is part of the walked text.
        self.assertIn("Mercuryward technical report", text)


# --------------------------------------------------------------------------- #
# CLI: report --format html|pdf --output
# --------------------------------------------------------------------------- #

class ReportCommandFormatTests(ReportFixtures, TestCase):
    def run_cmd(self, *args):
        out, err = io.StringIO(), io.StringIO()
        call_command("report", *args, stdout=out, stderr=err)
        return out.getvalue(), err.getvalue()

    def test_html_to_stdout(self):
        scan = self.make_scan()
        out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--user", "alice")
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("Technical report", out)

    def test_html_and_pdf_to_file(self):
        scan = self.make_scan()
        with tempfile.TemporaryDirectory() as tmp:
            html_path = os.path.join(tmp, "r.html")
            pdf_path = os.path.join(tmp, "r.pdf")
            out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--user", "alice",
                                  "--output", html_path)
            self.assertEqual(out, "")
            with open(html_path, encoding="utf-8") as fh:
                self.assertIn("Technical report", fh.read())
            with NO_SOCKETS:
                self.run_cmd(str(scan.pk), "--format", "pdf", "--user", "alice",
                             "--output", pdf_path)
            with open(pdf_path, "rb") as fh:
                self.assertTrue(fh.read().startswith(b"%PDF-"))

    def test_pdf_needs_output(self):
        scan = self.make_scan()
        with self.assertRaises(CommandError) as ctx:
            self.run_cmd(str(scan.pk), "--format", "pdf", "--user", "alice")
        self.assertIn("--output", str(ctx.exception))

    def test_owner_or_staff_only(self):
        scan = self.make_scan()
        for fmt in ("html", "pdf"):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, f"r.{fmt}")
                with self.assertRaises(CommandError) as ctx:
                    self.run_cmd(str(scan.pk), "--format", fmt, "--user", "bob", "--output", path)
                self.assertIn("not found", str(ctx.exception))
                self.assertFalse(os.path.exists(path))
        self.bob.is_staff = True
        self.bob.save()
        out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--user", "bob")
        self.assertIn("Technical report", out)

    def test_user_is_required(self):
        scan = self.make_scan()
        with self.assertRaises(CommandError):
            self.run_cmd(str(scan.pk), "--format", "html")

    def test_unfinished_scan_is_refused(self):
        scan = self.make_scan(status=Scan.Status.RUNNING)
        with self.assertRaises(CommandError) as ctx:
            self.run_cmd(str(scan.pk), "--format", "html", "--user", "alice")
        self.assertIn("succeeded", str(ctx.exception))

    def test_unknown_format_is_rejected(self):
        scan = self.make_scan()
        with self.assertRaises(CommandError):
            self.run_cmd(str(scan.pk), "--format", "docx", "--user", "alice")
