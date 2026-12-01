"""W-04: report page, HTML reports and PDFs made in the worker. No network."""

from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.scans.models import Finding, Scan, Target
from apps.web import tasks
from apps.web.models import ReportFile
from apps.web.views_reports import REPORT_CSP
from scanners.http_headers import check_headers

from .test_web_skeleton import NoInlineCodeTests

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"


class ReportTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(self.alice)
        self.scan = self.make_scan()
        Finding.objects.create(scan=self.scan, severity="medium", code="http-headers.csp-missing",
                               title="CSP missing", location=f"https://{HOST}",
                               evidence={"contact": "owner@example.co.uk"})

    def tearDown(self):
        cache.clear()

    def make_scan(self, user=None, status=Scan.Status.SUCCEEDED, value=HOST):
        target, _ = Target.objects.get_or_create(kind=Target.Kind.DOMAIN, value=value,
                                                 defaults={"name": value})
        now = timezone.now()
        return Scan.objects.create(target=target, scanner="http-headers", user=user or self.alice,
                                   status=status, started_at=now, finished_at=now,
                                   coverage={"checks_run": ["csp"]}, requested_by="x")

    def url(self, name, kind="technical", scan=None):
        return reverse(name, args=[(scan or self.scan).id, kind])

    def prepare(self, kind="technical", client=None):
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = (client or self.client).post(self.url("web:report-pdf-prepare", kind))
        return response, callbacks


class ReportListTests(ReportTestCase):
    def test_lists_only_own_succeeded_scans(self):
        running = self.make_scan(status=Scan.Status.RUNNING)
        other = self.make_scan(user=self.bob)
        # W-08: a single scan's reports are on its own page; the reports page
        # lists website checks (tests/test_web_checks.py).
        page = self.client.get(reverse("web:scan-detail", args=[self.scan.id]))
        self.assertContains(page, self.url("web:report-html"))
        self.assertContains(page, self.url("web:report-html", "business"))
        self.assertContains(page, "Prepare PDF")
        self.assertNotContains(self.client.get(reverse("web:reports")), str(self.scan.id))
        self.assertEqual(self.client.get(reverse("web:scan-detail", args=[other.id])).status_code,
                         404)
        self.assertNotContains(self.client.get(reverse("web:scan-detail", args=[running.id])),
                               'id="reports"')

    def test_empty_state(self):
        Scan.objects.all().delete()
        self.assertContains(self.client.get(reverse("web:reports")), "No reports yet")

    def test_kind_not_offered_shows_coming_soon(self):
        with mock.patch("apps.web.views_reports.available_reports",
                        return_value=[("technical", "html"), ("technical", "pdf")]):
            page = self.client.get(reverse("web:scan-detail", args=[self.scan.id]))
        self.assertContains(page, "Coming soon", count=1)
        self.assertNotContains(page, self.url("web:report-html", "business"))

    def test_scan_page_links_its_reports(self):
        page = self.client.get(reverse("web:scan-detail", args=[self.scan.id]))
        self.assertContains(page, self.url("web:report-html"))
        running = self.make_scan(status=Scan.Status.RUNNING)
        page = self.client.get(reverse("web:scan-detail", args=[running.id]))
        self.assertNotContains(page, 'id="reports"')


class HtmlReportTests(ReportTestCase):
    def test_owner_gets_the_report_with_its_own_strict_policy(self):
        for kind in ("technical", "business"):
            response = self.client.get(self.url("web:report-html", kind), secure=True)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "text/html; charset=utf-8")
            csp = response["Content-Security-Policy"]
            self.assertEqual(csp, REPORT_CSP)
            for part in ("default-src 'none'", "sandbox", "frame-ancestors 'none'"):
                self.assertIn(part, csp)
            self.assertNotIn("script-src", csp)
            self.assertIn("inline;", response["Content-Disposition"])
            self.assertIn("no-store", response["Cache-Control"])
            self.assertEqual(response["X-Frame-Options"], "DENY")
            self.assertNotIn(b"owner@example.co.uk", response.content)
            self.assertNotIn(b"<script", response.content.lower())

    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def test_report_passes_our_own_header_checks(self):
        response = self.client.get(self.url("web:report-html"), secure=True)
        findings = check_headers(dict(response.headers.items()),
                                 url=f"https://testserver{self.url('web:report-html')}")
        self.assertEqual([f.code for f in findings], [])

    def test_other_user_unknown_kind_and_unfinished_scan_are_404(self):
        bob = Client()
        bob.force_login(self.bob)
        self.assertEqual(bob.get(self.url("web:report-html")).status_code, 404)
        self.assertEqual(self.client.get(self.url("web:report-html", "secret")).status_code, 404)
        running = self.make_scan(status=Scan.Status.RUNNING)
        self.assertEqual(self.client.get(self.url("web:report-html", scan=running)).status_code,
                         404)
        self.assertEqual(Client().get(self.url("web:report-html")).status_code, 302)


class PdfTests(ReportTestCase):
    def test_pdf_is_made_in_the_worker_then_downloaded(self):
        with mock.patch.object(tasks.render_report_pdf, "delay") as delay:
            response, callbacks = self.prepare()
            self.assertEqual(response.status_code, 302)
            row = ReportFile.objects.get(scan=self.scan, kind="technical")
            self.assertEqual(row.status, ReportFile.Status.PENDING)
            delay.assert_not_called()          # only after commit
            for callback in callbacks:
                callback()
            delay.assert_called_once_with(row.pk)
        page = self.client.get(reverse("web:scan-detail", args=[self.scan.id]))
        self.assertContains(page, "Preparing PDF")
        self.assertContains(page, '<meta http-equiv="refresh" content="5">')
        self.assertEqual(self.client.get(self.url("web:report-pdf")).status_code, 404)

        self.assertEqual(tasks.render_report_pdf(row.pk), "ready")  # what the worker runs
        row.refresh_from_db()
        self.assertEqual(row.status, ReportFile.Status.READY)
        response = self.client.get(self.url("web:report-pdf"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF"))
        self.assertIn('attachment; filename="mercuryward-example.co.uk-technical-',
                      response["Content-Disposition"])
        self.assertContains(self.client.get(reverse("web:scan-detail", args=[self.scan.id])),
                            "Download PDF")
        self.assertEqual(tasks.render_report_pdf(row.pk), "ready")  # idempotent

    def test_failure_is_recorded_and_can_be_retried(self):
        with mock.patch.object(tasks.render_report_pdf, "delay"):
            self.prepare()
        row = ReportFile.objects.get()
        with mock.patch("reports.render_report", side_effect=RuntimeError("boom")):
            self.assertEqual(tasks.render_report_pdf(row.pk), "failed")
        row.refresh_from_db()
        self.assertEqual(row.status, ReportFile.Status.FAILED)
        self.assertContains(self.client.get(reverse("web:scan-detail", args=[self.scan.id])),
                            "Try PDF again")
        with mock.patch.object(tasks.render_report_pdf, "delay") as delay:
            _, callbacks = self.prepare()
            for callback in callbacks:
                callback()
        row.refresh_from_db()
        self.assertEqual(row.status, ReportFile.Status.PENDING)
        delay.assert_called_once()

    def test_broker_down_marks_the_pdf_failed(self):
        with mock.patch.object(tasks.render_report_pdf, "delay", side_effect=OSError("no broker")):
            _, callbacks = self.prepare()
            for callback in callbacks:
                callback()
        self.assertEqual(ReportFile.objects.get().status, ReportFile.Status.FAILED)

    def test_second_click_does_not_queue_again(self):
        with mock.patch.object(tasks.render_report_pdf, "delay") as delay:
            for _ in range(3):
                _, callbacks = self.prepare()
                for callback in callbacks:
                    callback()
        self.assertEqual(delay.call_count, 1)
        self.assertEqual(ReportFile.objects.count(), 1)

    def test_other_user_cannot_prepare_or_download(self):
        with mock.patch.object(tasks.render_report_pdf, "delay"):
            self.prepare()
        tasks.render_report_pdf(ReportFile.objects.get().pk)
        bob = Client()
        bob.force_login(self.bob)
        self.assertEqual(bob.get(self.url("web:report-pdf")).status_code, 404)
        with mock.patch.object(tasks.render_report_pdf, "delay") as delay:
            response = bob.post(self.url("web:report-pdf-prepare", "business"))
        self.assertEqual(response.status_code, 404)
        delay.assert_not_called()

    def test_prepare_needs_post_and_csrf_and_a_finished_scan(self):
        self.assertEqual(self.client.get(self.url("web:report-pdf-prepare")).status_code, 405)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.alice)
        self.assertEqual(strict.post(self.url("web:report-pdf-prepare")).status_code, 403)
        running = self.make_scan(status=Scan.Status.RUNNING)
        with mock.patch.object(tasks.render_report_pdf, "delay") as delay:
            self.client.post(self.url("web:report-pdf-prepare", scan=running))
        delay.assert_not_called()
        self.assertFalse(ReportFile.objects.exists())

    def test_rate_limit(self):
        scans = [self.make_scan(value=f"s{i}.example.co.uk") for i in range(21)]
        with mock.patch.object(tasks.render_report_pdf, "delay"):
            for scan in scans:
                self.client.post(self.url("web:report-pdf-prepare", scan=scan))
        self.assertEqual(ReportFile.objects.count(), 20)

    def test_filename_is_safe(self):
        from apps.web.views_reports import _filename

        scan = self.make_scan(value='evil".example/../x')
        name = _filename(scan, "technical", "pdf")
        self.assertRegex(name, r"^mercuryward-[a-z0-9.-]+-technical-\d{8}\.pdf$")


class PageSafetyTests(ReportTestCase):
    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def test_reports_page_is_clean(self):
        checker = NoInlineCodeTests()
        response = self.client.get(reverse("web:reports"), secure=True)
        self.assertEqual(response.status_code, 200)
        findings = check_headers(dict(response.headers.items()),
                                 url="https://testserver/reports/")
        self.assertEqual([f.code for f in findings], [])
        html = response.content.decode()
        for pattern in (checker.INLINE_SCRIPT, checker.STYLE_ATTR, checker.STYLE_TAG,
                        checker.HANDLER_ATTR, checker.EXTERNAL):
            self.assertIsNone(pattern.search(html), pattern.pattern)
