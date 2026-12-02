"""W-08: website checks (one result for the scans of a quick check). No network."""

from datetime import timedelta
from unittest import mock

import dns.resolver
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.scans import maintenance
from apps.scans.models import Finding, Scan, Target
from apps.web import checks, monitoring, tasks
from apps.web.models import CheckReportFile, Domain, Monitor, WebsiteCheck
from apps.web.views_reports import REPORT_CSP
from explanations.loader import plain_texts

from .test_web_skeleton import NoInlineCodeTests

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"
PUBLIC_IP = "93.184.216.34"
HSTS_TITLE = plain_texts("http-headers.hsts-missing")["title"]


class CheckTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", email="alice@agency.example",
                                              password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(self.alice)
        self.domain = Domain.objects.create(user=self.alice, hostname=HOST)
        self.target, _ = Target.objects.get_or_create(kind=Target.Kind.DOMAIN, value=HOST,
                                                      defaults={"name": HOST})
        patches = [
            mock.patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP]),
            mock.patch("apps.web.domains.enqueue_scan"),
            mock.patch("apps.web.domains._lookup_zone_ns", return_value=(HOST, [])),
            mock.patch("apps.scans.verification._lookup_txt",
                       side_effect=dns.resolver.NXDOMAIN()),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        cache.clear()

    def make_check(self, statuses=("succeeded", "succeeded"), user=None):
        user = user or self.alice
        now = timezone.now()
        scans = []
        for i, status in enumerate(statuses):
            done = status in ("succeeded", "failed")
            scans.append(Scan.objects.create(
                target=self.target, scanner=["http-headers", "tls-cert", "email-security"][i],
                user=user, status=status, started_at=now, finished_at=now if done else None,
                coverage={"checks_run": ["a", "b"], "checks_skipped": []} if status == "succeeded"
                else {}, requested_by=user.get_username()))
        return checks.create(user, HOST, scans)

    def add_finding(self, check, severity="medium", code="http-headers.hsts-missing"):
        scan = check.scans.get(scanner="http-headers")
        return Finding.objects.create(scan=scan, severity=severity, code=code,
                                      title="raw scanner title",
                                      location="https://example.co.uk/secret-path",
                                      evidence={"header": "SECRET-EVIDENCE"})

    def page(self, check):
        return self.client.get(reverse("web:check-detail", args=[check.id]))


class ResultPageTests(CheckTestCase):
    def test_only_the_owner_sees_a_check(self):
        check = self.make_check(user=self.bob)
        self.assertEqual(self.page(check).status_code, 404)
        anon = Client().get(reverse("web:check-detail", args=[check.id]))
        self.assertEqual(anon.status_code, 302)
        for name in ["web:check-report-html", "web:check-report-pdf"]:
            url = reverse(name, args=[check.id, "business"])
            self.assertEqual(self.client.get(url).status_code, 404, name)
        url = reverse("web:check-report-pdf-prepare", args=[check.id, "business"])
        self.assertEqual(self.client.post(url).status_code, 404)

    def test_running_check_shows_progress_and_updates_live(self):
        check = self.make_check(statuses=("succeeded", "running", "queued"))
        page = self.page(check)
        self.assertContains(page, "Checking your website")
        self.assertContains(page, "1 of 3 checks done")
        self.assertContains(page, '<progress class="progress" max="3" value="1">')
        self.assertContains(page, 'data-live-every="5"')
        self.assertContains(page, 'id="check-live" data-live-region')
        self.assertNotContains(page, "Your reports")
        self.assertNotContains(page, "No serious problems")

    def test_finished_check_gives_a_plain_result(self):
        check = self.make_check()
        self.add_finding(check)
        page = self.page(check)
        self.assertNotContains(page, "data-live-every")
        self.assertContains(page, "Some things need attention")
        self.assertContains(page, "What to do first")
        self.assertContains(page, HSTS_TITLE)
        self.assertContains(page, "Who fixes it")
        self.assertContains(page, "Report for you")
        self.assertContains(page, "Report for your web developer")
        self.assertContains(page, reverse("web:check-report-html", args=[check.id, "business"]))
        # Library texts only: nothing the scanner wrote reaches the plain page.
        for raw in ["raw scanner title", "secret-path", "SECRET-EVIDENCE",
                    "http-headers.hsts-missing"]:
            self.assertNotContains(page, raw)

    def test_same_finding_twice_is_one_row_with_a_count(self):
        check = self.make_check()
        self.add_finding(check)
        self.add_finding(check)
        page = self.page(check)
        self.assertContains(page, "found 2 times")

    def test_nothing_found_is_green_with_the_caveat(self):
        page = self.page(self.make_check())
        self.assertContains(page, "No serious problems found")
        self.assertContains(page, "does not mean your website is completely secure")

    def test_failed_checks_are_named_not_hidden(self):
        check = self.make_check(statuses=("succeeded", "failed"))
        page = self.page(check)
        self.assertContains(page, "1 of the 2 checks could not finish")
        self.assertContains(page, "nothing they would have looked at is reported as safe")

    def test_all_failed_says_nothing_about_the_website(self):
        check = self.make_check(statuses=("failed", "failed"))
        page = self.page(check)
        self.assertContains(page, "We could not check your website this time")
        self.assertNotContains(page, "No serious problems")
        self.assertNotContains(page, "Your reports")
        url = reverse("web:check-report-html", args=[check.id, "business"])
        self.assertEqual(self.client.get(url).status_code, 404)


class QuickCheckFlowTests(CheckTestCase):
    def test_check_now_groups_the_scans_and_opens_the_result(self):
        response = self.client.post(reverse("web:domain-quick-check", args=[HOST]))
        check = WebsiteCheck.objects.get()
        self.assertRedirects(response, reverse("web:check-detail", args=[check.id]))
        self.assertEqual(check.hostname, HOST)
        self.assertEqual(check.scans.count(), Scan.objects.filter(user=self.alice).count())

    def test_second_press_while_running_goes_to_the_running_check(self):
        self.client.post(reverse("web:domain-quick-check", args=[HOST]))
        check = WebsiteCheck.objects.get()
        cache.clear()  # rate limit gone, scans still queued
        response = self.client.post(reverse("web:domain-quick-check", args=[HOST]))
        self.assertRedirects(response, reverse("web:check-detail", args=[check.id]))
        self.assertEqual(WebsiteCheck.objects.count(), 1)

    def test_monitoring_run_is_a_scheduled_check(self):
        monitoring.set_frequency(self.domain, Monitor.Frequency.WEEKLY)
        Monitor.objects.update(next_run_at=timezone.now() - timedelta(minutes=1))
        self.assertEqual(monitoring.start_due(), 1)
        check = WebsiteCheck.objects.get()
        self.assertEqual(check.source, WebsiteCheck.Source.SCHEDULED)
        self.assertEqual(set(check.scans.all()),
                         set(monitoring.MonitorRun.objects.get().scans.all()))
        self.assertContains(self.page(check), "Automatic check")


class ListTests(CheckTestCase):
    def test_websites_page_shows_the_latest_result(self):
        page = self.client.get(reverse("web:domains"))
        self.assertContains(page, "Not checked yet")
        check = self.make_check(statuses=("succeeded", "running"))
        page = self.client.get(reverse("web:domains"))
        self.assertContains(page, "Checking now… 1 of 2 done.")
        self.assertContains(page, 'data-live-every="5"')
        check.scans.update(status=Scan.Status.SUCCEEDED, finished_at=timezone.now())
        page = self.client.get(reverse("web:domains"))
        self.assertContains(page, "No serious problems found")
        self.assertContains(page, reverse("web:check-detail", args=[check.id]))
        self.assertNotContains(page, "data-live-every")

    def test_results_and_reports_list_only_own_checks(self):
        own = self.make_check()
        running = self.make_check(statuses=("running",))
        other = self.make_check(user=self.bob)
        results = self.client.get(reverse("web:checks"))
        self.assertContains(results, str(own.id))
        self.assertContains(results, str(running.id))
        self.assertNotContains(results, str(other.id))
        reports = self.client.get(reverse("web:reports"))
        self.assertContains(reports, reverse("web:check-report-html", args=[own.id, "business"]))
        self.assertNotContains(reports, str(running.id))  # nothing to report yet
        self.assertNotContains(reports, str(other.id))

    def test_empty_states(self):
        self.assertContains(self.client.get(reverse("web:checks")), "No results yet")
        self.assertContains(self.client.get(reverse("web:reports")), "No reports yet")


class NoInlineCodeOnCheckPagesTests(CheckTestCase):
    def test_check_pages_have_no_inline_code(self):
        check = self.make_check()
        self.add_finding(check)
        rules = NoInlineCodeTests
        for url in [reverse("web:check-detail", args=[check.id]), reverse("web:checks"),
                    reverse("web:reports"), reverse("web:domains"),
                    reverse("web:domain-detail", args=[HOST])]:
            html = self.client.get(url).content.decode()
            for pattern in [rules.INLINE_SCRIPT, rules.STYLE_ATTR, rules.STYLE_TAG,
                            rules.HANDLER_ATTR, rules.EXTERNAL]:
                self.assertIsNone(pattern.search(html), url)


class ReportTests(CheckTestCase):
    def setUp(self):
        super().setUp()
        self.check = self.make_check()
        self.add_finding(self.check)

    def url(self, name, kind="technical"):
        return reverse(name, args=[self.check.id, kind])

    def prepare(self, kind="technical"):
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = self.client.post(self.url("web:check-report-pdf-prepare", kind),
                                        {"back": "result"})
        return response, callbacks

    def test_combined_html_reports_with_the_strict_policy(self):
        for kind in ("technical", "business"):
            response = self.client.get(self.url("web:check-report-html", kind))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Security-Policy"], REPORT_CSP)
            self.assertIn("mercury-ward-example.co.uk-", response["Content-Disposition"])
            self.assertNotIn(b"<script", response.content.lower())
        self.assertEqual(self.client.get(self.url("web:check-report-html", "other")).status_code,
                         404)

    def test_pdf_is_made_in_the_worker_then_downloaded(self):
        with mock.patch.object(tasks.render_check_pdf, "delay") as delay:
            response, callbacks = self.prepare()
            self.assertRedirects(response, reverse("web:check-detail", args=[self.check.id]),
                                 fetch_redirect_response=False)
            row = CheckReportFile.objects.get(website_check=self.check, kind="technical")
            delay.assert_not_called()  # only after commit
            for callback in callbacks:
                callback()
            delay.assert_called_once_with(row.pk)
        page = self.page(self.check)
        self.assertContains(page, "Preparing PDF")
        self.assertContains(page, 'data-live-every="5"')  # until the PDF is ready
        self.assertEqual(self.client.get(self.url("web:check-report-pdf")).status_code, 404)

        self.assertEqual(tasks.render_check_pdf(row.pk), "ready")
        response = self.client.get(self.url("web:check-report-pdf"))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.content.startswith(b"%PDF"))
        self.assertIn('attachment; filename="mercury-ward-example.co.uk-for-developer-',
                      response["Content-Disposition"])
        page = self.page(self.check)
        self.assertContains(page, "Download PDF")
        self.assertNotContains(page, "data-live-every")
        self.assertEqual(tasks.render_check_pdf(row.pk), "ready")  # idempotent

    def test_failure_can_be_retried_and_clicks_do_not_queue_twice(self):
        with mock.patch.object(tasks.render_check_pdf, "delay") as delay:
            for _ in range(3):
                _, callbacks = self.prepare()
                for callback in callbacks:
                    callback()
        self.assertEqual(delay.call_count, 1)
        row = CheckReportFile.objects.get()
        with mock.patch("reports.render_combined_report", side_effect=RuntimeError("boom")):
            self.assertEqual(tasks.render_check_pdf(row.pk), "failed")
        self.assertContains(self.page(self.check), "Try the PDF again")
        with mock.patch.object(tasks.render_check_pdf, "delay") as delay:
            _, callbacks = self.prepare()
            for callback in callbacks:
                callback()
        row.refresh_from_db()
        self.assertEqual(row.status, CheckReportFile.Status.PENDING)
        delay.assert_called_once()

    def test_back_parameter_only_picks_our_own_pages(self):
        with mock.patch.object(tasks.render_check_pdf, "delay"):
            response = self.client.post(self.url("web:check-report-pdf-prepare"),
                                        {"back": "https://evil.example/"})
        self.assertEqual(response["Location"],
                         reverse("web:check-detail", args=[self.check.id]))


class MaintenanceTests(CheckTestCase):
    @override_settings(SCAN_RETENTION_DAYS=90, REPORT_STUCK_MINUTES=30)
    def test_old_checks_and_stuck_pdfs(self):
        old = self.make_check()
        new = self.make_check()
        WebsiteCheck.objects.filter(pk=old.pk).update(
            started_at=timezone.now() - timedelta(days=91))
        stuck = CheckReportFile.objects.create(website_check=new, kind="business")
        CheckReportFile.objects.filter(pk=stuck.pk).update(
            requested_at=timezone.now() - timedelta(minutes=31))
        maintenance.run()
        self.assertFalse(WebsiteCheck.objects.filter(pk=old.pk).exists())
        self.assertTrue(WebsiteCheck.objects.filter(pk=new.pk).exists())
        stuck.refresh_from_db()
        self.assertEqual(stuck.status, CheckReportFile.Status.FAILED)
