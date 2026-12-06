"""W-06: scheduled passive checks and the summary e-mail. No network."""

from datetime import timedelta
from unittest import mock

import dns.resolver
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.public import links
from apps.scans import maintenance
from apps.scans.models import AuditLog, DomainVerification, Finding, Scan, Target
from apps.web import domains as dom
from apps.web import monitoring
from apps.web.models import Domain, Monitor, MonitorRun
from apps.web.tasks import run_monitoring
from explanations.loader import plain_texts
from scanners.registry import scanners

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"
PUBLIC_IP = "93.184.216.34"
HSTS = "http-headers.hsts-missing"
CSP = "http-headers.csp-missing"
HSTS_TITLE = plain_texts("http-headers.hsts-missing")["title"]
CSP_TITLE = plain_texts("http-headers.csp-missing")["title"]


class MonitoringTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", email="alice@agency.example",
                                              password=PASSWORD)
        self.domain = Domain.objects.create(user=self.alice, hostname=HOST)
        self.now = timezone.now()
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

    def monitor(self, frequency=Monitor.Frequency.WEEKLY, due=True):
        monitor = monitoring.set_frequency(self.domain, frequency, now=self.now)
        if due and monitor.next_run_at:
            Monitor.objects.filter(pk=monitor.pk).update(
                next_run_at=self.now - timedelta(minutes=1))
            monitor.refresh_from_db()
        return monitor

    def finish(self, run, status=Scan.Status.SUCCEEDED, findings=None):
        """Mark every scan of ``run`` finished; ``findings`` go on the http-headers scan."""
        for scan in run.scans.all():
            Scan.objects.filter(pk=scan.pk).update(status=status, finished_at=self.now)
            if scan.scanner == "http-headers" and findings:
                for code, severity, location in findings:
                    Finding.objects.create(scan=scan, code=code, severity=severity,
                                           title="raw scanner title",
                                           location=location,
                                           evidence={"header": "SECRET-EVIDENCE"})


class ScheduleTests(MonitoringTestCase):
    def test_turning_on_runs_now_and_off_clears(self):
        monitor = monitoring.set_frequency(self.domain, "weekly", now=self.now)
        self.assertEqual(monitor.next_run_at, self.now)
        monitor = monitoring.set_frequency(self.domain, "off", now=self.now)
        self.assertIsNone(monitor.next_run_at)

    def test_toggling_does_not_run_more_often(self):
        monitor = self.monitor()
        Monitor.objects.filter(pk=monitor.pk).update(last_run_at=self.now - timedelta(days=2))
        monitoring.set_frequency(self.domain, "off", now=self.now)
        monitor = monitoring.set_frequency(self.domain, "weekly", now=self.now)
        self.assertEqual(monitor.next_run_at, self.now + timedelta(days=5))
        monitor = monitoring.set_frequency(self.domain, "monthly", now=self.now)
        self.assertEqual(monitor.next_run_at, self.now + timedelta(days=28))

    def test_unknown_frequency(self):
        with self.assertRaises(ValueError):
            monitoring.set_frequency(self.domain, "hourly")

    def test_next_date_keeps_the_rhythm(self):
        monitor = self.monitor()
        planned = monitor.next_run_at
        self.assertEqual(monitoring.next_after(monitor, self.now), planned + timedelta(days=7))
        monitor.next_run_at = self.now - timedelta(days=30)  # long outage
        self.assertEqual(monitoring.next_after(monitor, self.now), self.now + timedelta(days=7))


class StartTests(MonitoringTestCase):
    def test_due_monitor_starts_every_passive_check(self):
        monitor = self.monitor()
        self.assertEqual(monitoring.start_due(self.now), 1)
        run = MonitorRun.objects.get()
        slugs = sorted(run.scans.values_list("scanner", flat=True))
        self.assertEqual(slugs, dom.passive_domain_scanners())
        self.assertEqual(run.status, MonitorRun.Status.RUNNING)
        self.assertTrue(all(s.user_id == self.alice.pk for s in run.scans.all()))
        monitor.refresh_from_db()
        self.assertEqual(monitor.last_run_at, self.now)
        self.assertGreater(monitor.next_run_at, self.now + timedelta(days=6))
        requested = AuditLog.objects.filter(event=AuditLog.Event.SCAN_REQUESTED)
        self.assertEqual(requested.count(), len(slugs))
        self.assertEqual(set(requested.values_list("operator", flat=True)), {"monitor:alice"})

    def test_runs_only_once(self):
        self.monitor()
        monitoring.start_due(self.now)
        self.assertEqual(monitoring.start_due(self.now), 0)
        self.assertEqual(MonitorRun.objects.count(), 1)

    def test_not_due_and_off_are_left_alone(self):
        self.monitor(due=False)
        Monitor.objects.update(next_run_at=self.now + timedelta(hours=1))
        self.assertEqual(monitoring.start_due(self.now), 0)
        self.monitor(Monitor.Frequency.OFF)
        self.assertEqual(monitoring.start_due(self.now + timedelta(days=60)), 0)
        self.assertFalse(Scan.objects.exists())

    def test_never_active_even_when_verified(self):
        DomainVerification.objects.create(user=self.alice, hostname=HOST, token="t" * 32,
                                          verified_at=self.now)
        self.monitor()
        monitoring.start_due(self.now)
        active = {cls.slug for cls in scanners.all() if getattr(cls, "is_active", False)}
        self.assertTrue(active)
        self.assertFalse(Scan.objects.filter(scanner__in=active).exists())
        self.assertFalse(set(monitoring.due_scanners()) & active)

    def test_active_scanner_is_refused_even_if_listed_as_passive(self):
        active = next(cls.slug for cls in scanners.all() if getattr(cls, "is_active", False))
        with mock.patch.object(dom, "passive_domain_scanners",
                               return_value=[active, "http-headers"]):
            self.assertEqual(monitoring.due_scanners(), ["http-headers"])

    @override_settings(SCAN_LIMIT_PER_TARGET=3)
    def test_limits_postpone_the_run(self):
        monitor = self.monitor()
        self.assertEqual(monitoring.start_due(self.now), 0)
        monitor.refresh_from_db()
        self.assertEqual(monitor.next_run_at, self.now + monitoring.RETRY_AFTER)
        self.assertIsNone(monitor.last_run_at)
        self.assertFalse(Scan.objects.exists())
        self.assertFalse(MonitorRun.objects.exists())

    def test_ip_limit_does_not_apply(self):
        with override_settings(SCAN_LIMIT_PER_IP=0):
            self.monitor()
            self.assertEqual(monitoring.start_due(self.now), 1)

    def test_inactive_user_is_skipped(self):
        self.alice.is_active = False
        self.alice.save()
        monitor = self.monitor()
        self.assertEqual(monitoring.start_due(self.now), 0)
        monitor.refresh_from_db()
        self.assertGreater(monitor.next_run_at, self.now)
        self.assertFalse(Scan.objects.exists())

    def test_checks_already_running(self):
        for slug in dom.passive_domain_scanners():
            dom.start_scan(self.alice, HOST, slug)
        self.monitor()
        monitoring.start_due(self.now)
        run = MonitorRun.objects.get()
        self.assertEqual(run.status, MonitorRun.Status.NOT_SENT)
        self.assertIn("already running", run.note)


class SummaryTests(MonitoringTestCase):
    def start_run(self):
        self.monitor()
        monitoring.start_due(self.now)
        return MonitorRun.objects.get(status=MonitorRun.Status.RUNNING)

    def test_waits_for_the_checks(self):
        self.start_run()
        self.assertEqual(monitoring.finish_runs(self.now), 0)
        self.assertEqual(len(mail.outbox), 0)

    def test_first_summary(self):
        run = self.start_run()
        self.finish(run, findings=[(HSTS, "medium", "https://example.co.uk/secret-path")])
        self.assertEqual(monitoring.finish_runs(self.now), 1)
        run.refresh_from_db()
        self.assertEqual(run.status, MonitorRun.Status.SENT)
        self.assertEqual(run.light, "amber")
        message = mail.outbox[0]
        self.assertEqual(message.recipients(), ["alice@agency.example"])
        self.assertIn(HOST, message.subject)
        self.assertIn("Some things need attention", message.subject)
        self.assertIn("weekly", message.body)
        self.assertIn("Items found: 1", message.body)
        self.assertIn("first check we can compare against", message.body)
        self.assert_no_scanner_text(message.body)

    def test_changes_since_last(self):
        run = self.start_run()
        self.finish(run, findings=[(HSTS, "medium", "/a"), (CSP, "medium", "/a")])
        monitoring.finish_runs(self.now)
        later = self.now + timedelta(days=7, minutes=1)
        self.now = later
        monitoring.start_due(later)
        second = MonitorRun.objects.get(status=MonitorRun.Status.RUNNING)
        Scan.objects.filter(monitor_runs=second).update(created_at=later)
        self.finish(second, findings=[(CSP, "medium", "/a"), (CSP, "medium", "/b")])
        monitoring.finish_runs(later)
        body = mail.outbox[-1].body
        self.assertIn("Since the previous check:", body)
        self.assertIn(f"New:\n  - {CSP_TITLE}", body)
        self.assertIn(f"Resolved:\n  - {HSTS_TITLE}", body)
        self.assert_no_scanner_text(body)

    def test_failed_checks_are_named_not_hidden(self):
        run = self.start_run()
        self.finish(run, status=Scan.Status.FAILED)
        monitoring.finish_runs(self.now)
        body = mail.outbox[0].body
        self.assertIn("None of the checks could finish", body)
        self.assertIn("could not run", body)
        self.assertIn("Checks could not run", mail.outbox[0].subject)
        self.assertNotIn("No serious problems", body)

    def test_timeout_sends_anyway(self):
        run = self.start_run()
        later = self.now + timedelta(minutes=181)
        self.assertEqual(monitoring.finish_runs(later), 1)
        run.refresh_from_db()
        self.assertEqual(run.status, MonitorRun.Status.SENT)

    def test_no_email_address(self):
        self.alice.email = ""
        self.alice.save()
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        run.refresh_from_db()
        self.assertEqual(run.status, MonitorRun.Status.NOT_SENT)
        self.assertIn("no e-mail address", run.note)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(monitoring.finish_runs(self.now), 0)  # not picked up again

    @override_settings(MONITOR_EMAILS_PER_RECIPIENT=0)
    def test_recipient_limit(self):
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        run.refresh_from_db()
        self.assertEqual(run.status, MonitorRun.Status.NOT_SENT)
        self.assertIn("daily limit", run.note)
        self.assertEqual(len(mail.outbox), 0)

    @override_settings(EMAIL_BACKEND="tests.test_web_domains.BrokenBackend")
    def test_sending_error_is_a_plain_note(self):
        run = self.start_run()
        self.finish(run)
        with self.assertLogs("apps.web.monitoring", "WARNING"):
            monitoring.finish_runs(self.now)
        run.refresh_from_db()
        self.assertEqual(run.note, "The summary e-mail could not be sent.")

    @override_settings(WEB_BASE_URL="https://app.mercuryward.co.uk/")
    def test_link(self):
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        self.assertIn(f"https://app.mercuryward.co.uk/domains/{HOST}/", mail.outbox[0].body)

    @override_settings(WEB_BASE_URL="https://mercuryward-production.up.railway.app",
                       DEBUG=False)
    def test_no_link_to_a_shared_hosting_address(self):
        # Same rule as PUBLIC_SITE_URL (apps/public/links.py).
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        body = mail.outbox[0].body
        self.assertNotIn("railway.app", body)
        self.assertNotIn(f"/domains/{HOST}/", body)

    @override_settings(WEB_BASE_URL="")
    def test_brand_is_two_words_without_link(self):
        self.assert_brand()

    @override_settings(WEB_BASE_URL="https://app.mercuryward.co.uk/")
    def test_brand_is_two_words_with_link(self):
        self.assert_brand()

    def assert_brand(self):
        # User-visible brand is "Mercury Ward"; only URLs keep "mercuryward".
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        message = mail.outbox[0]
        self.assertIn("Mercury Ward", message.subject)
        self.assertIn("Mercury Ward", message.body)
        for text in [message.subject, message.body]:
            self.assertNotIn("Mercuryward", text)
            self.assertNotIn("MercuryWard", text)

    def test_sent_once(self):
        run = self.start_run()
        self.finish(run)
        monitoring.finish_runs(self.now)
        monitoring.finish_runs(self.now)
        self.assertEqual(len(mail.outbox), 1)

    def assert_no_scanner_text(self, body):
        for secret in ["secret-path", "SECRET-EVIDENCE", "raw scanner title", "/a", "/b"]:
            self.assertNotIn(secret, body)


class EntryPointTests(MonitoringTestCase):
    def test_beat_schedule(self):
        entry = settings.CELERY_BEAT_SCHEDULE["monitoring"]
        self.assertEqual(entry["task"], "apps.web.tasks.run_monitoring")

    def test_task_finishes_then_starts(self):
        self.monitor()
        self.assertEqual(run_monitoring(), {"finished": 0, "started": 1})

    def test_retention_deletes_old_runs(self):
        monitor = self.monitor()
        MonitorRun.objects.create(monitor=monitor, started_at=self.now - timedelta(days=91),
                                  status=MonitorRun.Status.SENT)
        recent = MonitorRun.objects.create(monitor=monitor, started_at=self.now,
                                           status=MonitorRun.Status.SENT)
        maintenance.run(self.now)
        self.assertEqual(list(MonitorRun.objects.all()), [recent])

    def test_removing_the_domain_stops_monitoring(self):
        self.monitor()
        self.domain.delete()
        self.assertFalse(Monitor.objects.exists())
        self.assertEqual(monitoring.start_due(self.now), 0)


class PageTests(MonitoringTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.alice)

    def post(self, frequency, hostname=HOST):
        return self.client.post(reverse("web:domain-monitor", args=[hostname]),
                                {"frequency": frequency}, follow=True)

    def test_switch_on_and_off(self):
        response = self.post("weekly")
        self.assertContains(response, "Monitoring of example.co.uk is on (every week)")
        self.assertContains(response, "Summaries go to alice@agency.example")
        self.assertEqual(Monitor.objects.get().frequency, "weekly")
        response = self.post("off")
        self.assertContains(response, "Monitoring of example.co.uk is off")

    def test_bad_value(self):
        response = self.post("hourly")
        self.assertContains(response, "Please choose how often")
        self.assertFalse(Monitor.objects.exists())

    def test_post_only_and_own_domain_only(self):
        self.assertEqual(self.client.get(reverse("web:domain-monitor", args=[HOST])).status_code,
                         405)
        bob = get_user_model().objects.create_user("bob", password=PASSWORD)
        Domain.objects.create(user=bob, hostname="bob.example")
        self.assertEqual(self.post("weekly", "bob.example").status_code, 404)
        self.assertFalse(Monitor.objects.exists())

    def test_runs_are_listed(self):
        monitor = self.monitor()
        MonitorRun.objects.create(monitor=monitor, status=MonitorRun.Status.SENT, light="red",
                                  finished_at=self.now)
        response = self.client.get(reverse("web:domain-detail", args=[HOST]))
        self.assertContains(response, "Action needed now")
        self.assertContains(response, "Summary e-mailed")

    def test_audit_page_marks_scheduled_entries(self):
        self.monitor()
        monitoring.start_due(self.now)
        response = self.client.get(reverse("web:audit"))
        self.assertContains(response, "scheduled")


class WebLinkTests(TestCase):
    """links.web_link: WEB_BASE_URL under the PUBLIC_SITE_URL rule."""

    def test_own_https_address(self):
        for value in ["https://app.mercuryward.co.uk", "https://app.mercuryward.co.uk/",
                      " https://App.Mercuryward.co.uk "]:
            with self.subTest(value=value), override_settings(WEB_BASE_URL=value):
                self.assertEqual(links.web_link("/domains/x/"),
                                 "https://app.mercuryward.co.uk/domains/x/")

    @override_settings(DEBUG=False)
    def test_refused_addresses_give_no_link(self):
        for value in ["", "https://mercuryward-production.up.railway.app",
                      "https://x.railway.app", "https://x.railway.internal",
                      "http://app.mercuryward.co.uk", "https://user@app.mercuryward.co.uk",
                      "https://app.mercuryward.co.uk/x", "https://app.mercuryward.co.uk/?a=1",
                      "app.mercuryward.co.uk", "javascript:alert(1)"]:
            with self.subTest(value=value), override_settings(WEB_BASE_URL=value):
                self.assertEqual(links.web_link("/domains/x/"), "")

    @override_settings(DEBUG=True, WEB_BASE_URL="http://localhost:8000")
    def test_plain_http_only_in_debug(self):
        self.assertEqual(links.web_link("/domains/x/"), "http://localhost:8000/domains/x/")
