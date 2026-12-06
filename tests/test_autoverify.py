"""W-07: automatic re-checks of pending ownership verifications. No network."""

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

from apps.scans import verification
from apps.scans.models import AuditLog, DomainVerification
from apps.web import autoverify
from apps.web.models import AutoVerify, Domain
from apps.web.tasks import run_auto_verify

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"
PUBLIC_IP = "93.184.216.34"


class AutoVerifyTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", email="alice@agency.example",
                                              password=PASSWORD)
        self.domain = Domain.objects.create(user=self.alice, hostname=HOST)
        self.now = timezone.now()
        self.txt = mock.patch("apps.scans.verification._lookup_txt",
                              side_effect=dns.resolver.NXDOMAIN())
        self.lookup = self.txt.start()
        self.addCleanup(self.txt.stop)
        for p in [mock.patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP]),
                  mock.patch("apps.web.domains._lookup_zone_ns", return_value=(HOST, []))]:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        cache.clear()

    def pending(self):
        row = verification.request_verification(self.alice, HOST)
        auto = autoverify.schedule(row, now=self.now)
        return row, auto

    def record_published(self, row):
        self.lookup.side_effect = None
        self.lookup.return_value = [verification.txt_record_value(row.token)]

    def due(self, auto):
        AutoVerify.objects.filter(pk=auto.pk).update(next_check_at=self.now)


class ScheduleTests(AutoVerifyTestCase):
    def test_back_off(self):
        minutes = [autoverify.delay(i).total_seconds() / 60 for i in range(12)]
        self.assertEqual(minutes[:9], [5, 10, 15, 30, 60, 120, 240, 480, 720])
        self.assertEqual(minutes[9:], [720, 720, 720])

    def test_schedule_and_restart(self):
        row, auto = self.pending()
        self.assertEqual(auto.next_check_at, self.now + timedelta(minutes=5))
        AutoVerify.objects.filter(pk=auto.pk).update(attempts=6, outcome="expired",
                                                     finished_at=self.now)
        later = self.now + timedelta(days=1)
        auto = autoverify.schedule(row, now=later)
        self.assertEqual((auto.attempts, auto.outcome, auto.finished_at),
                         (0, AutoVerify.Outcome.PENDING, None))
        self.assertEqual(auto.started_at, later)
        self.assertEqual(AutoVerify.objects.count(), 1)

    def test_not_for_verified_rows(self):
        row = verification.request_verification(self.alice, HOST)
        DomainVerification.objects.filter(pk=row.pk).update(verified_at=self.now)
        row.refresh_from_db()
        self.assertIsNone(autoverify.schedule(row))
        self.assertIsNone(autoverify.schedule(None))


class RunTests(AutoVerifyTestCase):
    def test_not_due_yet(self):
        self.pending()
        self.assertEqual(autoverify.run_due(self.now)["checked"], 0)
        self.lookup.assert_not_called()

    def test_record_missing_waits_longer_and_is_not_audited(self):
        row, auto = self.pending()
        self.due(auto)
        AuditLog.objects.all().delete()
        self.assertEqual(autoverify.run_due(self.now)["checked"], 1)
        auto.refresh_from_db()
        self.assertEqual(auto.attempts, 1)
        self.assertEqual(auto.next_check_at, self.now + timedelta(minutes=10))
        self.assertIsNone(auto.finished_at)
        self.assertFalse(AuditLog.objects.exists())
        row.refresh_from_db()
        self.assertFalse(row.is_verified)

    def test_found_verifies_audits_and_emails_once(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        result = autoverify.run_due(self.now)
        self.assertEqual(result["verified"], 1)
        row.refresh_from_db()
        self.assertTrue(row.is_verified)
        auto.refresh_from_db()
        self.assertEqual(auto.outcome, AutoVerify.Outcome.VERIFIED)
        entry = AuditLog.objects.get(event=AuditLog.Event.DOMAIN_VERIFIED)
        self.assertEqual(entry.operator, "auto:alice")
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.recipients(), ["alice@agency.example"])
        self.assertIn(HOST, message.subject)
        self.assertNotIn(row.token, message.body)
        self.assertNotIn(row.token, message.subject)
        self.assertEqual(autoverify.run_due(self.now + timedelta(days=1))["checked"], 0)
        self.assertEqual(len(mail.outbox), 1)

    @override_settings(WEB_BASE_URL="https://mercuryward-production.up.railway.app", DEBUG=False)
    def test_no_link_to_a_shared_hosting_address(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        body = mail.outbox[0].body
        self.assertNotIn("railway.app", body)
        self.assertNotIn(f"/domains/{HOST}/", body)

    @override_settings(WEB_BASE_URL="https://app.mercuryward.co.uk/")
    def test_link_to_our_own_address(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        self.assertIn(f"https://app.mercuryward.co.uk/domains/{HOST}/", mail.outbox[0].body)

    @override_settings(WEB_BASE_URL="")
    def test_brand_is_two_words_without_link(self):
        self.assert_brand()

    @override_settings(WEB_BASE_URL="https://app.mercuryward.co.uk/")
    def test_brand_is_two_words_with_link(self):
        self.assert_brand()

    def assert_brand(self):
        # User-visible brand is "Mercury Ward"; the DNS record name and URLs
        # keep "mercuryward".
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        message = mail.outbox[0]
        self.assertIn("Mercury Ward", message.subject)
        self.assertIn("Mercury Ward", message.body)
        self.assertIn(f"_mercuryward.{HOST}", message.body)
        for text in [message.subject, message.body]:
            self.assertNotIn("Mercuryward", text)
            self.assertNotIn("MercuryWard", text)

    def test_wrong_token_is_not_verified(self):
        row, auto = self.pending()
        self.lookup.side_effect = None
        self.lookup.return_value = ["mw-verify=someone-elses-token"]
        self.due(auto)
        autoverify.run_due(self.now)
        row.refresh_from_db()
        self.assertFalse(row.is_verified)
        self.assertEqual(len(mail.outbox), 0)

    def test_internal_address_is_never_verified(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        with mock.patch("scanners.netguard.resolve_host", return_value=["10.0.0.5"]):
            autoverify.run_due(self.now)
        row.refresh_from_db()
        self.assertFalse(row.is_verified)
        self.assertFalse(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_VERIFICATION_FAILED, operator="auto:alice").exists())

    def test_verified_by_hand_meanwhile(self):
        row, auto = self.pending()
        DomainVerification.objects.filter(pk=row.pk).update(verified_at=self.now)
        self.due(auto)
        autoverify.run_due(self.now)
        auto.refresh_from_db()
        self.assertEqual(auto.outcome, AutoVerify.Outcome.VERIFIED_BY_HAND)
        self.lookup.assert_not_called()
        self.assertEqual(len(mail.outbox), 0)

    def test_stops_after_the_window(self):
        row, auto = self.pending()
        later = self.now + autoverify.WINDOW
        AutoVerify.objects.filter(pk=auto.pk).update(next_check_at=later)
        self.assertEqual(autoverify.run_due(later)["expired"], 1)
        auto.refresh_from_db()
        self.assertEqual(auto.outcome, AutoVerify.Outcome.EXPIRED)
        self.lookup.assert_not_called()

    def test_inactive_user(self):
        row, auto = self.pending()
        self.alice.is_active = False
        self.alice.save()
        self.due(auto)
        autoverify.run_due(self.now)
        auto.refresh_from_db()
        self.assertEqual(auto.outcome, AutoVerify.Outcome.STOPPED)
        self.lookup.assert_not_called()

    def test_claimed_once(self):
        row, auto = self.pending()
        self.due(auto)
        stale = AutoVerify.objects.get(pk=auto.pk)
        autoverify.run_due(self.now)
        # A second worker holding the old row cannot claim it again.
        claimed = AutoVerify.objects.filter(pk=stale.pk, finished_at__isnull=True,
                                            next_check_at=stale.next_check_at).update(attempts=99)
        self.assertEqual(claimed, 0)
        self.assertEqual(self.lookup.call_count, 1)

    def test_rotation_during_check_does_not_verify_new_token(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)

        def rotate_then_answer(name):
            verification.rotate_token(self.alice, HOST)
            return [verification.txt_record_value(row.token)]

        self.lookup.side_effect = rotate_then_answer
        autoverify.run_due(self.now)
        row.refresh_from_db()
        self.assertFalse(row.is_verified)
        self.assertEqual(len(mail.outbox), 0)

    def test_no_email_address(self):
        self.alice.email = ""
        self.alice.save()
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        row.refresh_from_db()
        self.assertTrue(row.is_verified)
        self.assertEqual(len(mail.outbox), 0)

    @override_settings(AUTO_VERIFY_EMAILS_PER_RECIPIENT=0)
    def test_email_limit(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        self.assertEqual(len(mail.outbox), 0)

    @override_settings(EMAIL_BACKEND="tests.test_web_domains.BrokenBackend")
    def test_email_error_keeps_the_verification(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        with self.assertLogs("apps.web.autoverify", "WARNING"):
            autoverify.run_due(self.now)
        row.refresh_from_db()
        self.assertTrue(row.is_verified)

    def test_task_and_beat(self):
        self.assertEqual(settings.CELERY_BEAT_SCHEDULE["auto-verify"]["task"],
                         "apps.web.tasks.run_auto_verify")
        self.assertEqual(run_auto_verify(), {"checked": 0, "verified": 0, "expired": 0})


class ManualCheckAuditTests(AutoVerifyTestCase):
    def test_manual_failures_are_still_audited(self):
        row = verification.request_verification(self.alice, HOST)
        verification.check(row)
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_VERIFICATION_FAILED, operator="alice").exists())

    def test_quiet_mode_still_audits_revocation(self):
        row = verification.request_verification(self.alice, HOST)
        DomainVerification.objects.filter(pk=row.pk).update(verified_at=self.now)
        row.refresh_from_db()
        verification.check(row, operator="auto:alice", audit_unchanged_failures=False)
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_VERIFICATION_REVOKED).exists())


class PageTests(AutoVerifyTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.alice)

    def url(self, name):
        return reverse(name, args=[HOST])

    def test_starting_schedules_and_page_says_so(self):
        response = self.client.post(self.url("web:domain-verify"), follow=True)
        self.assertEqual(AutoVerify.objects.count(), 1)
        self.assertContains(response, "We check for the record automatically until")
        self.assertContains(response, "e-mail alice@agency.example")

    def test_failed_manual_check_and_new_code_restart(self):
        self.client.post(self.url("web:domain-verify"))
        AutoVerify.objects.update(outcome="expired", finished_at=self.now, next_check_at=None)
        self.client.post(self.url("web:domain-verify-check"))
        self.assertIsNone(AutoVerify.objects.get().finished_at)
        AutoVerify.objects.update(attempts=5)
        self.client.post(self.url("web:domain-verify-rotate"))
        self.assertEqual(AutoVerify.objects.get().attempts, 0)

    def test_send_to_web_person_schedules(self):
        self.client.post(self.url("web:domain-verify"))
        AutoVerify.objects.all().delete()
        self.client.post(self.url("web:domain-verify-send"), {"email": "web@agency.example"})
        self.assertEqual(AutoVerify.objects.count(), 1)

    def test_expired_note(self):
        self.client.post(self.url("web:domain-verify"))
        AutoVerify.objects.update(outcome="expired", finished_at=self.now, next_check_at=None)
        response = self.client.get(self.url("web:domain-detail"))
        self.assertContains(response, "We stopped checking automatically")

    def test_audit_page_marks_automatic(self):
        row, auto = self.pending()
        self.record_published(row)
        self.due(auto)
        autoverify.run_due(self.now)
        self.assertContains(self.client.get(reverse("web:audit")), "automatic")
