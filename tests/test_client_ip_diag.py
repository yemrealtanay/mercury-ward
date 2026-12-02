"""Staff-only deployment check page /ops/client-ip/ (DIAG_CLIENT_IP_ENABLED)."""

import logging
import secrets
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

URL = "/ops/client-ip/"


def _quiet_checks():
    """The page's live checks (Celery ping, cache) replaced by fixed answers."""
    return mock.patch.multiple("apps.core.views",
                               _workers=mock.Mock(return_value="1 answered"),
                               _maintenance_last_run=mock.Mock(return_value="2026-11-30 10:00 UTC"))


class DiagPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        # Throw-away passwords made per run (the tests log in with force_login).
        cls.staff = users.objects.create_user("diag-staff", password=secrets.token_urlsafe(16),
                                              is_staff=True)
        cls.member = users.objects.create_user("diag-member", password=secrets.token_urlsafe(16))

    def get(self, **headers):
        with _quiet_checks():
            return self.client.get(URL, REMOTE_ADDR="10.1.2.3", **headers)

    # --- off by default ------------------------------------------------------

    def test_off_by_default_even_for_staff(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.get().status_code, 404)

    @override_settings(DIAG_CLIENT_IP_ENABLED=False)
    def test_off_is_404_for_everyone(self):
        self.assertEqual(self.get().status_code, 404)
        self.client.force_login(self.member)
        self.assertEqual(self.get().status_code, 404)

    # --- on: staff only ------------------------------------------------------

    @override_settings(DIAG_CLIENT_IP_ENABLED=True)
    def test_anonymous_gets_404_not_a_login_redirect(self):
        self.assertEqual(self.get().status_code, 404)

    @override_settings(DIAG_CLIENT_IP_ENABLED=True)
    def test_non_staff_gets_404(self):
        self.client.force_login(self.member)
        self.assertEqual(self.get().status_code, 404)

    @override_settings(DIAG_CLIENT_IP_ENABLED=True, WEB_TRUSTED_PROXY_HOPS=1)
    def test_staff_sees_headers_and_the_address_used(self):
        self.client.force_login(self.staff)
        response = self.get(HTTP_X_FORWARDED_FOR="198.51.100.9, 203.0.113.7",
                            HTTP_X_REAL_IP="203.0.113.7", HTTP_X_FORWARDED_PROTO="https")
        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        self.assertIn("10.1.2.3", body)                    # REMOTE_ADDR
        self.assertIn("198.51.100.9, 203.0.113.7", body)   # X-Forwarded-For as sent
        self.assertIn("X-Real-IP", body)
        self.assertIn("<code>203.0.113.7</code>", body)    # client_ip() with one hop
        self.assertIn("1 answered", body)
        self.assertIn("Mercury Ward", body)
        self.assertIn("no-store", response["Cache-Control"])

    @override_settings(DIAG_CLIENT_IP_ENABLED=True, WEB_TRUSTED_PROXY_HOPS=0)
    def test_without_trusted_hops_the_connection_address_is_used(self):
        self.client.force_login(self.staff)
        response = self.get(HTTP_X_FORWARDED_FOR="198.51.100.9")
        self.assertContains(response, "<code>10.1.2.3</code>")
        self.assertContains(response, "(not sent)")  # X-Real-IP missing

    @override_settings(DIAG_CLIENT_IP_ENABLED=True)
    def test_only_get(self):
        self.client.force_login(self.staff)
        with _quiet_checks():
            self.assertEqual(self.client.post(URL).status_code, 405)

    @override_settings(DIAG_CLIENT_IP_ENABLED=True)
    def test_nothing_is_logged_or_stored(self):
        from apps.scans.models import AuditLog

        self.client.force_login(self.staff)
        before = AuditLog.objects.count()
        with self.assertNoLogs(level=logging.DEBUG):
            response = self.get(HTTP_X_FORWARDED_FOR="198.51.100.9", HTTP_X_REAL_IP="198.51.100.9")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(AuditLog.objects.count(), before)

    @override_settings(DIAG_CLIENT_IP_ENABLED=True)
    def test_a_failing_live_check_is_shown_not_raised(self):
        self.client.force_login(self.staff)
        with mock.patch("mercuryward.celery.app.control.ping", side_effect=OSError("down")), \
                mock.patch("apps.core.views._maintenance_last_run", return_value="never"):
            response = self.client.get(URL)
        self.assertContains(response, "error (OSError)")


class MaintenanceHeartbeatTests(TestCase):
    def test_housekeeping_records_when_it_ran(self):
        from django.core.cache import cache

        from apps.core.views import MAINTENANCE_HEARTBEAT_KEY
        from apps.scans.tasks import run_maintenance

        cache.delete(MAINTENANCE_HEARTBEAT_KEY)
        run_maintenance()
        self.assertRegex(cache.get(MAINTENANCE_HEARTBEAT_KEY) or "", r"^\d{4}-\d\d-\d\d \d\d:\d\d UTC$")

    def test_a_cache_failure_does_not_fail_housekeeping(self):
        from apps.scans.tasks import run_maintenance

        with mock.patch("django.core.cache.cache.set", side_effect=ConnectionError("redis down")):
            outcome = run_maintenance()
        self.assertIsInstance(outcome, dict)
