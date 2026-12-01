"""The browser-free image ("app" variant of the Dockerfile, used on Railway).

In that image ``MW_IMAGE_VARIANT=app`` and no browser is installed. The three
browser-based privacy scanners must refuse before Playwright is started, list
every check as skipped with a clear reason, and the business report must
explain it in plain words. These tests set the variable themselves, so they
run (and pass) in the full image too; in CI they also run inside the real
browser-free image.
"""

import os
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import Scan, Target
from apps.scans.tasks import run_scan
from reports import business
from scanners import browser, privacy_consent, privacy_data_leaks, privacy_trackers
from scanners.base import ScannerRunError

PUBLIC_IP = ["93.184.216.34"]


class _Target:
    kind = "url"

    def __init__(self, value):
        self.value = value


def _no_playwright(*args, **kwargs):
    raise AssertionError("Playwright must not be started in the browser-free image")


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class BrowserFreeImageTests(SimpleTestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"MW_IMAGE_VARIANT": "app"})
        patcher.start()
        self.addCleanup(patcher.stop)
        dns = mock.patch("scanners.netguard.resolve_host", return_value=PUBLIC_IP)
        dns.start()
        self.addCleanup(dns.stop)
        # Any page fetch would be a bug: the scanners must stop before loading.
        fetch = mock.patch.object(browser, "fetch_once",
                                  side_effect=AssertionError("no fetch expected"))
        fetch.start()
        self.addCleanup(fetch.stop)
        pw = mock.patch("playwright.async_api.async_playwright", side_effect=_no_playwright)
        pw.start()
        self.addCleanup(pw.stop)

    def test_flag_is_read_from_the_environment(self):
        self.assertTrue(browser.image_has_no_browser())
        with mock.patch.dict(os.environ, {"MW_IMAGE_VARIANT": "full"}):
            self.assertFalse(browser.image_has_no_browser())

    def test_capture_page_refuses_before_starting_the_browser(self):
        with self.assertRaises(browser.BrowserUnavailable) as ctx:
            browser.capture_page("https://example.com/", fetcher=mock.Mock())
        self.assertEqual(str(ctx.exception), browser.NO_BROWSER_IMAGE_REASON)

    def _assert_all_skipped(self, scanner, checks):
        with self.assertRaises(ScannerRunError) as ctx:
            scanner.run(_Target("https://example.com/"))
        skipped = ctx.exception.checks_skipped
        self.assertEqual({s["check"] for s in skipped}, set(checks))
        for item in skipped:
            self.assertIn("runs without a browser", item["reason"])
            self.assertIn("never runs without its sandbox", item["reason"])
        return skipped

    def test_privacy_trackers_skips_every_check_with_the_reason(self):
        self._assert_all_skipped(privacy_trackers.PrivacyTrackersScanner(),
                                 privacy_trackers.CHECKS)

    def test_privacy_consent_skips_every_check_with_the_reason(self):
        self._assert_all_skipped(privacy_consent.PrivacyConsentScanner(),
                                 privacy_consent.CHECKS)

    def test_privacy_data_leaks_skips_every_check_with_the_reason(self):
        self._assert_all_skipped(privacy_data_leaks.PrivacyDataLeaksScanner(),
                                 privacy_data_leaks.CHECKS)

    def test_business_report_explains_it_in_plain_words(self):
        skipped = self._assert_all_skipped(privacy_trackers.PrivacyTrackersScanner(),
                                           privacy_trackers.CHECKS)
        reasons = business.skip_reasons(skipped)
        self.assertEqual(len(reasons), 1)
        self.assertIn("does not run at the moment", reasons[0]["reason"])
        self.assertNotIn("protected mode", reasons[0]["reason"])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False, BROWSER_SCANS="local")
class BrowserFreeImageWorkerTests(TestCase):
    """Through the worker into the database, as on the hosted service."""

    def test_scan_fails_safely_and_keeps_the_coverage(self):
        user = get_user_model().objects.create_user("bf-user", password="x")
        target = Target.objects.create(kind=Target.Kind.URL, value="https://example.com/")
        scan = Scan.objects.create(target=target, scanner="privacy-trackers", user=user)
        with mock.patch.dict(os.environ, {"MW_IMAGE_VARIANT": "app"}), \
                mock.patch("scanners.netguard.resolve_host", return_value=PUBLIC_IP), \
                mock.patch("playwright.async_api.async_playwright", side_effect=_no_playwright):
            outcome = run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(scan.coverage["checks_run"], [])
        self.assertEqual({s["check"] for s in scan.coverage["checks_skipped"]},
                         set(privacy_trackers.CHECKS))
        self.assertIn("runs without a browser", scan.error)
