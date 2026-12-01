"""Where the browser scanners run (settings.BROWSER_SCANS).

* ``local``: in the worker (full image).
* ``remote``: the worker asks the browser service to run them
  (tests/test_browserd.py covers the service and its client).
* ``off``: not offered (browser-free image, Railway). They cannot be started
  from the website, the API or the worker; the quick check and the public
  check leave them out, and the domain page says why.

No network: DNS, the Celery queue and the browser service are mocked.
"""

from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.public import service as public_service
from apps.scans import tasks
from apps.scans.models import AuditLog, Finding, Scan, Target
from apps.scans.policy import (
    BROWSER_SCANS_OFF_REASON, ScanNotAllowed, assert_scan_allowed, browser_scans_available,
    scanner_available, uses_browser,
)
from apps.web import domains as dom
from apps.web.views_scans import scanner_options
from scanners.base import FindingData, ScanResult
from scanners.registry import scanners

from .test_web_domains import DomainTestCase

BROWSER_SLUGS = {"privacy-trackers", "privacy-consent", "privacy-data-leaks"}


class RegistryTests(TestCase):
    def test_only_a_literal_true_marks_a_browser_scanner(self):
        # A test double answers every attribute with a truthy mock: not a browser scanner.
        self.assertFalse(uses_browser(mock.MagicMock()))
        self.assertFalse(uses_browser(object()))
        self.assertTrue(uses_browser(scanners.get("privacy-trackers")))
        with override_settings(BROWSER_SCANS="off"):
            self.assertTrue(scanner_available(mock.MagicMock()))

    def test_exactly_the_three_browser_scanners_use_the_browser(self):
        marked = {cls.slug for cls in scanners.all() if getattr(cls, "uses_browser", False)}
        self.assertEqual(marked, BROWSER_SLUGS)
        for slug in marked:
            self.assertFalse(scanners.get(slug).is_active, slug)


class PolicyTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.co.uk")

    @override_settings(BROWSER_SCANS="off")
    def test_off_refuses_browser_scanners_only(self):
        self.assertFalse(browser_scans_available())
        for slug in BROWSER_SLUGS:
            self.assertFalse(scanner_available(scanners.get(slug)), slug)
            with self.assertRaisesMessage(ScanNotAllowed, BROWSER_SCANS_OFF_REASON):
                assert_scan_allowed(scanners.get(slug)(), self.target)
        assert_scan_allowed(scanners.get("http-headers")(), self.target)  # no exception

    def test_local_and_remote_allow_browser_scanners(self):
        for mode in ("local", "remote"):
            with self.subTest(mode=mode), override_settings(BROWSER_SCANS=mode):
                self.assertTrue(browser_scans_available())
                for slug in BROWSER_SLUGS:
                    assert_scan_allowed(scanners.get(slug)(), self.target)


class EnqueueTests(TestCase):
    def test_every_mode_uses_the_default_queue(self):
        target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.co.uk")
        for mode in ("local", "remote"):
            with self.subTest(mode=mode), override_settings(BROWSER_SCANS=mode):
                scan = Scan.objects.create(target=target, scanner="privacy-trackers")
                with mock.patch.object(tasks.run_scan, "delay") as delay, \
                        self.captureOnCommitCallbacks(execute=True):
                    tasks.enqueue_scan(scan)
                delay.assert_called_once_with(str(scan.id))


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class RunScannerTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="x" * 20)
        self.target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.co.uk")
        dns = mock.patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
        dns.start()
        self.addCleanup(dns.stop)

    def _scan(self, slug):
        return Scan.objects.create(target=self.target, scanner=slug, user=self.user)

    @override_settings(BROWSER_SCANS="remote")
    def test_remote_mode_runs_browser_scanners_on_the_service(self):
        remote_result = ScanResult(
            findings=[FindingData(severity="medium", title="Tracker before consent",
                                  evidence={"url": "https://t.example/?email=jane@example.com"})],
            checks_run=["tracker-requests"],
            checks_skipped=[{"check": "other-pages", "reason": "only the home page"}],
        )
        scan = self._scan("privacy-trackers")
        with mock.patch("apps.browserd.client.run_remote", return_value=remote_result) as remote, \
                mock.patch("scanners.privacy_trackers.PrivacyTrackersScanner.run",
                           side_effect=AssertionError("must not run locally")):
            outcome = tasks.run_scan(str(scan.id))
        remote.assert_called_once()
        self.assertEqual(remote.call_args.args[0], "privacy-trackers")
        self.assertEqual(remote.call_args.args[1].value, "example.co.uk")
        scan.refresh_from_db()
        self.assertEqual(outcome["status"], "succeeded")
        self.assertEqual(scan.coverage["checks_run"], ["tracker-requests"])
        finding = Finding.objects.get(scan=scan)
        # Redaction still happens in the worker, after the service answered.
        self.assertNotIn("jane@example.com", str(finding.evidence))

    @override_settings(BROWSER_SCANS="remote")
    def test_remote_mode_keeps_other_scanners_local(self):
        scan = self._scan("http-headers")
        with mock.patch("apps.browserd.client.run_remote",
                        side_effect=AssertionError("must not be remote")), \
                mock.patch("scanners.http_headers.HttpHeadersScanner.run",
                           return_value=ScanResult(checks_run=["referrer-policy"])) as local:
            tasks.run_scan(str(scan.id))
        local.assert_called_once()

    @override_settings(BROWSER_SCANS="local")
    def test_local_mode_runs_browser_scanners_here(self):
        scan = self._scan("privacy-consent")
        with mock.patch("apps.browserd.client.run_remote",
                        side_effect=AssertionError("must not be remote")), \
                mock.patch("scanners.privacy_consent.PrivacyConsentScanner.run",
                           return_value=ScanResult(checks_run=["first-visit"])) as local:
            tasks.run_scan(str(scan.id))
        local.assert_called_once()


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False, BROWSER_SCANS="off")
class WorkerTests(TestCase):
    def test_worker_refuses_a_queued_browser_scan_when_off(self):
        # A scan queued before the switch to "off" (or created some other way).
        user = get_user_model().objects.create_user("alice", password="x" * 20)
        target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.co.uk")
        scan = Scan.objects.create(target=target, scanner="privacy-trackers", user=user)
        with mock.patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"]), \
                mock.patch("scanners.privacy_trackers.PrivacyTrackersScanner.run",
                           side_effect=AssertionError("must not run")):
            outcome = tasks.run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("test browser", scan.error)


class WebsiteTests(DomainTestCase):
    def setUp(self):
        super().setUp()
        self.add()

    @override_settings(BROWSER_SCANS="off")
    def test_domain_page_shows_browser_checks_as_unavailable(self):
        options = {o["slug"]: o for o in scanner_options(self.alice, "example.co.uk")}
        for slug in BROWSER_SLUGS:
            self.assertFalse(options[slug]["available"], slug)
            self.assertEqual(options[slug]["reason"], BROWSER_SCANS_OFF_REASON)
        self.assertTrue(options["http-headers"]["available"])
        page = self.client.get(self.url("web:domain-detail"))
        self.assertContains(page, "does not run at the moment")
        self.assertNotContains(
            page, reverse("web:domain-check-start", args=["example.co.uk", "privacy-trackers"]))

    @override_settings(BROWSER_SCANS="local")
    def test_domain_page_offers_browser_checks_when_available(self):
        options = {o["slug"]: o for o in scanner_options(self.alice, "example.co.uk")}
        for slug in BROWSER_SLUGS:
            self.assertTrue(options[slug]["available"], slug)

    @override_settings(BROWSER_SCANS="off")
    def test_start_is_refused_when_off(self):
        url = reverse("web:domain-check-start", args=["example.co.uk", "privacy-consent"])
        response = self.client.post(url, follow=True)
        self.assertContains(response, "does not run at the moment")
        self.assertFalse(Scan.objects.exists())
        self.enqueue.assert_not_called()
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED,
                                                scanner="privacy-consent").exists())

    @override_settings(BROWSER_SCANS="off")
    def test_quick_check_leaves_browser_checks_out_when_off(self):
        self.assertFalse(BROWSER_SLUGS & set(dom.passive_domain_scanners()))
        self.client.post(self.url("web:domain-quick-check"))
        started = set(Scan.objects.values_list("scanner", flat=True))
        self.assertTrue(started)
        self.assertFalse(BROWSER_SLUGS & started)

    @override_settings(BROWSER_SCANS="remote")
    def test_quick_check_includes_browser_checks_in_remote_mode(self):
        self.assertTrue(BROWSER_SLUGS <= set(dom.passive_domain_scanners()))


class PublicCheckTests(TestCase):
    def test_public_check_leaves_browser_checks_out_when_off(self):
        with override_settings(BROWSER_SCANS="off"):
            slugs = set(public_service.passive_slugs())
            self.assertTrue(slugs)
            self.assertFalse(BROWSER_SLUGS & slugs)
        with override_settings(BROWSER_SCANS="remote"):
            self.assertTrue(BROWSER_SLUGS <= set(public_service.passive_slugs()))
