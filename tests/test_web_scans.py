"""W-03: starting checks, the scan list and the scan page. No network."""

from unittest import mock

import dns.resolver
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.scans import verification
from apps.scans.models import AuditLog, DomainVerification, Finding, Scan, Target
from apps.web import views_scans
from apps.web.models import Domain
from explanations.loader import plain_texts
from scanners.http_headers import check_headers
from scanners.registry import scanners

from .test_web_skeleton import NoInlineCodeTests

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"
PUBLIC_IP = "93.184.216.34"
PASSIVE = "http-headers"
ACTIVE = "tls-check"


class ScanTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(self.alice)
        self.domain = Domain.objects.create(user=self.alice, hostname=HOST)
        patches = [
            mock.patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP]),
            mock.patch("apps.web.domains.enqueue_scan"),
            mock.patch("apps.web.domains._lookup_zone_ns", return_value=(HOST, [])),
            mock.patch("apps.scans.verification._lookup_txt", side_effect=dns.resolver.NXDOMAIN()),
        ]
        _, self.enqueue, _, self.txt = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)

    def tearDown(self):
        cache.clear()

    def start(self, slug, host=HOST, client=None):
        url = reverse("web:domain-check-start", args=[host, slug])
        return (client or self.client).post(url, follow=True)

    def make_scan(self, user=None, status=Scan.Status.SUCCEEDED, coverage=None, error=""):
        target, _ = Target.objects.get_or_create(kind=Target.Kind.DOMAIN, value=HOST,
                                                 defaults={"name": HOST})
        now = timezone.now()
        return Scan.objects.create(
            target=target, scanner=PASSIVE, user=user or self.alice, status=status,
            started_at=now, finished_at=now if status in ("succeeded", "failed") else None,
            coverage=coverage or {}, error=error, requested_by="alice")

    def verify(self):
        row = verification.request_verification(self.alice, HOST)
        self.txt.side_effect = None
        self.txt.return_value = [verification.txt_record_value(row.token)]
        self.assertTrue(verification.verify(self.alice, HOST).ok)


class StartTests(ScanTestCase):
    def test_passive_check_starts_and_opens_its_page(self):
        response = self.start(PASSIVE)
        scan = Scan.objects.get(user=self.alice, scanner=PASSIVE)
        self.assertRedirects(response, reverse("web:scan-detail", args=[scan.id]))
        self.enqueue.assert_called_once()
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REQUESTED,
                                                scanner=PASSIVE).exists())

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_check_needs_verified_ownership(self):
        response = self.start(ACTIVE)
        self.assertContains(response, "requires verified ownership")
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED,
                                                scanner=ACTIVE).exists())

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    def test_active_check_refused_when_switched_off(self):
        self.verify()
        response = self.start(ACTIVE)
        self.assertContains(response, "disabled on this deployment")
        self.assertFalse(Scan.objects.exists())

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_check_starts_when_verified_and_rechecks_the_record(self):
        self.verify()
        calls = self.txt.call_count
        self.start(ACTIVE)
        self.assertTrue(Scan.objects.filter(scanner=ACTIVE, user=self.alice).exists())
        self.assertGreater(self.txt.call_count, calls)  # fresh TXT check on start

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_active_check_refused_when_record_was_removed(self):
        self.verify()
        self.txt.side_effect = dns.resolver.NXDOMAIN()
        response = self.start(ACTIVE)
        self.assertContains(response, "was revoked")
        self.assertFalse(Scan.objects.exists())

    def test_another_users_domain_is_404(self):
        bob = Client()
        bob.force_login(self.bob)
        response = bob.post(reverse("web:domain-check-start", args=[HOST, PASSIVE]))
        self.assertEqual(response.status_code, 404)
        self.assertFalse(Scan.objects.exists())

    def test_unknown_check_and_get_and_csrf(self):
        response = self.start("no-such-check")
        self.assertContains(response, "Unknown check")
        self.assertEqual(self.client.get(
            reverse("web:domain-check-start", args=[HOST, PASSIVE])).status_code, 405)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.alice)
        self.assertEqual(strict.post(
            reverse("web:domain-check-start", args=[HOST, PASSIVE])).status_code, 403)
        self.assertFalse(Scan.objects.exists())

    def test_rate_limit_and_no_duplicates(self):
        self.start(PASSIVE)
        response = self.start(PASSIVE)
        self.assertContains(response, "started recently")
        cache.clear()
        response = self.start(PASSIVE)  # still queued
        self.assertContains(response, "already running")
        self.assertEqual(Scan.objects.filter(scanner=PASSIVE).count(), 1)


class CheckListTests(ScanTestCase):
    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_options_explain_why_active_checks_cannot_run(self):
        options = {o["slug"]: o for o in views_scans.scanner_options(self.alice, HOST)}
        self.assertTrue(options[PASSIVE]["available"])
        self.assertFalse(options[ACTIVE]["available"])
        self.assertIn("verified ownership", options[ACTIVE]["reason"])
        for slug, option in options.items():
            self.assertEqual(option["is_active"], scanners.get(slug).is_active)
            self.assertIn("domain", scanners.get(slug).target_kinds)
        self.verify()
        options = {o["slug"]: o for o in views_scans.scanner_options(self.alice, HOST)}
        self.assertTrue(options[ACTIVE]["available"])

    @override_settings(ACTIVE_SCANS_ENABLED=False)
    def test_switched_off_is_explained(self):
        page = self.client.get(reverse("web:domain-detail", args=[HOST]))
        self.assertContains(page, "switched off on this server")
        self.assertContains(page, 'disabled aria-disabled="true"')


class ScanListTests(ScanTestCase):
    def test_lists_only_own_scans(self):
        own = self.make_scan()
        other = self.make_scan(user=self.bob)
        page = self.client.get(reverse("web:scans"))
        self.assertContains(page, reverse("web:scan-detail", args=[own.id]))
        self.assertNotContains(page, reverse("web:scan-detail", args=[other.id]))

    def test_empty_state(self):
        self.assertContains(self.client.get(reverse("web:scans")), "No checks yet")


class ScanPageTests(ScanTestCase):
    def page(self, scan):
        return self.client.get(reverse("web:scan-detail", args=[scan.id]))

    def test_other_users_scan_is_404(self):
        scan = self.make_scan(user=self.bob)
        self.assertEqual(self.page(scan).status_code, 404)
        anon = Client().get(reverse("web:scan-detail", args=[scan.id]))
        self.assertEqual(anon.status_code, 302)

    def test_running_scan_refreshes_and_claims_nothing(self):
        scan = self.make_scan(status=Scan.Status.RUNNING)
        page = self.page(scan)
        self.assertContains(page, '<meta http-equiv="refresh" content="5">')
        self.assertContains(page, "The check is running")
        self.assertNotContains(page, "No issues found")
        self.assertNotContains(page, "What was checked")

    def test_running_scan_updates_live(self):
        # live.js polls while the scan runs; <noscript> refresh without JavaScript.
        page = self.page(self.make_scan(status=Scan.Status.RUNNING))
        self.assertContains(page, 'data-live-every="5"')
        self.assertContains(page, '<noscript><meta http-equiv="refresh" content="5"></noscript>')
        self.assertContains(page, 'id="scan-live" data-live-region')
        self.assertContains(page, "/static/web/js/live.js")

    def test_finished_scan_stops_live_updates(self):
        page = self.page(self.make_scan(coverage={"checks_run": ["csp"], "checks_skipped": []}))
        self.assertNotContains(page, "data-live-every")
        self.assertContains(page, "The check has finished.")  # announced when it flips

    def test_pending_pdf_keeps_the_scan_page_live(self):
        from apps.web.models import ReportFile
        scan = self.make_scan(coverage={"checks_run": ["csp"], "checks_skipped": []})
        ReportFile.objects.create(scan=scan, kind="technical", fmt="pdf",
                                  status=ReportFile.Status.PENDING)
        self.assertContains(self.page(scan), 'data-live-every="5"')

    def test_scan_list_and_domain_page_are_live_only_while_checks_run(self):
        scan = self.make_scan(status=Scan.Status.QUEUED)
        domain_url = reverse("web:domain-detail", args=[HOST])
        for url in [reverse("web:scans"), domain_url]:
            self.assertContains(self.client.get(url), 'data-live-every="5"')
        Scan.objects.filter(pk=scan.pk).update(status=Scan.Status.SUCCEEDED)
        for url in [reverse("web:scans"), domain_url]:
            self.assertNotContains(self.client.get(url), "data-live-every")

    def test_live_poll_of_domain_page_skips_the_dns_lookup(self):
        self.client.post(reverse("web:domain-verify", args=[HOST]))
        url = reverse("web:domain-detail", args=[HOST])
        from apps.web import domains as dom
        with mock.patch("apps.web.domains.detect_provider",
                        wraps=dom.detect_provider) as detect:
            self.client.get(url, HTTP_X_REQUESTED_WITH="live")
            detect.assert_not_called()
            self.client.get(url)
            detect.assert_called_once()

    def test_failed_scan_says_results_are_unknown(self):
        scan = self.make_scan(status=Scan.Status.FAILED,
                              error="ScannerRunError: fetch https://alice:hunter2@x.example/ failed")
        page = self.page(scan)
        self.assertContains(page, "could not be completed")
        self.assertContains(page, "results are unknown")
        self.assertNotContains(page, "No issues found")
        self.assertNotContains(page, "hunter2")
        self.assertNotContains(page, "http-equiv")

    def test_findings_grouped_by_severity_with_both_explanations(self):
        scan = self.make_scan(coverage={"checks_run": ["csp", "hsts"], "checks_skipped": []})
        Finding.objects.create(scan=scan, severity="low", code="http-headers.hsts-missing",
                               title="HSTS missing", location=f"https://{HOST}",
                               evidence={"header": "strict-transport-security"})
        Finding.objects.create(scan=scan, severity="medium", code="http-headers.csp-missing",
                               title="CSP missing", location=f"https://{HOST}",
                               evidence={"note": "contact admin@example.co.uk"})
        html = self.page(scan).content.decode()
        self.assertLess(html.index("chip sev-medium"), html.index("chip sev-low"))
        self.assertIn(plain_texts("http-headers.csp-missing")["title"], html)  # plain
        self.assertIn("http-headers.csp-missing", html)                                   # technical
        self.assertIn("Content-Security-Policy-Report-Only", html)                         # fix text
        self.assertIn("https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", html)       # reference
        self.assertNotIn("admin@example.co.uk", html)                                      # redacted
        self.assertNotIn("No issues found", html)
        self.assertIn("not a penetration test", html)  # disclaimer
        self.assertIn("What was checked", html)
        self.assertIn("2 checks ran", html)

    def test_nothing_found_only_with_checks_that_ran(self):
        scan = self.make_scan(coverage={
            "checks_run": ["csp", "hsts"],
            "checks_skipped": [{"check": "weak-ciphers", "reason": "needs testssl.sh"}]})
        page = self.page(scan)
        self.assertContains(page, "No issues found")
        self.assertContains(page, "in the 2 checks that ran")
        self.assertContains(page, "1 check could not run")
        self.assertContains(page, "weak-ciphers")

    def test_no_checks_means_no_all_clear(self):
        scan = self.make_scan(coverage={})
        page = self.page(scan)
        self.assertNotContains(page, "No issues found")
        self.assertContains(page, "reported no results")
        self.assertContains(page, "did not report which tests it ran")

    def test_summary_is_shown(self):
        scan = self.make_scan(coverage={"checks_run": ["csp"]})
        Finding.objects.create(scan=scan, severity="high", code="http-headers.csp-missing",
                               title="CSP missing")
        page = self.page(scan)
        self.assertContains(page, "summary light-red")
        self.assertContains(page, "First steps")

    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def test_pages_are_clean_and_without_inline_code(self):
        scan = self.make_scan(coverage={"checks_run": ["csp"]})
        Finding.objects.create(scan=scan, severity="medium", code="http-headers.csp-missing",
                               title="CSP missing")
        running = self.make_scan(status=Scan.Status.RUNNING)
        checker = NoInlineCodeTests()
        for path in [reverse("web:scans"), reverse("web:scan-detail", args=[scan.id]),
                     reverse("web:scan-detail", args=[running.id]),
                     reverse("web:domain-detail", args=[HOST])]:
            response = self.client.get(path, secure=True)
            self.assertEqual(response.status_code, 200, path)
            findings = check_headers(dict(response.headers.items()),
                                     url=f"https://testserver{path}")
            self.assertEqual([f.code for f in findings], [], path)
            html = response.content.decode()
            for pattern in (checker.INLINE_SCRIPT, checker.STYLE_ATTR, checker.STYLE_TAG,
                            checker.HANDLER_ATTR, checker.EXTERNAL):
                self.assertIsNone(pattern.search(html), f"{path}: {pattern.pattern}")
