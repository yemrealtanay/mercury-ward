"""privacy-trackers scanner (S4-01): analysis, severities, coverage (no network).

The analysis works on a ``browser.PageCapture``, so these tests need no
browser. Browser behaviour itself is tested in ``tests/test_browser.py``.
"""

import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import Scan, Target
from apps.scans.tasks import run_scan
from scanners import browser, privacy_trackers
from scanners.base import ScannerRunError
from scanners.browser import CapturedCookie, CapturedRequest, PageCapture
from scanners.privacy_trackers import PrivacyTrackersScanner, analyse, is_third_party, site_key
from scanners.tracker_data import load_tracker_data

SITE = "www.shop.example.co.uk"


def req(url, *, outcome="fetched", reason="", rtype="script", frame="main"):
    return CapturedRequest(url=url, method="GET", resource_type=rtype,
                           host=browser.url_host(url), frame=frame, outcome=outcome,
                           reason=reason, status=200 if outcome == "fetched" else None)


def cookie(name, domain=SITE, *, session=False, days=365, set_by="script"):
    return CapturedCookie(name=name, domain=domain, path="/", session=session,
                          expires_days=None if session else days, http_only=False,
                          secure=True, same_site="Lax", set_by=set_by)


def capture(requests=(), cookies=(), **kwargs):
    data = dict(requested_url=f"https://{SITE}/", final_url=f"https://{SITE}/",
                status_code=200, network_idle=True)
    data.update(kwargs)
    cap = PageCapture(**data)
    cap.requests = [req(f"https://{SITE}/", rtype="document")] + list(requests)
    cap.cookies = list(cookies)
    return cap


def full_capture():
    return capture(
        requests=[
            req("https://www.googletagmanager.com/gtm.js?id"),
            req("https://www.google-analytics.com/g/collect?v&tid"),
            req("https://connect.facebook.net/en_US/fbevents.js"),
            req("https://www.facebook.com/tr?id&ev", rtype="image"),
            req("https://www.clarity.ms/tag/abc"),
            req("https://www.youtube.com/embed/xyz", rtype="document", frame="sub"),
            req("https://cdn.unknown-cdn.example/lib.js"),
        ],
        cookies=[
            cookie("_ga"), cookie("_ga_ABC123"), cookie("_fbp"), cookie("_clck"),
            cookie("sessionid", session=True, set_by="http-header"),
            cookie("YSC", ".youtube.com", session=True, set_by="http-header"),
            cookie("uid", "ads.mystery.example"), cookie("visitor", "ads.mystery.example"),
            cookie("t", "tracker.other.example"),
        ])


class SiteKeyTests(SimpleTestCase):
    def test_site_key(self):
        cases = {"www.example.com": "example.com", "a.b.example.com": "example.com",
                 "www.shop.example.co.uk": "example.co.uk", "example.co.uk": "example.co.uk",
                 ".example.com": "example.com", "privacy-lab": "privacy-lab",
                 "93.184.216.34": "93.184.216.34", "EXAMPLE.COM.": "example.com"}
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(site_key(host), expected)

    def test_third_party(self):
        self.assertFalse(is_third_party("cdn.example.co.uk", SITE))
        self.assertFalse(is_third_party(".example.co.uk", SITE))
        self.assertTrue(is_third_party("other.co.uk", SITE))
        self.assertTrue(is_third_party("google-analytics.com", SITE))


class AnalyseTests(SimpleTestCase):
    def setUp(self):
        self.catalogue = load_tracker_data()

    def run_analyse(self, cap):
        return analyse(cap, self.catalogue, site_host=SITE)

    def test_categories_and_severities(self):
        outcome = self.run_analyse(full_capture())
        by_vendor = {f.evidence.get("vendor"): f for f in outcome["findings"]}
        expected = {
            "Meta Pixel": ("privacy-trackers.advertising-before-consent", "high"),
            "Microsoft Clarity": ("privacy-trackers.session-replay-before-consent", "high"),
            "YouTube embeds": ("privacy-trackers.social-before-consent", "medium"),
            "Google Analytics": ("privacy-trackers.analytics-before-consent", "low"),
            "Google Tag Manager": ("privacy-trackers.tag-manager-loaded", "info"),
        }
        for vendor, (code, severity) in expected.items():
            with self.subTest(vendor=vendor):
                self.assertEqual((by_vendor[vendor].code, by_vendor[vendor].severity),
                                 (code, severity))
        unknown = [f for f in outcome["findings"]
                   if f.code == "privacy-trackers.unknown-third-party-cookies"]
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].severity, "low")
        self.assertEqual(unknown[0].evidence["cookie_count"], 3)
        self.assertEqual(unknown[0].evidence["domains"],
                         ["ads.mystery.example", "tracker.other.example"])
        # Most severe first.
        severities = [f.severity for f in outcome["findings"]]
        self.assertEqual(severities[:2], ["high", "high"])

    def test_chat_widget_and_map_are_embedded_services(self):
        cap = capture(requests=[req("https://widget.intercom.io/widget/abc"),
                                req("https://www.google.com/maps/embed/v1/place?q",
                                    rtype="document", frame="sub")],
                      cookies=[cookie("intercom-id-abc"), cookie("TawkConnectionTime"),
                               cookie("__cf_bm", ".vimeo.com"), cookie("twk_idm_key")])
        outcome = self.run_analyse(cap)
        found = {f.evidence["vendor"]: (f.code, f.severity) for f in outcome["findings"]
                 if "vendor" in f.evidence}
        code = "privacy-trackers.embedded-service-before-consent"
        self.assertEqual(found, {"Intercom Messenger": (code, "low"),
                                 "Google Maps embeds": (code, "low")})
        self.assertIn("embedded service", outcome["findings"][0].title)

    def test_strictly_necessary_cookies_are_not_unknown_trackers(self):
        # Bot protection and load balancing cookies on a third-party domain
        # (an embedded service behind Cloudflare or an AWS load balancer), and
        # the site's own CSRF and session cookies.
        cap = capture(cookies=[
            cookie("__cf_bm", ".cdn.partner.example"), cookie("cf_clearance", ".partner.example"),
            cookie("_cfuvid", ".partner.example"), cookie("__cflb", ".partner.example"),
            cookie("AWSALB", "lb.partner.example"), cookie("AWSALBCORS", "lb.partner.example"),
            cookie("ARRAffinity", "app.partner.example"),
            cookie("csrftoken"), cookie("sessionid", session=True), cookie("XSRF-TOKEN"),
            cookie("uid", "ads.mystery.example"),
        ])
        outcome = self.run_analyse(cap)
        unknown = [f for f in outcome["findings"]
                   if f.code == "privacy-trackers.unknown-third-party-cookies"]
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].evidence["cookie_count"], 1)
        self.assertEqual(unknown[0].evidence["domains"], ["ads.mystery.example"])
        metadata = outcome["metadata"]
        self.assertEqual(metadata["cookie_count"], 11)
        self.assertEqual(metadata["necessary_cookie_count"], 10)
        purposes = {c["name"]: c["necessary"] for c in metadata["cookies"]}
        self.assertEqual(purposes["__cf_bm"], "security")
        self.assertEqual(purposes["AWSALB"], "load balancing")
        self.assertEqual(purposes["csrftoken"], "security")
        self.assertEqual(purposes["sessionid"], "login")
        self.assertIsNone(purposes["uid"])

    def test_generic_and_session_names_are_necessary_only_first_party(self):
        cap = capture(cookies=[
            cookie("cart"), cookie("localization"), cookie("session"),
            cookie("cart", ".example-tracker.com"),
            cookie("localization", ".example-tracker.com"),
            cookie("session", ".example-tracker.com"),
            cookie("sessionid", ".example-tracker.com"),
            cookie("__cf_bm", ".example-tracker.com"),
        ])
        outcome = self.run_analyse(cap)
        unknown = [f for f in outcome["findings"]
                   if f.code == "privacy-trackers.unknown-third-party-cookies"]
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].evidence["cookie_count"], 4)
        self.assertEqual(unknown[0].evidence["domains"], [".example-tracker.com"])
        necessary = {(c["name"], c["third_party"]): c["necessary"]
                     for c in outcome["metadata"]["cookies"]}
        self.assertEqual(necessary[("cart", False)], "shopping cart")
        self.assertEqual(necessary[("localization", False)], "website function")
        self.assertEqual(necessary[("session", False)], "login")
        self.assertIsNone(necessary[("cart", True)])
        self.assertIsNone(necessary[("localization", True)])
        self.assertIsNone(necessary[("session", True)])
        self.assertIsNone(necessary[("sessionid", True)])
        self.assertEqual(necessary[("__cf_bm", True)], "security")
        self.assertEqual(outcome["metadata"]["necessary_cookie_count"], 4)

    def test_catalogue_tracker_wins_over_necessary_list(self):
        necessary = privacy_trackers.default_necessary_cookies()
        self.assertIsNotNone(necessary.match("__cf_bm"))
        outcome = self.run_analyse(capture(cookies=[cookie("_ga"), cookie("_fbp")]))
        self.assertEqual(outcome["metadata"]["necessary_cookie_count"], 0)
        self.assertEqual({c["necessary"] for c in outcome["metadata"]["cookies"]}, {None})

    def test_evidence_is_short_and_has_no_values_or_urls(self):
        outcome = self.run_analyse(full_capture())
        pixel = next(f for f in outcome["findings"] if f.evidence.get("vendor") == "Meta Pixel")
        self.assertEqual(pixel.evidence["hosts"], ["connect.facebook.net", "www.facebook.com"])
        self.assertEqual(pixel.evidence["cookie_names"], ["_fbp"])
        self.assertEqual(pixel.evidence["request_count"], 2)
        self.assertEqual(pixel.evidence["detected_by"], ["request", "cookie"])
        for finding in outcome["findings"]:
            text = json.dumps(finding.evidence)
            self.assertNotIn("/g/collect", text)
            self.assertNotIn("fbevents.js", text)
            self.assertNotIn("value", json.dumps(list(finding.evidence)))

    def test_analytics_is_review_with_duaa_note(self):
        outcome = self.run_analyse(full_capture())
        ga = next(f for f in outcome["findings"] if f.evidence.get("vendor") == "Google Analytics")
        self.assertEqual(ga.severity, "low")
        self.assertIn("(analytics)", ga.title)
        self.assertIn("5 February 2026", ga.evidence["note"])
        self.assertIn("Data (Use and Access) Act 2025", ga.description)
        self.assertEqual(ga.evidence["cookie_names"], ["_ga", "_ga_ABC123"])

    def test_tag_manager_note_and_no_legal_claims(self):
        outcome = self.run_analyse(full_capture())
        gtm = next(f for f in outcome["findings"] if f.code.endswith("tag-manager-loaded"))
        self.assertIn("not a tracker", gtm.evidence["note"])
        for finding in outcome["findings"]:
            lowered = (finding.title + " " + finding.description).lower()
            for word in ("illegal", "unlawful", "breach", "violat"):
                self.assertNotIn(word, lowered)

    def test_cookie_only_detection(self):
        cap = capture(cookies=[cookie("_hjSessionUser_1"), cookie("_pk_id.1.abc")])
        outcome = self.run_analyse(cap)
        found = {f.evidence["vendor"]: f.evidence["detected_by"] for f in outcome["findings"]}
        self.assertEqual(found, {"Hotjar": ["cookie"], "Matomo": ["cookie"]})

    def test_first_party_cookies_and_consent_tools_are_not_findings(self):
        cap = capture(requests=[req("https://cdn.cookielaw.org/otSDKStub.js")],
                      cookies=[cookie("sessionid"), cookie("csrftoken", ".example.co.uk"),
                               cookie("OptanonConsent")])
        outcome = self.run_analyse(cap)
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["metadata"]["detected_trackers"],
                         [{"vendor": "OneTrust (consent banner)", "category": "other",
                           "requests": 1, "cookies": 1}])

    def test_blocked_requests_still_count_and_are_noted(self):
        cap = capture(requests=[
            req("https://connect.facebook.net/en_US/fbevents.js", outcome="aborted",
                reason=browser.REASON_LAB),
            req("https://collect.example.net/b", outcome="aborted", reason=browser.REASON_METHOD),
        ])
        outcome = self.run_analyse(cap)
        pixel = outcome["findings"][0]
        self.assertEqual(pixel.code, "privacy-trackers.advertising-before-consent")
        self.assertEqual(pixel.evidence["requests_not_sent"], 1)
        gaps = {g["check"]: g["reason"] for g in outcome["checks_skipped"]}
        self.assertIn("requests-not-sent", gaps)
        self.assertIn("1 x " + browser.REASON_LAB, gaps["requests-not-sent"])
        self.assertIn("1 x " + browser.REASON_METHOD, gaps["requests-not-sent"])

    def test_hosts_are_capped(self):
        cap = capture(requests=[req(f"https://s{i}.doubleclick.net/x") for i in range(9)])
        finding = self.run_analyse(cap)["findings"][0]
        self.assertEqual(len(finding.evidence["hosts"]), privacy_trackers.MAX_HOSTS)
        self.assertEqual(finding.evidence["request_count"], 9)

    def test_coverage_always_names_what_is_not_checked(self):
        gaps = {g["check"] for g in self.run_analyse(capture())["checks_skipped"]}
        self.assertTrue({"consent-banner-interaction", "other-pages",
                         "tracker-catalogue:complete-data"} <= gaps)
        limited = capture(limits_hit=[browser.LIMIT_TIME, browser.LIMIT_REQUESTS],
                          network_idle=False)
        gaps = {g["check"] for g in self.run_analyse(limited)["checks_skipped"]}
        self.assertTrue({"complete-page-load", "all-requests"} <= gaps)
        busy = capture(network_idle=False)
        gaps = {g["check"] for g in self.run_analyse(busy)["checks_skipped"]}
        self.assertIn("late-requests", gaps)

    def test_no_trackers_gives_no_findings(self):
        outcome = self.run_analyse(capture(requests=[req(f"https://{SITE}/app.js")],
                                           cookies=[cookie("sessionid")]))
        self.assertEqual(outcome["findings"], [])


class _Target:
    kind = "url"

    def __init__(self, value):
        self.value = value


class ScannerRunTests(SimpleTestCase):
    def test_broken_catalogue_fails_before_any_page_load(self):
        scanner = PrivacyTrackersScanner()
        scanner.data_path = "/nonexistent/trackers.json"
        with mock.patch.object(browser, "capture_page") as cap:
            with self.assertRaises(ScannerRunError):
                scanner.run(_Target("https://example.com/"))
        cap.assert_not_called()

    def test_broken_necessary_cookie_list_fails_before_any_page_load(self):
        from scanners.necessary_cookies import NecessaryCookieDataError
        with mock.patch.object(privacy_trackers, "default_necessary_cookies",
                               side_effect=NecessaryCookieDataError("bad")),                 mock.patch.object(browser, "capture_page") as page:
            with self.assertRaises(ScannerRunError):
                PrivacyTrackersScanner().run(_Target("https://example.com/"))
        page.assert_not_called()

    def test_browser_unavailable_fails_closed_with_coverage(self):
        with mock.patch.object(browser, "capture_page",
                               side_effect=browser.BrowserUnavailable("sandbox failed")):
            with self.assertRaises(ScannerRunError) as ctx:
                PrivacyTrackersScanner().run(_Target("https://example.com/"))
        skipped = ctx.exception.checks_skipped
        self.assertEqual({s["check"] for s in skipped}, set(privacy_trackers.CHECKS))
        self.assertTrue(all("sandbox failed" in s["reason"] for s in skipped))

    def test_page_not_loaded_is_an_error(self):
        empty = PageCapture(requested_url="https://example.com/",
                            errors=["page not loaded: " + browser.REASON_FAILED])
        with mock.patch.object(browser, "capture_page", return_value=empty):
            with self.assertRaises(ScannerRunError):
                PrivacyTrackersScanner().run(_Target("https://example.com/"))

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_not_lab_mode_on_public_targets(self):
        with mock.patch.object(browser, "capture_page", return_value=capture()) as cap:
            result = PrivacyTrackersScanner().run(_Target(f"https://{SITE}/"))
        self.assertIsNone(cap.call_args.kwargs["allowed_hosts"])
        self.assertEqual(result.checks_run, privacy_trackers.CHECKS)

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
    def test_lab_mode_when_private_targets_are_allowed(self):
        with mock.patch.object(browser, "capture_page", return_value=capture()) as cap:
            PrivacyTrackersScanner().run(_Target("http://privacy-lab/"))
        self.assertEqual(cap.call_args.kwargs["allowed_hosts"], ["privacy-lab"])

    def test_is_passive_and_registered(self):
        from scanners.registry import scanners

        self.assertFalse(PrivacyTrackersScanner.is_active)
        self.assertIs(scanners.get("privacy-trackers"), PrivacyTrackersScanner)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False, BROWSER_SCANS="local")
class WorkerCoverageOnFailureTests(TestCase):
    def test_failed_scan_keeps_skipped_checks(self):
        user = get_user_model().objects.create_user("pt-user", password="x")
        target = Target.objects.create(kind=Target.Kind.URL, value="https://example.com/")
        scan = Scan.objects.create(target=target, scanner="privacy-trackers", user=user)
        with mock.patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"]), \
                mock.patch.object(browser, "capture_page",
                                  side_effect=browser.BrowserUnavailable("no sandbox")):
            outcome = run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertEqual(scan.coverage["checks_run"], [])
        self.assertEqual({s["check"] for s in scan.coverage["checks_skipped"]},
                         set(privacy_trackers.CHECKS))
        self.assertIn("no sandbox", scan.error)
