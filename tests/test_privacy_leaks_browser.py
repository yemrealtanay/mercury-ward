"""S4-03 in a real browser and against the privacy-lab pages (no internet).

* Request inspector in real Chromium: full URLs and POST beacon bodies are
  seen in memory, requests with test values are withheld (never fetched).
* privacy-data-leaks on the lab page ``/leaky/`` through a real local server.
  Browser tests need Chromium with its sandbox (worker container); elsewhere
  they are skipped with the reason.
* privacy-notice and insecure-forms on the lab pages: no browser, so they run
  in the web container too.

    docker compose exec -T worker python manage.py test tests.test_privacy_leaks_browser
"""

import hashlib
import json
import logging
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase, override_settings

from scanners import browser
from scanners.privacy_data_leaks import Canary, CanaryInspector, PrivacyDataLeaksScanner, needles_for
from scanners.tracker_data import load_tracker_data
from tests.test_browser import GIF, HTML, JS, PIXEL, BrowserTestCase, FakeSite
from tests.test_consent_browser import _LabServer

LEAKY_JS = (Path(settings.BASE_DIR) / "lab" / "privacy-lab" / "site" / "leaky" / "leaky-lab.js").read_bytes()


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:  # pragma: no cover
            self.lines.append(str(record.msg))


class InspectorBrowserTests(BrowserTestCase):
    def test_inspector_sees_urls_and_beacon_bodies_and_withholds(self):
        canary = Canary.new()
        page = (b"<!doctype html><html><head><script src='/leaky-lab.js'></script></head><body>"
                b"<p>x</p><script>MWLeaky.pixel(); MWLeaky.matchingBeacon();"
                b"new Image().src='https://clean.example.net/p.gif?v=1';</script></body></html>")
        start = canary.url("http://site.test/")
        site = FakeSite({start: (200, HTML, page),
                         "http://site.test/leaky-lab.js": (200, JS, LEAKY_JS),
                         "https://clean.example.net/p.gif?v=1": (200, GIF, PIXEL)})
        seen = []
        spy = CanaryInspector(needles_for(canary), "site.test", load_tracker_data())

        def inspector(url, method, body):
            seen.append((browser.url_host(url), method, body is not None))
            return spy(url, method, body)

        capture = self.capture(start, site, inspector=inspector)
        hits = {(h.host, h.where, h.param, h.form) for h in spy.hits if h.field == "email"}
        self.assertIn(("www.facebook.com", "url", "dl", "url-encoded"), hits)
        # The lab's own JavaScript SHA-256 equals Python's for the lower-cased e-mail.
        self.assertIn(("analytics.tiktok.com", "body", "context.user.email", "sha256"), hits)
        self.assertIn(("analytics.tiktok.com", "POST", True), seen)
        withheld = [r for r in capture.requests if r.reason == browser.REASON_WITHHELD]
        self.assertEqual({r.host for r in withheld}, {"www.facebook.com", "analytics.tiktok.com"})
        # Withheld requests were never fetched; the clean pixel was.
        self.assertFalse({"www.facebook.com", "analytics.tiktok.com"} & site.hosts())
        self.assertIn("clean.example.net", site.hosts())
        token = canary.literals()[0]
        self.assertNotIn(token, json.dumps(capture.to_dict()))

    def test_lab_js_sha256_matches_python(self):
        email = "Mixed.Case@Example.Invalid"
        page = (b"<!doctype html><script src='/leaky-lab.js'></script><body><script>"
                b"new Image().src='https://h.example.net/x?h=' + MWLeaky.sha256('"
                + email.lower().encode() + b"');</script></body>")
        site = FakeSite({"http://site.test/": (200, HTML, page),
                         "http://site.test/leaky-lab.js": (200, JS, LEAKY_JS)})
        urls = []
        self.capture("http://site.test/", site,
                     inspector=lambda url, method, body: urls.append(url))
        expected = hashlib.sha256(email.lower().encode()).hexdigest()
        self.assertIn(f"https://h.example.net/x?h={expected}", urls)

    def test_inspector_error_does_not_break_the_capture(self):
        site = FakeSite({"http://site.test/": (200, HTML, b"<img src='/a.gif'>"),
                         "http://site.test/a.gif": (200, GIF, PIXEL)})

        def broken(url, method, body):
            raise RuntimeError("boom " + url)

        capture = self.capture("http://site.test/", site, inspector=broken)
        self.assertIn("http://site.test/a.gif", site.calls)
        self.assertTrue(capture.final_url)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class LeakyLabTests(_LabServer, BrowserTestCase):
    def test_leaky_page(self):
        records = _Records()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(records)
        root.setLevel(logging.DEBUG)
        try:
            result = self.scan(PrivacyDataLeaksScanner, "leaky")
        finally:
            root.removeHandler(records)
            root.setLevel(old_level)
        self.assertEqual({f.code for f in result.findings},
                         {"privacy-data-leaks.page-url-sent-to-third-party",
                          "privacy-data-leaks.hashed-data-sent-to-third-party"})
        by_code = {f.code: f for f in result.findings}
        page_url = by_code["privacy-data-leaks.page-url-sent-to-third-party"]
        self.assertEqual((page_url.severity, page_url.evidence["vendor"], page_url.evidence["parameters"]),
                         ("high", "Meta Pixel", ["dl"]))
        hashed = by_code["privacy-data-leaks.hashed-data-sent-to-third-party"]
        self.assertEqual((hashed.evidence["vendor"], hashed.evidence["formats"],
                          hashed.evidence["found_in"], hashed.evidence["test_fields"]),
                         ("TikTok Pixel", ["sha256"], ["body"], ["email"]))
        self.assertTrue(result.metadata["lab_mode"])
        self.assertGreaterEqual(result.metadata["test_value_visit"]["requests_withheld"], 2)
        self.assertEqual(result.checks_run, ["personal-data-in-third-party-urls",
                                             "test-values-in-third-party-urls",
                                             "test-values-in-request-bodies",
                                             "hashed-test-values"])
        # Only the lab host was contacted; the canary visit reached it with test values.
        self.assertEqual({host for host, _ in self.contacted}, {"privacy-lab"})
        canary_paths = [p for _, p in self.contacted if "mw-canary-" in p]
        self.assertEqual(len(canary_paths), 1)
        token = canary_paths[0].split("mw-canary-", 1)[1][:12]
        dump = json.dumps([[f.title, f.description, f.location, f.evidence] for f in result.findings]
                          + [result.metadata, result.checks_skipped])
        self.assertNotIn(token, dump)
        self.assertNotIn(token, "\n".join(records.lines))
        self.assertNotIn("mw-canary-", dump)

    def test_pages_without_leaks(self):
        for path in ("has-policy", "no-banner"):
            with self.subTest(path=path):
                result = self.scan(PrivacyDataLeaksScanner, path)
                self.assertEqual(result.findings, [])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class NoticeAndFormsLabTests(_LabServer, SimpleTestCase):
    """No browser needed: runs in the web container too."""

    NOTICE = {
        "has-policy": set(),
        "no-policy": {"privacy-notice.privacy-policy-not-found",
                      "privacy-notice.cookie-information-not-found",
                      "privacy-notice.contact-details-not-found"},
        "broken-policy": {"privacy-notice.privacy-policy-unreachable"},
    }

    def test_privacy_notice_scenarios(self):
        from scanners.privacy_notice import PrivacyNoticeScanner

        for path, expected in self.NOTICE.items():
            with self.subTest(path=path):
                before = len(self.contacted)
                result = self.scan(PrivacyNoticeScanner, path)
                self.assertEqual({f.code for f in result.findings}, expected, path)
                self.assertLessEqual(len(self.contacted) - before, 3)  # page + at most 2
        self.assertEqual({host for host, _ in self.contacted}, {"privacy-lab"})
        paths = {p for _, p in self.contacted}
        self.assertIn("/has-policy/privacy.html", paths)
        self.assertIn("/has-policy/cookies.html", paths)
        self.assertNotIn("/has-policy/contact.html", paths)  # contact pages are not fetched

    def test_insecure_forms_scenario(self):
        from scanners.insecure_forms import InsecureFormsScanner

        result = self.scan(InsecureFormsScanner, "http-form")
        found = sorted((f.code, f.severity, f.evidence["form"]) for f in result.findings)
        self.assertEqual(found, [
            ("insecure-forms.form-page-over-http", "high", 1),
            ("insecure-forms.form-page-over-http", "medium", 2),
            ("insecure-forms.form-sends-over-http", "high", 1),
        ])
        self.assertEqual([p for _, p in self.contacted], ["/http-form/"])  # nothing submitted
        login = [f for f in result.findings if f.evidence["form"] == 1][0]
        self.assertEqual(login.evidence["field_types"], ["email", "password"])
        self.assertEqual(login.evidence["action"], "privacy-lab/http-form/login")
