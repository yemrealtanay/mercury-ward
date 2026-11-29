"""privacy-notice scanner (S4-03): links, policy pages, limits (no network, no browser)."""

import json
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from scanners import netguard, page_html, privacy_notice
from scanners.base import ScannerRunError
from scanners.netguard import SafeResponse
from scanners.privacy_notice import (NoticeDataError, PrivacyNoticeScanner, load_notice_data,
                                     parse_notice_data)

HTML = {"Content-Type": "text/html; charset=utf-8"}
SITE = "https://www.shop.example.co.uk"


class _Target:
    def __init__(self, value):
        self.value = value
        self.kind = "url"


def page(body, head=""):
    filler = ("<p>" + "We make and sell hand-made goods in a small workshop. " * 6 + "</p>")
    return f"<!doctype html><html><head>{head}</head><body>{filler}{body}</body></html>".encode()


class FakeWeb:
    """``netguard.safe_get`` replacement serving a dict; records every URL."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        answer = self.pages.get(url)
        if answer is None:
            return SafeResponse(url=url, status_code=404, headers=dict(HTML), content=b"nope")
        if isinstance(answer, Exception):
            raise answer
        status, headers, body = answer
        return SafeResponse(url=url, status_code=status, headers=dict(headers), content=body)


def scan(pages, url=SITE + "/"):
    web = FakeWeb(pages)
    with mock.patch.object(netguard, "safe_get", side_effect=web):
        result = PrivacyNoticeScanner().run(_Target(url))
    return result, web


def codes(result):
    return {f.code for f in result.findings}


GOOD_POLICY = page("<h1>Privacy notice</h1><p>How we use your personal data. Your rights: the "
                   "right of access. Complain to the Information Commissioner's Office (ICO). "
                   "We use cookies. E-mail privacy@shop.example.co.uk.</p>")


class LinkFindingTests(SimpleTestCase):
    def test_links_found_by_text(self):
        home = page('<footer><a href="/legal/a">Privacy Notice</a> <a href="/legal/b">Cookies</a>'
                    ' <a href="/help">Contact us</a></footer>')
        result, web = scan({SITE + "/": (200, HTML, home),
                            SITE + "/legal/a": (200, HTML, GOOD_POLICY),
                            SITE + "/legal/b": (200, HTML, page("<p>Our cookies.</p>"))})
        self.assertEqual(codes(result), set())
        self.assertEqual(result.checks_run, privacy_notice.CHECKS)
        self.assertEqual([u for u, _ in web.calls],
                         [SITE + "/", SITE + "/legal/a", SITE + "/legal/b"])
        kinds = {p["page"]: p["kinds"] for p in result.metadata["policy_pages"]}
        self.assertEqual(kinds, {"www.shop.example.co.uk/legal/a": ["privacy"],
                                 "www.shop.example.co.uk/legal/b": ["cookie"]})

    def test_links_found_by_href(self):
        home = page('<a href="/en/privacy-policy/">Legal</a><a href="/cookie-information">More</a>'
                    '<a href="mailto:hi@shop.example.co.uk">Write to us</a>')
        result, _web = scan({SITE + "/": (200, HTML, home),
                             SITE + "/en/privacy-policy/": (200, HTML, GOOD_POLICY),
                             SITE + "/cookie-information": (200, HTML, page("cookies"))})
        self.assertEqual(codes(result), set())
        self.assertEqual(len(result.metadata["policy_pages"]), 2)

    def test_link_rel_privacy_policy_and_combined_link(self):
        home = page('<a href="/legal">Privacy &amp; Cookies</a>',
                    head='<link rel="privacy-policy" href="/legal">')
        result, web = scan({SITE + "/": (200, HTML, home),
                            SITE + "/legal": (200, HTML, GOOD_POLICY)})
        self.assertEqual(codes(result), set())
        self.assertEqual(len(web.calls), 2)  # one page serves both kinds
        self.assertEqual(result.metadata["policy_pages"][0]["kinds"], ["cookie", "privacy"])

    def test_no_false_link_matches(self):
        home = page('<a href="/privateer-boats">Privateer boats</a>'
                    '<a href="#cookies">Cookie settings</a>'
                    '<a href="javascript:openPrivacy()">Privacy</a>'
                    '<a href="/shop">Shop</a>')
        result, web = scan({SITE + "/": (200, HTML, home)})
        self.assertIn("privacy-notice.privacy-policy-not-found", codes(result))
        self.assertEqual(len(web.calls), 1)

    def test_not_found_codes_and_wording(self):
        result, web = scan({SITE + "/": (200, HTML, page("<p>Nothing here.</p>"))})
        self.assertEqual(codes(result), {"privacy-notice.privacy-policy-not-found",
                                         "privacy-notice.cookie-information-not-found",
                                         "privacy-notice.contact-details-not-found"})
        # A check that produced a finding was run.
        self.assertEqual(result.checks_run, ["privacy-policy-link", "cookie-information",
                                             "contact-details"])
        severities = {f.code: f.severity for f in result.findings}
        self.assertEqual(severities["privacy-notice.privacy-policy-not-found"], "medium")
        self.assertEqual(severities["privacy-notice.cookie-information-not-found"], "low")
        self.assertEqual(severities["privacy-notice.contact-details-not-found"], "low")
        for finding in result.findings:
            self.assertIn("could not find", (finding.title + finding.description).lower())
            self.assertNotRegex(finding.description, r"(?i)\b(illegal|unlawful|breach|violat)")
        skipped = {s["check"] for s in result.checks_skipped}
        self.assertIn("rights-and-regulator", skipped)
        self.assertIn("privacy-policy-reachable", skipped)
        self.assertEqual(len(web.calls), 1)


class PolicyPageTests(SimpleTestCase):
    def test_unreachable_policy(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        result, _web = scan({SITE + "/": (200, HTML, home),
                             SITE + "/privacy": (503, HTML, b"down")})
        self.assertEqual(codes(result), {"privacy-notice.privacy-policy-unreachable"})
        finding = result.findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["links"],
                         [{"page": "www.shop.example.co.uk/privacy", "status": 503,
                           "problem": "HTTP 503"}])
        skipped = {s["check"] for s in result.checks_skipped}
        self.assertIn("cookie-information", skipped)  # cannot be said without the policy
        self.assertIn("rights-and-regulator", skipped)

    def test_request_failure_is_unreachable(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        result, _web = scan({SITE + "/": (200, HTML, home),
                             SITE + "/privacy": ScannerRunError("HTTP request failed: boom")})
        self.assertEqual(codes(result), {"privacy-notice.privacy-policy-unreachable"})
        self.assertNotIn("boom", json.dumps([f.evidence for f in result.findings]))

    def test_rights_and_ico_and_cookie_signals(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        bare = page("<h1>Privacy</h1><p>We keep your personal data safe.</p>")
        result, _ = scan({SITE + "/": (200, HTML, home), SITE + "/privacy": (200, HTML, bare)})
        self.assertEqual(codes(result), {"privacy-notice.cookie-information-not-found",
                                         "privacy-notice.rights-or-ico-not-mentioned"})
        info = [f for f in result.findings if f.code.endswith("rights-or-ico-not-mentioned")][0]
        self.assertEqual(info.severity, "info")
        self.assertEqual(len(info.evidence["not_found"]), 2)
        signals = result.metadata["policy_pages"][0]["signals"]
        self.assertEqual(signals, {"personal_data": True, "rights": False, "regulator": False,
                                   "cookies": False})

    def test_words_must_be_whole_words(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        tricky = page("<p>Our picot stitch and ricotta. We are a medico practice. Cookiecutter.</p>")
        result, _ = scan({SITE + "/": (200, HTML, home), SITE + "/privacy": (200, HTML, tricky)})
        signals = result.metadata["policy_pages"][0]["signals"]
        self.assertFalse(signals["regulator"])
        self.assertFalse(signals["cookies"])

    def test_at_most_two_extra_requests_same_host_only(self):
        home = page('<a href="/privacy">Privacy policy</a>'
                    '<a href="/privacy-2">Privacy notice</a>'
                    '<a href="/cookies">Cookie policy</a>'
                    '<a href="/cookies-2">Cookies</a>'
                    '<a href="/data-protection">Data protection</a>'
                    '<a href="https://shop.example.co.uk/privacy">Privacy</a>'
                    '<a href="https://policies.example.net/acme/privacy">Privacy</a>'
                    '<a href="/contact">Contact</a>')
        pages = {SITE + "/": (200, HTML, home)}
        for path in ("/privacy", "/privacy-2", "/cookies", "/cookies-2", "/data-protection"):
            pages[SITE + path] = (200, HTML, GOOD_POLICY)
        result, web = scan(pages)
        urls = [u for u, _ in web.calls]
        self.assertEqual(urls, [SITE + "/", SITE + "/privacy", SITE + "/cookies"])
        self.assertTrue(all(kw.get("same_host_only") for _, kw in web.calls[1:]))
        self.assertTrue(all(kw.get("follow_redirects") is False for _, kw in web.calls[1:]))
        self.assertIn("more-policy-pages", {s["check"] for s in result.checks_skipped})
        same_site = {l["page"]: l["same_site"] for l in result.metadata["policy_links"]}
        self.assertFalse(same_site["policies.example.net/acme/privacy"])
        self.assertFalse(same_site["shop.example.co.uk/privacy"])  # other host, same site: not fetched

    def test_redirect_to_another_host_is_not_followed(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        result, web = scan({
            SITE + "/": (200, HTML, home),
            SITE + "/privacy": (301, {"Location": "https://evil.example.net/x"}, b"")})
        self.assertEqual([u for u, _ in web.calls], [SITE + "/", SITE + "/privacy"])
        self.assertEqual(codes(result), set())
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("another site", skipped["privacy-policy-reachable"])

    def test_same_host_redirect_is_followed_within_limit(self):
        home = page('<a href="/privacy">Privacy policy</a> <a href="/contact">Contact</a>')
        result, web = scan({
            SITE + "/": (200, HTML, home),
            SITE + "/privacy": (301, {"Location": "/privacy/"}, b""),
            SITE + "/privacy/": (200, HTML, GOOD_POLICY)})
        self.assertEqual(codes(result), set())
        self.assertEqual(len(web.calls), 3)

    def test_external_policy_link_is_recorded_not_fetched(self):
        home = page('<a href="https://www.iubenda.example/privacy-policy/1">Privacy policy</a>'
                    '<a href="/contact">Contact</a>')
        result, web = scan({SITE + "/": (200, HTML, home)})
        self.assertEqual(len(web.calls), 1)
        self.assertEqual(codes(result), set())
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("another site", skipped["privacy-policy-reachable"])
        self.assertIn("cookie-information", skipped)


class ScriptBuiltPageTests(SimpleTestCase):
    def test_javascript_only_page_skips_instead_of_not_found(self):
        spa = (b'<!doctype html><html><head><script src="/app.js"></script></head>'
               b'<body><div id="root"></div><noscript>Please enable JavaScript.</noscript>'
               b'</body></html>')
        result, web = scan({SITE + "/": (200, HTML, spa)})
        self.assertEqual(result.findings, [])
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        for check in ("privacy-policy-link", "contact-details", "cookie-information"):
            self.assertIn("JavaScript", skipped[check], check)
        self.assertTrue(result.metadata["script_built_page"])
        self.assertEqual(len(web.calls), 1)

    def test_detection(self):
        self.assertFalse(page_html.looks_script_built(page_html.parse(page("<p>text</p>").decode())))
        self.assertTrue(page_html.looks_script_built(page_html.parse(
            "<script></script><div id='app'></div>")))


class HomePageProblemTests(SimpleTestCase):
    def test_error_or_non_html_page_skips_every_check(self):
        for answer in ((500, HTML, b"err"), (200, {"Content-Type": "application/json"}, b"{}"),
                       (200, HTML, b"")):
            with self.subTest(answer=answer[:2]):
                result, _ = scan({SITE + "/": answer})
                self.assertEqual(result.findings, [])
                self.assertEqual(result.checks_run, [])
                self.assertEqual({s["check"] for s in result.checks_skipped},
                                 set(privacy_notice.CHECKS))

    def test_contact_values_are_never_stored(self):
        home = page('<p>Write to secret.person@shop.example.co.uk or call 07700 900123.</p>'
                    '<a href="/privacy">Privacy</a>')
        result, _ = scan({SITE + "/": (200, HTML, home), SITE + "/privacy": (200, HTML, GOOD_POLICY)})
        dump = json.dumps([[f.description, f.evidence] for f in result.findings]
                          + [result.metadata, result.checks_skipped])
        for value in ("secret.person", "07700 900123", "privacy@shop"):
            self.assertNotIn(value, dump)
        self.assertTrue(result.metadata["contact"]["email_on_page"])
        self.assertTrue(result.metadata["contact"]["phone_on_page"])


class DataFileTests(SimpleTestCase):
    def setUp(self):
        privacy_notice.clear_cache()

    def test_shipped_file_is_valid(self):
        data = load_notice_data()
        self.assertIn("privacy", data.privacy.texts)
        self.assertIn("cookie", data.cookie.hrefs)

    def test_broken_files_are_refused(self):
        good = json.loads(privacy_notice.DATA_PATH.read_text(encoding="utf-8"))
        cases = [
            {**good, "schema_version": 2},
            {**good, "extra": 1},
            {**good, "generated_at": "yesterday"},
            {**good, "policy_links": {"privacy": good["policy_links"]["privacy"]}},
            {**good, "contact_links": {"texts": ["Contact"], "hrefs": ["contact"]}},
            {**good, "contact_links": {"texts": [], "hrefs": ["contact"]}},
            {**good, "content_signals": {**good["content_signals"], "rights": ["x"] * 2}},
        ]
        for case in cases:
            with self.subTest(case=str(case)[:80]):
                with self.assertRaises(NoticeDataError):
                    parse_notice_data(case)

    def test_scan_fails_before_any_request_on_broken_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "notice.json"
            bad.write_text("{broken", encoding="utf-8")
            scanner = PrivacyNoticeScanner()
            scanner.data_path = bad
            with mock.patch.object(netguard, "safe_get") as get:
                with self.assertRaises(ScannerRunError):
                    scanner.run(_Target(SITE + "/"))
                get.assert_not_called()

    def test_registered_as_passive(self):
        from scanners.registry import scanners

        self.assertIs(scanners.get("privacy-notice"), PrivacyNoticeScanner)
        self.assertFalse(PrivacyNoticeScanner.is_active)
