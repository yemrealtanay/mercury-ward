"""privacy-data-leaks scanner (S4-03): canary matching, analysis, no values anywhere.

No browser and no network: the inspectors are called with made-up requests,
and ``browser.capture_page`` is replaced where the scanner's ``run`` is
tested. Real Chromium and the lab page are tested in
``tests/test_privacy_leaks_browser.py``.
"""

import base64
import hashlib
import json
import logging
from unittest import mock
from urllib.parse import quote

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import Scan, Target
from apps.scans.tasks import run_scan
from scanners import browser, privacy_data_leaks as leaks
from scanners.base import ScannerRunError
from scanners.browser import PageCapture
from scanners.privacy_data_leaks import (Canary, CanaryInspector, PersonalDataInspector,
                                         PrivacyDataLeaksScanner, analyse, find_in, needles_for)
from scanners.tracker_data import load_tracker_data

SITE = "www.shop.example.co.uk"
PAGE = f"https://{SITE}/"
CANARY = Canary(email="mw-canary-0a1b2c3d4e5f@example.invalid", name="MWCanary0a1b2c3d4e5f",
                phone="07700900123")


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


def b64(text):
    return base64.b64encode(text.encode()).decode().rstrip("=")


def canary_values(canary=CANARY):
    """Every form of the test values a test output must never contain."""
    values = {canary.email, canary.name, canary.phone, quote(canary.email, safe=""),
              canary.email.split("@")[0], canary.name.lower()}
    values |= {sha256(v) for v in (canary.email, canary.email.lower(), canary.name.lower(),
                                   canary.phone)}
    values |= {md5(canary.email.lower()), b64(canary.email)}
    return values


def assert_no_canary(case, dump, canary=CANARY):
    for value in canary_values(canary):
        case.assertNotIn(value.lower(), dump.lower(), f"test value leaked: {value[:12]}...")
    case.assertNotIn("0a1b2c3d4e5f", dump)


class _Target:
    def __init__(self, value):
        self.value = value
        self.kind = "url"


def inspector(canary=CANARY):
    return CanaryInspector(needles_for(canary), SITE, load_tracker_data())


class CanaryTests(SimpleTestCase):
    def test_values_are_fake_and_new_every_time(self):
        first, second = Canary.new(), Canary.new()
        self.assertNotEqual(first, second)
        for canary in (first, second):
            self.assertRegex(canary.email, r"^mw-canary-[0-9a-f]{12}@example\.invalid$")
            self.assertRegex(canary.name, r"^MWCanary[0-9a-f]{12}$")
            self.assertRegex(canary.phone, r"^07700900\d{3}$")  # Ofcom drama range

    def test_url_keeps_existing_query(self):
        url = CANARY.url("https://x.test/shop?cat=1#top")
        self.assertTrue(url.startswith("https://x.test/shop?cat=1&email=mw-canary-"))
        self.assertNotIn("#", url)
        self.assertIn("&name=MWCanary", url)
        self.assertIn("&phone=07700900123", url)

    def test_forms_are_recognised(self):
        needles = needles_for(CANARY)
        email = CANARY.email
        cases = {
            f"dl=https%3A%2F%2Fx%2F%3Femail%3D{quote(email, safe='')}": leaks.FORM_ENCODED,
            f"u={quote(quote(email, safe=''), safe='')}": leaks.FORM_ENCODED,
            f"raw={email}": leaks.FORM_PLAIN,
            f"RAW={email.upper()}": leaks.FORM_PLAIN,
            f"d={b64('{\"user\":\"' + email + '\"}')}": leaks.FORM_BASE64,
            f"d={b64('x' + email)}": leaks.FORM_BASE64,
            f"d={b64('xy' + email)}": leaks.FORM_BASE64,
            f"em={sha256(email.lower())}": leaks.FORM_SHA256,
            f"em={sha256(email.lower()).upper()}": leaks.FORM_SHA256,
            f"em={md5(email.lower())}": leaks.FORM_MD5,
            f"ph={sha256('447700900123')}": leaks.FORM_SHA256,
            f"ph={sha256('+447700900123')}": leaks.FORM_SHA256,
            f"fn={sha256(CANARY.name.lower())}": leaks.FORM_SHA256,
            "h=" + base64.b64encode(hashlib.sha256(email.encode()).digest()).decode(): leaks.FORM_SHA256,
        }
        for text, form in cases.items():
            with self.subTest(form=form, text=text[:30]):
                self.assertIn(form, {f for _n, f in find_in(text, needles)})

    def test_similar_values_are_not_matched(self):
        needles = needles_for(CANARY)
        other = Canary(email="mw-canary-0a1b2c3d4e5e@example.invalid", name="MWCanary0a1b2c3d4e5e",
                       phone="07700900124")
        texts = [
            other.email, quote(other.email, safe=""), b64(other.email),
            sha256(other.email.lower()), md5(other.email.lower()), sha256("447700900124"),
            "mw-canary-0a1b2c3d4e5f", "example.invalid", "MWCanary", "07700900",
            sha256(CANARY.email.lower())[:40], "v=1&tid=G-LAB0000&dl=https%3A%2F%2Fx%2F",
        ]
        for text in texts:
            with self.subTest(text=text[:20]):
                self.assertEqual(find_in(text, needles), [])


class InspectorTests(SimpleTestCase):
    def test_third_party_url_with_page_address_is_withheld_and_recorded(self):
        spy = inspector()
        url = ("https://www.facebook.com/tr?id=0&ev=PageView&dl="
               + quote(CANARY.url(PAGE), safe=""))
        self.assertTrue(spy(url, "GET", None))
        [hit] = {(h.vendor, h.category, h.param, h.form) for h in spy.hits if h.field == "email"}
        self.assertEqual(hit, ("Meta Pixel", "advertising", "dl", leaks.FORM_ENCODED))
        self.assertEqual({h.field for h in spy.hits}, {"email", "name", "phone"})
        self.assertEqual(spy.withheld, 1)

    def test_first_party_and_clean_requests_are_sent(self):
        spy = inspector()
        self.assertFalse(spy(CANARY.url(PAGE), "GET", None))           # the page itself
        self.assertFalse(spy(f"https://cdn.{SITE.split('.', 1)[1]}/a.js?e={CANARY.email}", "GET", None))
        self.assertFalse(spy("https://www.google-analytics.com/g/collect?v=2&dl=https%3A%2F%2Fx",
                             "GET", None))
        self.assertEqual(spy.hits, set())

    def test_body_json_form_and_raw(self):
        spy = inspector()
        body = json.dumps({"event": "PageView",
                           "context": {"user": {"email": sha256(CANARY.email.lower())}}}).encode()
        self.assertTrue(spy("https://analytics.tiktok.com/api/v2/pixel", "POST", body))
        self.assertTrue(spy("https://px.example.net/c", "POST",
                            f"a=1&ph={md5(CANARY.phone)}".encode()))
        self.assertTrue(spy("https://px2.example.net/c", "POST",
                            f"free text {CANARY.name} here".encode()))
        found = {(h.host, h.where, h.param, h.form) for h in spy.hits}
        self.assertIn(("analytics.tiktok.com", "body", "context.user.email", leaks.FORM_SHA256), found)
        self.assertIn(("px.example.net", "body", "ph", leaks.FORM_MD5), found)
        self.assertIn(("px2.example.net", "body", "(body)", leaks.FORM_PLAIN), found)

    def test_value_in_path_or_parameter_name(self):
        spy = inspector()
        self.assertTrue(spy(f"https://t.example.net/u/{CANARY.name}/p.gif", "GET", None))
        self.assertTrue(spy(f"https://t2.example.net/p?{quote(CANARY.email)}=1", "GET", None))
        params = {h.param for h in spy.hits}
        self.assertEqual(params, {"(path)", "(in a parameter name)"})
        assert_no_canary(self, json.dumps(sorted(str(h) for h in spy.hits)))

    def test_personal_data_on_normal_visit(self):
        spy = PersonalDataInspector(SITE, load_tracker_data())
        spy("https://www.facebook.com/tr?id=0&ud%5Bem%5D=jane.doe%40mail.example&ph=%2B447911123456",
            "GET", None)
        spy("https://px.example.net/i?mobile=07911%20123456", "GET", None)
        spy("https://px.example.net/i?img=logo%402x.png&ts=1732886400000&uid=4479111234567", "GET", None)
        spy(f"https://{SITE}/own?email=me%40mail.example", "GET", None)  # first party
        found = {(h.host, h.kind, h.param) for h in spy.hits}
        self.assertEqual(found, {("www.facebook.com", "email", "ud[em]"),
                                 ("www.facebook.com", "phone", "ph"),
                                 ("px.example.net", "phone", "mobile")})
        dump = json.dumps(sorted(str(h) for h in spy.hits))
        for value in ("jane.doe", "7911123456", "911 123456"):
            self.assertNotIn(value, dump)


def natural(**kwargs):
    data = dict(requested_url=PAGE, final_url=PAGE, status_code=200, network_idle=True)
    data.update(kwargs)
    return PageCapture(**data)


def canary_capture(**kwargs):
    data = dict(requested_url=PAGE + "?email&name&phone", final_url=PAGE + "?email&name&phone",
                status_code=200, network_idle=True)
    data.update(kwargs)
    return PageCapture(**data)


class AnalysisTests(SimpleTestCase):
    def outcome(self, requests, natural_requests=()):
        spy = inspector()
        for url, method, body in requests:
            spy(url, method, body)
        personal = PersonalDataInspector(SITE, load_tracker_data())
        for url in natural_requests:
            personal(url, "GET", None)
        return analyse(personal_hits=personal.hits, leak_hits=spy.hits, natural=natural(),
                       canary_capture=canary_capture(), catalogue=load_tracker_data())

    def test_codes_severities_and_evidence(self):
        outcome = self.outcome([
            ("https://www.facebook.com/tr?ev=PageView&dl=" + quote(CANARY.url(PAGE), safe=""),
             "GET", None),
            ("https://collector.example.net/hit?u=" + quote(CANARY.url(PAGE), safe=""), "GET", None),
            ("https://analytics.tiktok.com/api/v2/pixel", "POST",
             json.dumps({"em": sha256(CANARY.email.lower())}).encode()),
        ], natural_requests=["https://www.facebook.com/tr?ev=Lead&em=jane%40mail.example"])
        found = [(f.code, f.severity, f.evidence.get("vendor"), f.evidence["host"])
                 for f in outcome["findings"]]
        self.assertEqual(found, [
            ("privacy-data-leaks.page-url-sent-to-third-party", "high", "Meta Pixel",
             "www.facebook.com"),
            ("privacy-data-leaks.page-url-sent-to-third-party", "medium", None,
             "collector.example.net"),
            ("privacy-data-leaks.hashed-data-sent-to-third-party", "high", "TikTok Pixel",
             "analytics.tiktok.com"),
            ("privacy-data-leaks.personal-data-in-third-party-request", "medium", "Meta Pixel",
             "www.facebook.com"),
        ])
        meta = outcome["findings"][0].evidence
        self.assertEqual(meta["parameters"], ["dl"])
        self.assertEqual(meta["formats"], [leaks.FORM_ENCODED])
        self.assertEqual(meta["test_fields"], ["email", "name", "phone"])
        self.assertEqual(meta["test_values"], "canary")
        hashed = outcome["findings"][2].evidence
        self.assertEqual((hashed["parameters"], hashed["formats"], hashed["found_in"]),
                         (["em"], [leaks.FORM_SHA256], ["body"]))
        self.assertEqual(outcome["checks_run"], leaks.CHECKS)
        for finding in outcome["findings"]:
            self.assertIn("privacy adviser", finding.description)
            self.assertNotRegex(finding.description, r"(?i)\b(illegal|unlawful|breach|violat)")
        assert_no_canary(self, json.dumps([[f.title, f.description, f.evidence]
                                           for f in outcome["findings"]] + [outcome["metadata"]]))

    def test_nothing_found_reports_no_finding(self):
        outcome = self.outcome([("https://www.google-analytics.com/g/collect?v=2&dl=https%3A%2F%2Fx",
                                 "GET", None)])
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["checks_run"], leaks.CHECKS)
        skipped = {s["check"] for s in outcome["checks_skipped"]}
        self.assertTrue({"typed-form-data", "other-encodings", "other-pages"} <= skipped)

    def test_dropped_test_values_skip_the_canary_checks(self):
        spy = inspector()
        spy("https://www.facebook.com/tr?dl=" + quote(CANARY.email), "GET", None)
        outcome = analyse(personal_hits=[], leak_hits=spy.hits, natural=natural(),
                          canary_capture=canary_capture(), catalogue=load_tracker_data(),
                          canary_kept=False, canary_problem="the website removed the test values")
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["checks_run"], ["personal-data-in-third-party-urls"])
        reasons = {s["check"]: s["reason"] for s in outcome["checks_skipped"]}
        self.assertIn("removed the test values", reasons["test-values-in-third-party-urls"])


class ScrubTests(SimpleTestCase):
    def test_scrub_replaces_every_form(self):
        needles = needles_for(CANARY)
        dirty = {"a": f"x {CANARY.email.upper()} y", "b": [sha256(CANARY.email.lower())],
                 CANARY.name: b64("--" + CANARY.email)}
        clean = json.dumps(leaks.scrub(dirty, needles))
        assert_no_canary(self, clean)
        self.assertIn("[canary]", clean)


class RunTests(SimpleTestCase):
    """``run`` with ``capture_page`` replaced: the inspectors get made-up requests."""

    def fake_capture(self, leak_urls=(), drop_query=False, errors=None):
        calls = []

        def capture_page(url, *, inspector=None, **kwargs):
            calls.append((url, kwargs))
            if len(calls) == 1:
                inspector(url, "GET", None)
                inspector("https://www.facebook.com/tr?ev=PageView&dl=" + quote(url, safe=""),
                          "GET", None)
                return natural()
            # Second load: the URL carries this scan's real random test values.
            withheld = [inspector(u.format(page=quote(url, safe="")), "GET", None)
                        for u in leak_urls]
            calls.append(("withheld", withheld))
            final = PAGE if drop_query else browser.sanitize_url(url)
            return canary_capture(final_url=final, errors=list(errors or []) + [
                f"page load error: net::ERR_FAILED at {url}"])

        return calls, capture_page

    def test_run_finds_leak_and_no_test_value_leaves_the_scanner(self):
        calls, fake = self.fake_capture(["https://www.facebook.com/tr?dl={page}"])
        with mock.patch.object(browser, "capture_page", side_effect=fake), \
                self.assertLogs("scanners", level="DEBUG") as logs:
            logging.getLogger("scanners").debug("marker")
            result = PrivacyDataLeaksScanner().run(_Target(PAGE))
        canary_url = calls[1][0]
        self.assertIn("email=mw-canary-", canary_url)
        self.assertEqual(calls[2], ("withheld", [True]))
        self.assertEqual({f.code for f in result.findings},
                         {"privacy-data-leaks.page-url-sent-to-third-party"})
        self.assertEqual(calls[0][1]["allowed_hosts"], None)
        # The scan's own random values appear nowhere in what it returns or logs.
        token = canary_url.split("mw-canary-", 1)[1][:12]
        dump = json.dumps([[f.title, f.description, f.location, f.evidence] for f in result.findings]
                          + [result.metadata, result.checks_run, result.checks_skipped]
                          + logs.output)
        self.assertNotIn(token, dump)
        self.assertIn("[canary]", json.dumps(result.metadata["test_value_visit"]["errors"]))

    def test_new_test_values_per_scan(self):
        urls = []
        for _ in range(2):
            calls, fake = self.fake_capture()
            with mock.patch.object(browser, "capture_page", side_effect=fake):
                PrivacyDataLeaksScanner().run(_Target(PAGE))
            urls.append(calls[1][0])
        self.assertNotEqual(urls[0], urls[1])

    def test_test_values_dropped_by_redirect(self):
        _calls, fake = self.fake_capture(["https://www.facebook.com/tr?dl={page}"], drop_query=True)
        with mock.patch.object(browser, "capture_page", side_effect=fake):
            result = PrivacyDataLeaksScanner().run(_Target(PAGE))
        self.assertEqual(result.findings, [])
        self.assertFalse(result.metadata["test_value_visit"]["test_values_kept_in_address"])

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
    def test_lab_mode_contacts_lab_host_only(self):
        calls, fake = self.fake_capture()
        with mock.patch.object(browser, "capture_page", side_effect=fake):
            PrivacyDataLeaksScanner().run(_Target("http://privacy-lab/leaky/"))
        self.assertEqual(calls[0][1]["allowed_hosts"], ["privacy-lab"])
        self.assertEqual(calls[1][1]["allowed_hosts"], ["privacy-lab"])

    def test_browser_unavailable_fails_closed_with_coverage(self):
        with mock.patch.object(browser, "capture_page",
                               side_effect=browser.BrowserUnavailable("no sandbox")):
            with self.assertRaises(ScannerRunError) as ctx:
                PrivacyDataLeaksScanner().run(_Target(PAGE))
        self.assertEqual({s["check"] for s in ctx.exception.checks_skipped}, set(leaks.CHECKS))

    def test_registered_as_passive(self):
        from scanners.registry import scanners

        self.assertIs(scanners.get("privacy-data-leaks"), PrivacyDataLeaksScanner)
        self.assertFalse(PrivacyDataLeaksScanner.is_active)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False, BROWSER_SCANS="local")
class WorkerTests(TestCase):
    def test_stored_scan_contains_no_test_value(self):
        holder = {}

        def capture_page(url, *, inspector=None, **kwargs):
            if "mw-canary-" not in url:
                return natural()
            holder["url"] = url
            inspector("https://www.facebook.com/tr?dl=" + quote(url, safe=""), "GET", None)
            return canary_capture(final_url=browser.sanitize_url(url))

        user = get_user_model().objects.create_user("leaks", password="x")
        target = Target.objects.create(kind=Target.Kind.URL, value=PAGE)
        scan = Scan.objects.create(target=target, scanner="privacy-data-leaks", user=user)
        with mock.patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"]), \
                mock.patch.object(browser, "capture_page", side_effect=capture_page):
            run_scan(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.SUCCEEDED, scan.error)
        token = holder["url"].split("mw-canary-", 1)[1][:12]
        stored = json.dumps([[f.title, f.description, f.location, f.evidence]
                             for f in scan.findings.all()]
                            + [scan.coverage, scan.metadata], default=str)
        self.assertNotIn(token, stored)
        self.assertEqual([f.code for f in scan.findings.all()],
                         ["privacy-data-leaks.page-url-sent-to-third-party"])
