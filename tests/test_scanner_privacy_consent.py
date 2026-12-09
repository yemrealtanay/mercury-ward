"""privacy-consent scanner (S4-02): analysis, coverage, data files (no network, no browser).

The analysis reads ``browser.PageCapture`` objects, so these tests build them
by hand. The click rules themselves run in a real browser in
``tests/test_consent_browser.py`` (worker container).
"""

import json
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, override_settings

from scanners import browser, consent_data, privacy_consent
from scanners.base import ScannerRunError
from scanners.browser import (BannerInfo, CapturedCookie, CapturedRequest, ConsentInteraction,
                              PageCapture)
from scanners.consent_data import ConsentDataError, load_consent_data, normalise_label
from scanners.privacy_consent import PrivacyConsentScanner, analyse
from scanners.tracker_data import load_tracker_data

SITE = "www.shop.example.co.uk"
URL = f"https://{SITE}/"


def req(url, *, phase=0, outcome="fetched", rtype="script"):
    return CapturedRequest(url=url, method="GET", resource_type=rtype, host=browser.url_host(url),
                           frame="main", outcome=outcome, status=200 if outcome == "fetched" else None,
                           phase=phase)


def cookie(name, domain=SITE):
    return CapturedCookie(name=name, domain=domain, path="/", session=False, expires_days=30,
                          http_only=False, secure=True, same_site="Lax", set_by="script")


def banner(*roles, cmp=""):
    labels = {"reject": "reject all", "accept": "accept all", "settings": "manage settings",
              "save": "save choices"}
    return BannerInfo(found=True, cmp=cmp, detected_by="cmp-catalogue" if cmp else "heuristic",
                      frame="main", buttons=[{"role": r, "label": labels[r]} for r in roles])


def run(strategy, *, first_layer=None, requests=(), cookies=(), clicks=(), decision_phase=None,
        stopped="", stop_detail="", second_layer=None, before=()):
    cap = PageCapture(requested_url=URL, final_url=URL, status_code=200, network_idle=True)
    cap.requests = [req(URL, rtype="document")] + list(requests)
    cap.cookies = list(cookies)
    cap.consent = ConsentInteraction(
        strategy=strategy, first_layer=first_layer or BannerInfo(), second_layer=second_layer,
        clicks=list(clicks), decision_phase=decision_phase, stopped=stopped,
        stop_detail=stop_detail, cookies_before_decision=list(before))
    return cap


def three(first_layer, *, reject=None, accept=None, first_requests=(), first_cookies=()):
    return {
        "none": run("none", first_layer=first_layer, requests=first_requests,
                    cookies=first_cookies),
        "reject": reject or run("reject", first_layer=first_layer,
                                clicks=[{"role": "reject", "label": "reject all", "layer": "1"}],
                                decision_phase=1),
        "accept": accept or run("accept", first_layer=first_layer,
                                clicks=[{"role": "accept", "label": "accept all", "layer": "1"}],
                                decision_phase=1),
    }


PIXEL = "https://www.facebook.com/tr?id&ev"
HOTJAR = "https://static.hotjar.com/c/hotjar-1.js?sv"
GA = "https://www.google-analytics.com/g/collect?v&tid"


def all_codes_captures():
    """Captures that together make every finding code (see test_explanations)."""
    ignores = three(banner("reject", "accept"), reject=run(
        "reject", first_layer=banner("reject", "accept"),
        clicks=[{"role": "reject", "label": "reject all", "layer": "1"}], decision_phase=1,
        requests=[req(PIXEL, phase=1, rtype="image"), req(HOTJAR, phase=1), req(GA, phase=1)]))
    no_reject = three(banner("accept", "settings"), reject=run(
        "reject", first_layer=banner("accept", "settings"), stopped=browser.STOP_NAVIGATION,
        clicks=[{"role": "settings", "label": "manage settings", "layer": "1"}]))
    no_banner = three(BannerInfo(), first_requests=[req(PIXEL, rtype="image")])
    return [ignores, no_reject, no_banner]


class AnalyseTests(SimpleTestCase):
    def setUp(self):
        self.catalogue = load_tracker_data()
        self.consent = load_consent_data()

    def analyse(self, captures):
        return analyse(captures, self.catalogue, self.consent, site_host=SITE)

    def codes(self, captures):
        return [f.code for f in self.analyse(captures)["findings"]]

    def test_good_banner_gives_no_finding(self):
        accept = run("accept", first_layer=banner("reject", "accept"), decision_phase=1,
                     clicks=[{"role": "accept", "label": "accept all", "layer": "1"}],
                     requests=[req(PIXEL, phase=1, rtype="image")])
        outcome = self.analyse(three(banner("reject", "accept"), accept=accept))
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["checks_run"], privacy_consent.CHECKS)
        after_accept = outcome["metadata"]["runs"]["after_accept"]
        self.assertEqual([v["vendor"] for v in after_accept["trackers_after_click"]], ["Meta Pixel"])

    def test_trackers_after_reject_and_analytics_and_replay(self):
        [ignores, _, _] = all_codes_captures()
        outcome = self.analyse(ignores)
        by_code = {f.code: f for f in outcome["findings"]}
        self.assertEqual(set(by_code), {"privacy-consent.trackers-after-reject",
                                        "privacy-consent.analytics-after-reject",
                                        "privacy-consent.session-replay-in-use"})
        high = by_code["privacy-consent.trackers-after-reject"]
        self.assertEqual(high.severity, "high")
        self.assertEqual({v["vendor"] for v in high.evidence["trackers"]}, {"Meta Pixel", "Hotjar"})
        self.assertEqual(by_code["privacy-consent.analytics-after-reject"].severity, "low")
        self.assertIn("Data (Use and Access) Act 2025",
                      by_code["privacy-consent.analytics-after-reject"].description)
        replay = by_code["privacy-consent.session-replay-in-use"]
        self.assertEqual(replay.severity, "info")
        self.assertEqual(replay.evidence["vendors"][0]["runs"], ["after_reject"])
        self.assertIn("privacy notice", replay.description)

    def test_trackers_before_the_click_are_not_after_reject(self):
        reject = run("reject", first_layer=banner("reject", "accept"), decision_phase=1,
                     clicks=[{"role": "reject", "label": "reject all", "layer": "1"}],
                     requests=[req(PIXEL, phase=0, rtype="image")],
                     cookies=[cookie("_fbp")], before=[("_fbp", SITE)])
        self.assertEqual(self.codes(three(banner("reject", "accept"), reject=reject)), [])

    def test_cookie_set_after_reject_counts(self):
        reject = run("reject", first_layer=banner("reject", "accept"), decision_phase=1,
                     clicks=[{"role": "reject", "label": "reject all", "layer": "1"}],
                     cookies=[cookie("_fbp"), cookie("lab_consent")], before=[])
        outcome = self.analyse(three(banner("reject", "accept"), reject=reject))
        [finding] = outcome["findings"]
        self.assertEqual(finding.code, "privacy-consent.trackers-after-reject")
        self.assertEqual(finding.evidence["cookie_names_after_reject"], ["_fbp", "lab_consent"])

    def test_no_reject_on_first_layer(self):
        second = banner("save")
        reject = run("reject", first_layer=banner("accept", "settings"), decision_phase=2,
                     second_layer=second,
                     clicks=[{"role": "settings", "label": "manage settings", "layer": "1"},
                             {"role": "save", "label": "save choices", "layer": "2"}])
        outcome = self.analyse(three(banner("accept", "settings"), reject=reject))
        [finding] = outcome["findings"]
        self.assertEqual((finding.code, finding.severity),
                         ("privacy-consent.no-reject-first-layer", "medium"))
        self.assertEqual(finding.evidence["reject_in_settings"],
                         "no: the settings offer only to save choices")
        self.assertIn("second-layer-choices", {s["check"] for s in outcome["checks_skipped"]})

    def test_no_banner_with_trackers(self):
        outcome = self.analyse(three(BannerInfo(), first_requests=[req(PIXEL, rtype="image")],
                                     reject=run("reject", stopped=browser.STOP_NO_BANNER),
                                     accept=run("accept", stopped=browser.STOP_NO_BANNER)))
        [finding] = outcome["findings"]
        self.assertEqual((finding.code, finding.severity),
                         ("privacy-consent.trackers-without-banner", "high"))
        self.assertIn("could not find", finding.description)
        self.assertIn("does not prove there is none", finding.description)
        skipped = {s["check"] for s in outcome["checks_skipped"]}
        self.assertTrue({"after-reject", "after-accept", "reject-on-first-layer"} <= skipped)

    def test_no_banner_and_only_analytics_is_not_this_scanners_finding(self):
        outcome = self.analyse(three(BannerInfo(), first_requests=[req(GA)],
                                     reject=run("reject", stopped=browser.STOP_NO_BANNER),
                                     accept=run("accept", stopped=browser.STOP_NO_BANNER)))
        self.assertEqual(outcome["findings"], [])

    def test_consent_tool_loaded_but_banner_not_found_is_incomplete(self):
        outcome = self.analyse(three(BannerInfo(), first_requests=[
            req(PIXEL, rtype="image"), req("https://cdn.cookielaw.org/scripttemplates/otSDKStub.js")],
            reject=run("reject", stopped=browser.STOP_NO_BANNER),
            accept=run("accept", stopped=browser.STOP_NO_BANNER)))
        [finding] = outcome["findings"]
        self.assertEqual(finding.code, "privacy-consent.consent-check-incomplete")
        self.assertIn("OneTrust", finding.description)

    def test_navigation_click_failure_and_time_are_incomplete(self):
        for stopped in (browser.STOP_NAVIGATION, browser.STOP_CLICK_FAILED, browser.STOP_TIME):
            with self.subTest(stopped=stopped):
                reject = run("reject", first_layer=banner("reject", "accept"), stopped=stopped,
                             clicks=[{"role": "reject", "label": "reject all", "layer": "1"}],
                             requests=[req(PIXEL, phase=1, rtype="image")])
                outcome = self.analyse(three(banner("reject", "accept"), reject=reject))
                [finding] = outcome["findings"]
                self.assertEqual((finding.code, finding.severity),
                                 ("privacy-consent.consent-check-incomplete", "info"))
                reasons = {s["check"]: s["reason"] for s in outcome["checks_skipped"]}
                self.assertIn("not checked", reasons["after-reject"])
                self.assertNotIn("after-reject", outcome["checks_run"])

    def test_evidence_is_short_and_has_no_values(self):
        outcome = self.analyse(all_codes_captures()[0])
        dump = json.dumps([f.evidence for f in outcome["findings"]] + [outcome["metadata"]])
        self.assertNotIn("<", dump)  # no HTML
        for finding in outcome["findings"]:
            self.assertNotIn("value", json.dumps(finding.evidence).lower())

    def test_labels_are_capped(self):
        long = BannerInfo(found=True, buttons=[{"role": "accept", "label": "x" * 60}] * 5)
        outcome = self.analyse(three(long))
        [finding] = [f for f in outcome["findings"]
                     if f.code == "privacy-consent.no-reject-first-layer"]
        self.assertLessEqual(len(finding.evidence["first_layer_buttons"]), 5)

    def test_wording_is_not_legal_advice(self):
        for captures in all_codes_captures():
            for finding in self.analyse(captures)["findings"]:
                text = finding.description.lower()
                self.assertNotRegex(text, r"\b(illegal|unlawful|you are breaking|violat)", finding.code)

    def test_coverage_always_names_limits(self):
        skipped = {s["check"] for s in self.analyse(three(banner("reject", "accept")))["checks_skipped"]}
        self.assertTrue({"other-pages", "banner-detection:limits"} <= skipped)


# ---------------------------------------------------------------------------
# Data files
# ---------------------------------------------------------------------------

class ConsentDataTests(SimpleTestCase):
    def setUp(self):
        consent_data.clear_cache()
        self.addCleanup(consent_data.clear_cache)

    def test_repo_files_load(self):
        data = load_consent_data()
        names = {c.name for c in data.cmps}
        for expected in ("OneTrust", "Cookiebot", "CookieYes", "Didomi", "Quantcast Choice",
                         "TrustArc", "Usercentrics", "Complianz", "Termly", "Osano", "iubenda",
                         "Civic Cookie Control", "CookieScript", "Silktide Consent Manager",
                         "Borlabs Cookie"):
            self.assertIn(expected, names)
        self.assertEqual(data.cmp_for_host("cc.cdn.civiccomputing.com").name,
                         "Civic Cookie Control")
        self.assertEqual(data.cmp_for_host("cdn.cookie-script.com").name, "CookieScript")
        # Only consent buttons: no selector names a form, a purchase or a login.
        unsafe = ("submit", "buy", "cart", "checkout", "sign", "login", "log-in", "search",
                  "subscribe", "newsletter", "form", "pay")
        for cmp in data.cmps:
            for role, selectors in cmp.buttons.items():
                for selector in selectors:
                    for word in unsafe:
                        self.assertNotIn(word, selector.lower(), (cmp.id, role, selector))
        self.assertTrue(data.seed_data)
        self.assertEqual(data.role_for_label("  Reject ALL! "), "reject")
        self.assertEqual(data.role_for_label("Accept only necessary"), "reject")
        self.assertEqual(data.role_for_label("Manage settings"), "settings")
        self.assertEqual(data.role_for_label("Save choices"), "save")
        self.assertIsNone(data.role_for_label("Reject all shoes"))  # exact labels only
        self.assertEqual(data.cmp_for_host("cdn.cookielaw.org").name, "OneTrust")
        self.assertIsNone(data.cmp_for_host("cookielaw.org.evil.example"))
        rules = data.browser_rules()
        self.assertEqual(set(rules), {"cmps", "texts", "keywords", "max_label"})

    def test_normalise_label(self):
        self.assertEqual(normalise_label("  Accept\n  all  cookies. "), "accept all cookies")
        self.assertEqual(normalise_label("« No, thanks »"), "no, thanks")

    def _write(self, tmp, cmps=None, texts=None):
        base_cmps = json.loads(consent_data.CMPS_PATH.read_text(encoding="utf-8"))
        base_texts = json.loads(consent_data.TEXTS_PATH.read_text(encoding="utf-8"))
        c, t = Path(tmp) / "cmps.json", Path(tmp) / "texts.json"
        c.write_text(cmps if isinstance(cmps, str) else json.dumps(cmps or base_cmps), encoding="utf-8")
        t.write_text(texts if isinstance(texts, str) else json.dumps(texts or base_texts),
                     encoding="utf-8")
        return c, t, base_cmps, base_texts

    def test_broken_files_fail_safely(self):
        import tempfile

        base_cmps = json.loads(consent_data.CMPS_PATH.read_text(encoding="utf-8"))
        base_texts = json.loads(consent_data.TEXTS_PATH.read_text(encoding="utf-8"))

        def mutate_cmp(**changes):
            doc = json.loads(json.dumps(base_cmps))
            doc["cmps"][0].update(changes)
            return doc

        def mutate_texts(role, labels):
            doc = json.loads(json.dumps(base_texts))
            doc["buttons"][role] = labels
            return doc

        cases = [
            ("{not json", None),
            (mutate_cmp(containers=["div<script>"]), None),
            (mutate_cmp(containers=[]), None),
            (mutate_cmp(source="http://insecure.example/"), None),
            (mutate_cmp(hosts=["Not A Host"]), None),
            (mutate_cmp(extra="x"), None),
            ({**base_cmps, "schema_version": 2}, None),
            (None, mutate_texts("accept", ["Accept All"])),        # not normalised
            (None, mutate_texts("accept", ["reject all"])),        # duplicate across roles
            (None, mutate_texts("save", [])),
            (None, "[]"),
        ]
        for cmps, texts in cases:
            with self.subTest(cmps=str(cmps)[:40], texts=str(texts)[:40]):
                with tempfile.TemporaryDirectory() as tmp:
                    c, t, _, _ = self._write(tmp, cmps, texts)
                    consent_data.clear_cache()
                    with self.assertRaises(ConsentDataError):
                        load_consent_data(c, t)
        with self.assertRaises(ConsentDataError):
            load_consent_data(Path("/does/not/exist.json"))

    def test_scanner_fails_before_any_page_load_on_broken_data(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "cmps.json"
            bad.write_text("{broken", encoding="utf-8")
            scanner = PrivacyConsentScanner()
            scanner.cmps_path = bad
            with mock.patch.object(browser, "capture_consent_runs") as capture:
                with self.assertRaises(ScannerRunError):
                    scanner.run(_Target("https://www.example.com/"))
                capture.assert_not_called()


class _Target:
    def __init__(self, value):
        self.value = value
        self.kind = "url"


class ScannerRunTests(SimpleTestCase):
    def test_browser_unavailable_fails_closed_with_coverage(self):
        with mock.patch.object(browser, "capture_consent_runs",
                               side_effect=browser.BrowserUnavailable("no sandbox")):
            with self.assertRaises(ScannerRunError) as ctx:
                PrivacyConsentScanner().run(_Target("https://www.example.com/"))
        self.assertEqual({s["check"] for s in ctx.exception.checks_skipped},
                         set(privacy_consent.CHECKS))

    def test_runs_are_three_strategies_and_lab_mode(self):
        captures = list(three(banner("reject", "accept")).values())
        with mock.patch.object(browser, "capture_consent_runs", return_value=captures) as capture:
            with override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True):
                result = PrivacyConsentScanner().run(_Target("http://privacy-lab/good/"))
        _, kwargs = capture.call_args
        self.assertEqual(kwargs["allowed_hosts"], ["privacy-lab"])
        self.assertEqual(kwargs["total_seconds"], 120)
        self.assertEqual(set(result.metadata["runs"]), {"first_visit", "after_reject", "after_accept"})
        with mock.patch.object(browser, "capture_consent_runs", return_value=captures) as capture:
            PrivacyConsentScanner().run(_Target("https://www.example.com/"))
        self.assertIsNone(capture.call_args[1]["allowed_hosts"])

    def test_page_not_loaded_is_an_error(self):
        empty = PageCapture(requested_url=URL, errors=["page not loaded: request failed"])
        with mock.patch.object(browser, "capture_consent_runs", return_value=[empty]):
            with self.assertRaises(ScannerRunError):
                PrivacyConsentScanner().run(_Target("https://www.example.com/"))

    def test_is_passive_and_registered(self):
        from scanners.registry import scanners

        self.assertFalse(PrivacyConsentScanner.is_active)
        self.assertIs(scanners.get("privacy-consent"), PrivacyConsentScanner)
