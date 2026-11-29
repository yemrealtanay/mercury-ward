"""Tracker catalogue: schema checks and matching rules (S4-01, no network)."""

import copy
import json
import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from scanners import tracker_data
from scanners.tracker_data import (
    TrackerDataError,
    load_tracker_data,
    parse_tracker_data,
)


def _doc(**overrides):
    doc = {
        "schema_version": 1,
        "generated_at": "2026-11-29",
        "seed_data": True,
        "trackers": [
            {"id": "ga", "vendor": "Google Analytics", "category": "analytics",
             "match": [{"host": "google-analytics.com"}],
             "cookies": ["_ga", "_ga_*"], "source": "https://example.com/ga"},
            {"id": "gtm", "vendor": "Google Tag Manager", "category": "tag_manager",
             "match": [{"host": "googletagmanager.com", "path": "/gtm.js"}],
             "cookies": [], "source": "https://example.com/gtm"},
            {"id": "gtag", "vendor": "Google tag", "category": "tag_manager",
             "match": [{"host": "googletagmanager.com", "path": "/gtag/*"}],
             "cookies": [], "source": "https://example.com/gtag"},
            {"id": "pixel", "vendor": "Meta Pixel", "category": "advertising",
             "match": [{"host": "connect.facebook.net", "path": "/*/fbevents.js"},
                       {"host": "facebook.com", "path": "/tr"}],
             "cookies": ["_fbp"], "source": "https://example.com/fb"},
        ],
    }
    doc.update(overrides)
    return doc


class RealCatalogueTests(SimpleTestCase):
    def test_repository_catalogue_loads_and_is_marked_seed(self):
        tracker_data.clear_cache()
        catalogue = load_tracker_data()
        self.assertTrue(catalogue.seed_data)
        self.assertGreaterEqual(len(catalogue.trackers), 20)
        categories = {t.category for t in catalogue.trackers}
        self.assertTrue({"analytics", "advertising", "session_replay", "tag_manager",
                         "social"} <= categories)
        for tracker in catalogue.trackers:
            self.assertTrue(tracker.source.startswith("https://"), tracker.id)

    def test_expected_vendors_are_present(self):
        catalogue = load_tracker_data()
        cases = {
            ("www.google-analytics.com", "/g/collect"): "google-analytics",
            ("region1.google-analytics.com", "/g/collect"): "google-analytics",
            ("www.googletagmanager.com", "/gtm.js"): "google-tag-manager",
            ("www.googletagmanager.com", "/gtag/js"): "google-tag",
            ("googleads.g.doubleclick.net", "/pagead/viewthroughconversion/1/"): "google-ads",
            ("www.google.com", "/pagead/1p-conversion/1/"): "google-ads",
            ("connect.facebook.net", "/en_US/fbevents.js"): "meta-pixel",
            ("www.facebook.com", "/tr"): "meta-pixel",
            ("connect.facebook.net", "/en_GB/sdk.js"): "facebook-social",
            ("www.clarity.ms", "/tag/abc"): "microsoft-clarity",
            ("static.hotjar.com", "/c/hotjar-1.js"): "hotjar",
            ("snap.licdn.com", "/li.lms-analytics/insight.min.js"): "linkedin-insight",
            ("px.ads.linkedin.com", "/collect/"): "linkedin-insight",
            ("analytics.tiktok.com", "/i18n/pixel/events.js"): "tiktok-pixel",
            ("static.ads-twitter.com", "/uwt.js"): "x-pixel",
            ("platform.twitter.com", "/widgets.js"): "x-embeds",
            ("js.hs-scripts.com", "/123.js"): "hubspot",
            ("cdn.matomo.cloud", "/x.matomo.cloud/matomo.js"): "matomo",
            ("plausible.io", "/js/script.js"): "plausible",
            ("cdn.usefathom.com", "/script.js"): "fathom",
            ("www.youtube.com", "/embed/abc"): "youtube-embed",
        }
        for (host, path), expected in cases.items():
            with self.subTest(host=host, path=path):
                tracker = catalogue.match_host(host, path)
                self.assertIsNotNone(tracker)
                self.assertEqual(tracker.id, expected)

    def test_cookie_names(self):
        catalogue = load_tracker_data()
        cases = {"_ga": "google-analytics", "_ga_ABC123": "google-analytics",
                 "_gid": "google-analytics", "_fbp": "meta-pixel", "_gcl_au": "google-ads",
                 "_clck": "microsoft-clarity", "_hjSessionUser_123": "hotjar",
                 "_pk_id.1.abcd": "matomo", "__hstc": "hubspot", "_ttp": "tiktok-pixel",
                 "OptanonConsent": "onetrust"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(catalogue.match_cookie(name).id, expected)
        for name in ("sessionid", "csrftoken", "PHPSESSID", "ga", "_g", "lab_pref"):
            with self.subTest(name=name):
                self.assertIsNone(catalogue.match_cookie(name))


class MatchingTests(SimpleTestCase):
    def setUp(self):
        self.catalogue = parse_tracker_data(_doc())

    def test_host_and_subdomains_match(self):
        for host in ("google-analytics.com", "www.google-analytics.com",
                     "a.b.google-analytics.com", "WWW.Google-Analytics.COM."):
            with self.subTest(host=host):
                self.assertEqual(self.catalogue.match_host(host, "/").id, "ga")

    def test_false_positive_hosts_do_not_match(self):
        for host in ("google-analytics-fan.example", "evilgoogle-analytics.com",
                     "google-analytics.com.evil.example", "notgoogle-analytics.com",
                     "google-analytics.co", "googleanalytics.com", "", "facebook.net"):
            with self.subTest(host=host):
                self.assertIsNone(self.catalogue.match_host(host, "/"))

    def test_path_rules(self):
        self.assertEqual(self.catalogue.match_host("www.googletagmanager.com", "/gtm.js").id, "gtm")
        self.assertEqual(self.catalogue.match_host("www.googletagmanager.com", "/gtag/js").id, "gtag")
        self.assertIsNone(self.catalogue.match_host("www.googletagmanager.com", "/other.js"))
        self.assertEqual(self.catalogue.match_host("connect.facebook.net",
                                                   "/en_US/fbevents.js").id, "pixel")
        self.assertIsNone(self.catalogue.match_host("connect.facebook.net", "/en_US/sdk.js"))
        self.assertEqual(self.catalogue.match_host("www.facebook.com", "/tr").id, "pixel")
        self.assertIsNone(self.catalogue.match_host("www.facebook.com", "/tracking"))

    def test_cookie_patterns(self):
        self.assertEqual(self.catalogue.match_cookie("_ga").id, "ga")
        self.assertEqual(self.catalogue.match_cookie("_ga_XYZ").id, "ga")
        self.assertIsNone(self.catalogue.match_cookie("_gat"))
        self.assertIsNone(self.catalogue.match_cookie("_gax"))
        self.assertIsNone(self.catalogue.match_cookie("x_ga"))
        self.assertEqual(self.catalogue.match_cookie("_fbp").id, "pixel")
        self.assertIsNone(self.catalogue.match_cookie("_fbpx"))


class BrokenCatalogueTests(SimpleTestCase):
    def assert_broken(self, doc, fragment=""):
        with self.assertRaises(TrackerDataError) as ctx:
            parse_tracker_data(doc)
        if fragment:
            self.assertIn(fragment, str(ctx.exception))

    def test_schema_errors(self):
        base = _doc()
        cases = []
        cases.append(("not an object", []))
        cases.append(("schema_version", {**base, "schema_version": 2}))
        cases.append(("generated_at", {**base, "generated_at": "yesterday"}))
        cases.append(("seed_data", {**base, "seed_data": "yes"}))
        cases.append(("unknown keys", {**base, "extra": 1}))
        cases.append(("trackers", {**base, "trackers": []}))
        for fragment, mutate in (
            ("category", lambda t: t.update(category="marketing")),
            ("host", lambda t: t.update(match=[{"host": "*.google.com"}])),
            ("host", lambda t: t.update(match=[{"host": "localhost"}])),
            ("path", lambda t: t.update(match=[{"host": "a.com", "path": "/x?y=1"}])),
            ("path", lambda t: t.update(match=[{"host": "a.com", "path": "relative"}])),
            ("'id'", lambda t: t.update(id="Bad Id")),
            ("source", lambda t: t.update(source="http://insecure.example")),
            ("cookies", lambda t: t.update(cookies=["*"])),
            ("cookies", lambda t: t.update(cookies=["bad name"])),
            ("unknown keys", lambda t: t.update(colour="red")),
            ("at least one", lambda t: t.update(match=[], cookies=[])),
        ):
            doc = copy.deepcopy(base)
            mutate(doc["trackers"][0])
            cases.append((fragment, doc))
        dup = copy.deepcopy(base)
        dup["trackers"].append(copy.deepcopy(dup["trackers"][0]))
        cases.append(("duplicate", dup))
        for fragment, doc in cases:
            with self.subTest(fragment=fragment):
                self.assert_broken(doc, fragment if fragment != "not an object" else "")

    def test_file_errors(self):
        tmp = Path(tempfile.mkdtemp())
        missing = tmp / "missing.json"
        with self.assertRaises(TrackerDataError):
            load_tracker_data(missing)
        bad_json = tmp / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        with self.assertRaises(TrackerDataError):
            load_tracker_data(bad_json)
        too_big = tmp / "big.json"
        too_big.write_bytes(b" " * (tracker_data.MAX_FILE_BYTES + 1))
        with self.assertRaises(TrackerDataError):
            load_tracker_data(too_big)
        good = tmp / "good.json"
        good.write_text(json.dumps(_doc()), encoding="utf-8")
        self.assertEqual(len(load_tracker_data(good).trackers), 4)
