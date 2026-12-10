"""Strictly necessary cookie list (scanners/data/cookies/necessary_cookies.json)."""

import json
from urllib.parse import urlsplit

from django.test import SimpleTestCase

from scanners import necessary_cookies
from scanners.necessary_cookies import (NecessaryCookieDataError, load_necessary_cookies,
                                        parse_necessary_data)
from scanners.tracker_data import load_tracker_data

#: Each provider's own documentation host (never a third-party cookie list).
VENDOR_DOC_HOSTS = {
    "developers.cloudflare.com", "docs.aws.amazon.com", "learn.microsoft.com",
    "docs.djangoproject.com", "laravel.com", "craftcms.com", "developer.wordpress.org",
    "woocommerce.com", "www.shopify.com",
}


def entry(**kwargs):
    item = {"pattern": "__cf_bm", "provider": "Cloudflare", "purpose": "security",
            "source": "https://developers.cloudflare.com/x"}
    item.update(kwargs)
    return {"schema_version": 1, "generated_at": "2026-12-10", "necessary_cookies": [item]}


class ShippedListTests(SimpleTestCase):
    def setUp(self):
        self.necessary = load_necessary_cookies()

    def test_infrastructure_and_framework_cookies_are_necessary(self):
        cases = {
            "__cf_bm": "security", "cf_clearance": "security", "cf_chl_rc_i": "security",
            "__cfruid": "security", "_cfuvid": "security", "__cflb": "load balancing",
            "AWSALB": "load balancing", "AWSALBCORS": "load balancing",
            "AWSALBTG": "load balancing", "AWSALBAPP-0": "load balancing",
            "awsalb": "load balancing", "ARRAffinity": "load balancing",
            "csrftoken": "security", "XSRF-TOKEN": "security",
            "woocommerce_cart_hash": "shopping cart", "_shopify_essential": "website function",
            "sessionid": "login", "PHPSESSID": "login", "laravel_session": "login",
            "wordpress_logged_in_0123abcd": "login", "wp_woocommerce_session_abc": "login",
            "SESSION": "login", "fe_typo_user": "login", "CraftSessionId": "login",
            ".AspNetCore.Identity.Application": "login",
        }
        for name, purpose in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.necessary.match(name)[1], purpose)

    def test_trackers_and_generic_names_are_not_necessary(self):
        for name in ("_ga", "_fbp", "_gcl_au", "uid", "id", "token", "user", "visitor",
                     "MUID", "NID", "IDE", "_hjSessionUser_1", "intercom-id-abc", ""):
            with self.subTest(name=name):
                self.assertIsNone(self.necessary.match(name))

    def test_no_necessary_name_is_in_the_tracker_catalogue(self):
        catalogue = load_tracker_data()
        data = json.loads(necessary_cookies.DATA_PATH.read_text(encoding="utf-8"))
        for item in data["necessary_cookies"]:
            name = item["pattern"].rstrip("*").lstrip("*")
            with self.subTest(pattern=item["pattern"]):
                self.assertIsNone(catalogue.match_cookie(name))

    def test_every_entry_cites_the_providers_own_documentation(self):
        data = json.loads(necessary_cookies.DATA_PATH.read_text(encoding="utf-8"))
        for item in data["necessary_cookies"]:
            with self.subTest(pattern=item["pattern"]):
                self.assertIn(urlsplit(item["source"]).hostname, VENDOR_DOC_HOSTS)

    def test_generic_names_count_only_first_party(self):
        for name in ("cart", "cart_currency", "localization", "sessionid", "session",
                     "frontend", "myapp_session"):
            with self.subTest(name=name):
                self.assertIsNotNone(self.necessary.match(name))
                self.assertIsNone(self.necessary.match(name, first_party=False))
        for name in ("__cf_bm", "cf_clearance", "AWSALB", "ARRAffinity"):
            with self.subTest(name=name):
                self.assertIsNotNone(self.necessary.match(name, first_party=False))

    def test_generic_names_are_marked_first_party_only(self):
        data = json.loads(necessary_cookies.DATA_PATH.read_text(encoding="utf-8"))
        flagged = {item["pattern"] for item in data["necessary_cookies"]
                   if item.get("first_party_only")}
        self.assertEqual(flagged, {"cart", "cart_currency", "localization"})

    def test_without_session_names_only_the_list_counts(self):
        bare = load_necessary_cookies(with_session_names=False)
        self.assertIsNone(bare.match("sessionid"))
        self.assertIsNotNone(bare.match("csrftoken"))


class ParseTests(SimpleTestCase):
    def test_valid_entry(self):
        self.assertEqual(parse_necessary_data(entry()).match("__CF_BM"),
                         ("Cloudflare", "security"))

    def test_prefix_and_suffix_patterns(self):
        data = entry(pattern="cf_chl_*")
        data["necessary_cookies"].append({"pattern": "*_lb", "provider": "Example",
                                          "purpose": "load balancing",
                                          "source": "https://example.com/doc"})
        parsed = parse_necessary_data(data)
        self.assertIsNotNone(parsed.match("cf_chl_rc_m"))
        self.assertIsNotNone(parsed.match("app_lb"))
        self.assertIsNone(parsed.match("cf_chl"))

    def test_first_party_only_flag(self):
        parsed = parse_necessary_data(entry(pattern="cart", first_party_only=True))
        self.assertIsNotNone(parsed.match("cart"))
        self.assertIsNone(parsed.match("cart", first_party=False))
        self.assertIsNotNone(parse_necessary_data(entry()).match("__cf_bm", first_party=False))

    def test_bad_files_are_refused(self):
        bad = [entry(first_party_only="yes"), entry(first_party_only=1),
            None, [], {"schema_version": 2}, entry(pattern="bad name"), entry(pattern="a*b"),
            entry(pattern="*"), entry(purpose="tracking"), entry(source="http://x.example"),
            entry(provider=""), {**entry(), "extra": 1}, {**entry(), "necessary_cookies": []},
            {**entry(), "generated_at": "10.12.2026"},
        ]
        missing_source = entry()
        del missing_source["necessary_cookies"][0]["source"]
        bad.append(missing_source)
        for data in bad:
            with self.subTest(data=data):
                with self.assertRaises(NecessaryCookieDataError):
                    parse_necessary_data(data)

    def test_unreadable_file_is_refused(self):
        with self.assertRaises(NecessaryCookieDataError):
            load_necessary_cookies(necessary_cookies.DATA_PATH.with_name("missing.json"))
