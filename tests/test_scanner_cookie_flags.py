"""cookie-flags scanner (S4-02): Set-Cookie parsing and flags (no network, no browser)."""

import json
import socket
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from scanners import cookie_flags, netguard
from scanners.base import ScannerRunError
from scanners.cookie_flags import (CookieDataError, CookieFlagsScanner, analyse,
                                   cookies_from_hops, load_session_names, parse_set_cookie)
from scanners.netguard import SafeResponse

SITE = "www.shop.example.co.uk"
SECRET_VALUES = ("SECRETSESSIONVALUE", "WIDGETVALUE42", "PREFVALUE", "OTHERSITEVALUE")


def codes(findings):
    return [f.code for f in findings]


class ParseTests(SimpleTestCase):
    def test_value_is_dropped_and_flags_are_case_insensitive(self):
        c = parse_set_cookie("PHPSESSID=SECRETSESSIONVALUE; path=/; SECURE; httponly; SameSite=STRICT",
                             host=SITE, https=True)
        self.assertEqual((c.name, c.secure, c.http_only, c.same_site), ("PHPSESSID", True, True, "strict"))
        self.assertFalse(hasattr(c, "value"))
        self.assertNotIn("SECRETSESSIONVALUE", repr(c))

    def test_samesite_values_and_deletions(self):
        now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        self.assertEqual(parse_set_cookie("a=1; SameSite=None", host=SITE, https=True).same_site, "none")
        self.assertEqual(parse_set_cookie("a=1; SameSite=weird", host=SITE, https=True).same_site,
                         "invalid")
        self.assertEqual(parse_set_cookie("a=1", host=SITE, https=True).same_site, "")
        self.assertTrue(parse_set_cookie("a=; Max-Age=0", host=SITE, https=True).deletes)
        self.assertTrue(parse_set_cookie("a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", host=SITE,
                                         https=True, now=now).deletes)
        self.assertFalse(parse_set_cookie("a=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT", host=SITE,
                                          https=True, now=now).deletes)
        self.assertFalse(parse_set_cookie("a=1; Expires=garbage", host=SITE, https=True).deletes)

    def test_malformed_lines_are_ignored(self):
        for line in ("", "novalue", "=onlyvalue", ";;", "x" * 200 + "=1"):
            with self.subTest(line=line[:20]):
                self.assertIsNone(parse_set_cookie(line, host=SITE, https=True))

    def test_multiple_set_cookie_lines_and_hops(self):
        hops = [
            ("http://www.shop.example.co.uk/", [
                ("Location", "https://www.shop.example.co.uk/"),
                ("Set-Cookie", "early=1; Path=/")]),
            ("https://www.shop.example.co.uk/", [
                ("Content-Type", "text/html"),
                ("set-cookie", "PHPSESSID=SECRETSESSIONVALUE; Path=/; Secure"),
                ("SET-COOKIE", "widget=WIDGETVALUE42; SameSite=None"),
                ("Set-Cookie", "pref=PREFVALUE; Secure; HttpOnly; SameSite=Lax\nfolded=1; Secure; SameSite=Lax")]),
        ]
        cookies = cookies_from_hops(hops)
        self.assertEqual([c.name for c in cookies], ["early", "PHPSESSID", "widget", "pref", "folded"])
        self.assertEqual([c.https for c in cookies], [False, True, True, True, True])


class AnalyseTests(SimpleTestCase):
    def setUp(self):
        self.names = load_session_names()

    def analyse(self, lines, *, https=True, host=SITE):
        cookies = [parse_set_cookie(line, host=host, https=https) for line in lines]
        return analyse([c for c in cookies if c], self.names, site_host=SITE, https_site=https,
                       url=f"https://{SITE}/")

    def test_every_code(self):
        outcome = self.analyse([
            "PHPSESSID=SECRETSESSIONVALUE; Path=/",
            "widget=WIDGETVALUE42; SameSite=None",
            "ok=1; Secure; HttpOnly; SameSite=Lax",
        ])
        by_code = {f.code: f for f in outcome["findings"]}
        self.assertEqual(set(by_code), set(cookie_flags.FINDING_CODES))
        self.assertEqual([c["name"] for c in by_code["cookie-flags.missing-secure"].evidence["cookies"]],
                         ["PHPSESSID", "widget"])
        self.assertEqual(by_code["cookie-flags.session-cookie-without-httponly"].evidence["cookies"],
                         [{"name": "PHPSESSID", "missing": "HttpOnly", "set_by_host": SITE}])
        self.assertEqual(by_code["cookie-flags.missing-samesite"].severity, "low")
        for code in ("cookie-flags.missing-secure", "cookie-flags.session-cookie-without-httponly",
                     "cookie-flags.samesite-none-without-secure"):
            self.assertEqual(by_code[code].severity, "medium")

    def test_session_names_ignore_case_and_patterns(self):
        for name in ("phpsessid", "JSESSIONID", "sessionid", "ASP.NET_SessionId", "connect.sid",
                     "laravel_session", "myapp_session", "wordpress_logged_in_abc123",
                     "SESSabcdef", "ASPSESSIONIDQQ"):
            with self.subTest(name=name):
                self.assertTrue(self.names.matches(name))
        for name in ("_ga", "theme", "csrftoken", "lab_pref"):
            with self.subTest(name=name):
                self.assertFalse(self.names.matches(name))

    def test_http_site_skips_secure_check(self):
        outcome = self.analyse(["PHPSESSID=x; HttpOnly; SameSite=Lax"], https=False)
        self.assertEqual(outcome["findings"], [])

    def test_third_party_and_foreign_domain_are_ignored(self):
        outcome = self.analyse(["track=OTHERSITEVALUE"], host="ads.other.example")
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["metadata"]["ignored"]["third_party"], 1)
        outcome = self.analyse(["track=1; Domain=other.example"])
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["metadata"]["ignored"]["rejected_domain"], 1)
        # A parent domain of the site is first party.
        outcome = self.analyse(["PHPSESSID=1; Domain=.example.co.uk; Secure; SameSite=Lax"])
        self.assertEqual(codes(outcome["findings"]), ["cookie-flags.session-cookie-without-httponly"])

    def test_later_line_replaces_earlier_and_deletions_are_ignored(self):
        outcome = self.analyse(["a=1", "a=2; Secure; SameSite=Lax"])
        self.assertEqual(outcome["findings"], [])
        outcome = self.analyse(["gone=; Max-Age=0"])
        self.assertEqual(outcome["findings"], [])

    def test_no_value_in_any_output(self):
        outcome = self.analyse([
            "PHPSESSID=SECRETSESSIONVALUE; Path=/", "widget=WIDGETVALUE42; SameSite=None",
            "pref=PREFVALUE"])
        dump = json.dumps([[f.title, f.description, f.evidence] for f in outcome["findings"]]
                          + [outcome["metadata"]])
        for secret in SECRET_VALUES:
            self.assertNotIn(secret, dump)


class SessionDataTests(SimpleTestCase):
    def setUp(self):
        cookie_flags.clear_cache()
        self.addCleanup(cookie_flags.clear_cache)

    def test_broken_files_fail_safely(self):
        base = json.loads(cookie_flags.DATA_PATH.read_text(encoding="utf-8"))
        bad_docs = [
            "{oops",
            json.dumps({**base, "schema_version": 2}),
            json.dumps({**base, "session_cookies": []}),
            json.dumps({**base, "session_cookies": [{"pattern": "*"}]}),
            json.dumps({**base, "session_cookies": [{"pattern": "a*b*", "framework": "x"}]}),
            json.dumps({**base, "session_cookies": [{"pattern": "bad name", "framework": "x"}]}),
            json.dumps({**base, "extra": 1}),
        ]
        for doc in bad_docs:
            with self.subTest(doc=doc[:40]):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "s.json"
                    path.write_text(doc, encoding="utf-8")
                    cookie_flags.clear_cache()
                    with self.assertRaises(CookieDataError):
                        load_session_names(path)

    def test_scanner_fails_before_any_request_on_broken_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            path.write_text("[]", encoding="utf-8")
            scanner = CookieFlagsScanner()
            scanner.data_path = path
            with mock.patch.object(netguard, "safe_get") as get:
                with self.assertRaises(ScannerRunError):
                    scanner.run(_Target("https://www.example.com/"))
                get.assert_not_called()


class _Target:
    def __init__(self, value):
        self.value = value
        self.kind = "url"


def _response(url, status, items):
    return SafeResponse(url=url, status_code=status, headers=dict(items), header_items=list(items))


class ScannerRunTests(SimpleTestCase):
    def test_follows_redirects_hop_by_hop_and_reads_every_hop(self):
        answers = {
            "http://www.example.com/": _response("http://www.example.com/", 301, [
                ("Location", "https://www.example.com/home"),
                ("Set-Cookie", "PHPSESSID=SECRETSESSIONVALUE; Path=/")]),
            "https://www.example.com/home": _response("https://www.example.com/home", 200, [
                ("Set-Cookie", "pref=PREFVALUE; Secure; HttpOnly; SameSite=Lax"),
                ("Set-Cookie", "widget=WIDGETVALUE42; SameSite=None")]),
        }
        calls = []

        def fake_get(url, **kwargs):
            calls.append((url, kwargs))
            return answers[url]

        def no_socket(*args, **kwargs):
            raise AssertionError("no real network in tests")

        with mock.patch.object(netguard, "safe_get", side_effect=fake_get), \
                mock.patch.object(socket, "create_connection", side_effect=no_socket):
            result = CookieFlagsScanner().run(_Target("http://www.example.com/"))
        self.assertEqual([u for u, _ in calls], list(answers))
        for _, kwargs in calls:
            self.assertEqual((kwargs["max_bytes"], kwargs["follow_redirects"]), (0, False))
        self.assertTrue(result.metadata["https"])
        self.assertEqual(set(codes(result.findings)), {
            "cookie-flags.missing-secure", "cookie-flags.session-cookie-without-httponly",
            "cookie-flags.samesite-none-without-secure", "cookie-flags.missing-samesite"})
        self.assertIn("secure-flag", result.checks_run)
        dump = json.dumps([[f.description, f.evidence] for f in result.findings] + [result.metadata])
        for secret in SECRET_VALUES:
            self.assertNotIn(secret, dump)

    def test_redirect_loop_is_an_error(self):
        loop = _response("https://www.example.com/", 302, [("Location", "/")])
        with mock.patch.object(netguard, "safe_get", return_value=loop):
            with self.assertRaises(ScannerRunError):
                CookieFlagsScanner().run(_Target("https://www.example.com/"))

    def test_passive_registered_and_no_browser(self):
        from scanners.registry import scanners

        self.assertFalse(CookieFlagsScanner.is_active)
        self.assertIs(scanners.get("cookie-flags"), CookieFlagsScanner)
        source = Path(cookie_flags.__file__).read_text(encoding="utf-8")
        self.assertNotIn("playwright", source.lower())
        self.assertNotIn("import requests", source)
