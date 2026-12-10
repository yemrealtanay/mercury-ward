"""privacy-names scanner: name matching, page limits, no names in the result (no network)."""

import json
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from apps.public import service
from scanners import netguard, page_html, privacy_names
from scanners.base import ScannerRunError
from scanners.netguard import SafeResponse
from scanners.privacy_names import (NamesDataError, PrivacyNamesScanner, find_names,
                                    load_first_names, parse_first_names, safe_page)
from scanners.registry import scanners

HTML = {"Content-Type": "text/html; charset=utf-8"}
SITE = "https://www.shop.example.co.uk"
FIRST = load_first_names()


def names(text):
    return list(find_names(text, FIRST))


class _Target:
    def __init__(self, value):
        self.value = value
        self.kind = "domain"


def page(body, head=""):
    filler = "<p>" + "We make and sell hand-made goods in a small workshop. " * 6 + "</p>"
    return f"<!doctype html><html><head>{head}</head><body>{filler}{body}</body></html>".encode()


class FakeWeb:
    """``netguard.safe_get`` replacement serving a dict; records every call."""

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


class _Scanner(PrivacyNamesScanner):
    pause_seconds = 0


def scan(pages, value="www.shop.example.co.uk"):
    web = FakeWeb(pages)
    with mock.patch.object(netguard, "safe_get", side_effect=web):
        result = _Scanner().run(_Target(value))
    return result, web


def dump(result):
    """Everything the scanner hands to the worker, as text."""
    return json.dumps({"findings": [f.__dict__ for f in result.findings],
                       "metadata": result.metadata, "coverage": result.coverage},
                      ensure_ascii=False, default=str)


class MatchingTests(SimpleTestCase):
    """The V1 test cases (test/names.test.js), plus a few more."""

    def test_overlapping_match(self):
        self.assertEqual(names("Contact John Smith for a valuation."), ["john smith"])

    def test_address_words_are_not_names(self):
        self.assertEqual(names("Flat 2, Cleveland Road and 14 James Street, near Victoria "
                               "Station"), [])

    def test_repeated_name_is_counted_once_per_key(self):
        found = find_names("Emma Clarke, Branch Manager. Call Emma Clarke on 0123.", FIRST)
        self.assertEqual(found, {"emma clarke": 2})

    def test_possessive_and_hyphenated_or_apostrophe_surnames(self):
        self.assertEqual(names("Read Paul O'Brien's guide"), ["paul o'brien"])
        self.assertEqual(names("Lucy Smith-Jones joined"), ["lucy smith-jones"])

    def test_unknown_first_name_and_company_or_common_words(self):
        self.assertEqual(names("Mayfair Lettings and Mark Your Calendar. Victoria Estates Ltd"),
                         [])
        self.assertEqual(names("Grace Period, Bill Payment, Mark Services, Jack Design Studio"),
                         [])

    def test_list_of_names_gives_no_overlapping_pairs(self):
        self.assertEqual(names("Our team: Rachel Riley Neil King Laura King"),
                         ["rachel riley", "neil king", "laura king"])

    def test_max_is_not_a_name(self):
        self.assertEqual(names("Max Price £500,000 Max Bedroom 4"), [])

    def test_lower_case_upper_case_and_line_breaks(self):
        self.assertEqual(names("john smith, JOHN SMITH, John smith"), [])
        self.assertEqual(names("SARAH Jones"), [])
        self.assertEqual(names("Sarah\nJones"), ["sarah jones"])
        self.assertEqual(names("Sarah, Jones"), [])

    def test_non_ascii_names(self):
        self.assertEqual(names("Ask Siân Évans today"), ["siân évans"])

    def test_word_inside_a_longer_word_is_not_a_first_name(self):
        self.assertEqual(names("SuperSarah Jones and xSarah Jones"), [])
        self.assertEqual(names("Anne-Sarah Jones"), [])


class FirstNameListTests(SimpleTestCase):
    def test_shipped_list_loads(self):
        self.assertIn("sarah", FIRST)
        self.assertIn("siân", FIRST)
        for left_out in ("max", "will", "may", "june"):
            self.assertNotIn(left_out, FIRST)

    def test_shipped_list_is_the_ons_merge_within_limits(self):
        # Recent ONS names, older ten-yearly top 100 names and V1 seed names.
        for name in ("muhammad", "olivia", "amelia", "noah", "oliver", "isla", "doris",
                     "florence", "gladys", "susan", "gary", "agnieszka", "steph"):
            self.assertIn(name, FIRST)
        # Also common words, places or brands: left out (README lists them all).
        for left_out in ("grace", "summer", "april", "rose", "ruby", "chelsea", "london",
                         "hope", "faith", "king", "hunter", "mercedes", "can", "blue"):
            self.assertNotIn(left_out, FIRST)
        self.assertGreater(len(FIRST), 4000)
        self.assertLessEqual(len(FIRST), privacy_names.MAX_NAMES_IN_FILE)
        self.assertLessEqual(privacy_names.DATA_PATH.stat().st_size,
                             privacy_names.MAX_FILE_BYTES)

    def test_bad_lists_are_refused(self):
        for text in ("", "# only a comment\n", "Sarah Jones\n", "Sarah1\n", "x" * 41 + "\n"):
            with self.assertRaises(NamesDataError, msg=repr(text)):
                parse_first_names(text)
        self.assertEqual(parse_first_names("# c\nSarah\n\n  JOHN \n"), {"sarah", "john"})

    def test_broken_or_missing_file_fails_before_any_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "names.txt"
            bad.write_bytes(b"\xff\xfe not utf-8")
            for path in (bad, Path(tmp) / "missing.txt"):
                privacy_names.clear_cache()
                scanner = _Scanner()
                scanner.data_path = path
                with mock.patch.object(netguard, "safe_get") as get:
                    with self.assertRaises(ScannerRunError):
                        scanner.run(_Target("example.co.uk"))
                get.assert_not_called()
        privacy_names.clear_cache()

    def test_oversized_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "names.txt"
            big.write_text("Sarah\n" * 20000, encoding="utf-8")
            privacy_names.clear_cache()
            with self.assertRaises(NamesDataError):
                load_first_names(big)
        privacy_names.clear_cache()


class SafePageTests(SimpleTestCase):
    def test_segments_with_a_first_name_are_hidden(self):
        self.assertEqual(safe_page(SITE + "/team/sarah-jones?x=1#top", FIRST),
                         "www.shop.example.co.uk/team/…")
        self.assertEqual(safe_page(SITE + "/about/Emma_Clarke/", FIRST),
                         "www.shop.example.co.uk/about/…/")
        self.assertEqual(safe_page(SITE + "/contact-us", FIRST),
                         "www.shop.example.co.uk/contact-us")
        self.assertEqual(safe_page("https://user:pw@shop.example.co.uk/", FIRST),
                         "shop.example.co.uk/")


class ScannerTests(SimpleTestCase):
    TEAM = page("<h1>Meet the team</h1><p>Sarah Jones, director. David Brown, manager. "
                "Call Sarah Jones on 01632 960000.</p>")

    def test_home_and_people_pages_counts_only(self):
        home = page('<p>Welcome from Emma Clarke.</p>'
                    '<a href="/our-team">Our team</a> <a href="/shop">Shop</a>'
                    ' <a href="https://other.example.net/team">Partner team</a>')
        result, web = scan({SITE + "/": (200, HTML, home),
                            SITE + "/our-team": (200, HTML, self.TEAM)})
        self.assertEqual([u for u, _ in web.calls], [SITE + "/", SITE + "/our-team"])
        for _url, kwargs in web.calls[1:]:
            self.assertIs(kwargs["follow_redirects"], False)
            self.assertIs(kwargs["same_host_only"], True)
        [finding] = result.findings
        self.assertEqual(finding.code, "privacy-names.names-on-pages")
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.evidence, {
            "names_found": 3,
            "pages": [{"page": "www.shop.example.co.uk/", "names": 1},
                      {"page": "www.shop.example.co.uk/our-team", "names": 2}]})
        self.assertEqual(result.checks_run, privacy_names.CHECKS)
        self.assertEqual(result.metadata["pages_read"], 2)
        self.assertEqual(result.metadata["names_found"], 3)

    def test_no_name_is_in_findings_metadata_or_coverage(self):
        home = page('<p>Hello from Emma Clarke.</p><a href="/team/sarah-jones">Sarah Jones</a>')
        result, _web = scan({SITE + "/": (200, HTML, home),
                             SITE + "/team/sarah-jones": (200, HTML, self.TEAM)})
        self.assertTrue(result.findings)
        text = dump(result).lower()
        for part in ("emma", "clarke", "sarah", "jones", "david", "brown"):
            self.assertNotIn(part, text)
        self.assertIn("www.shop.example.co.uk/team/…", dump(result))

    def test_scanner_logs_nothing(self):
        home = page("<p>Hello from Emma Clarke.</p>")
        with self.assertNoLogs(level="DEBUG"):
            scan({SITE + "/": (200, HTML, home)})

    def test_no_names_no_finding_but_check_ran(self):
        result, _ = scan({SITE + "/": (200, HTML, page("<p>Hand-made goods.</p>"))})
        self.assertEqual(result.findings, [])
        self.assertEqual(result.checks_run, privacy_names.CHECKS)

    def test_at_most_four_extra_pages_same_host_only(self):
        links = "".join(f'<a href="/team/{i}">Team {i}</a>' for i in range(10))
        links += '<a href="https://www.other.example.net/about">About</a>'
        links += '<a href="https://shop.example.co.uk/about">About</a>'  # other host name
        links += '<a href="mailto:hi@shop.example.co.uk">Contact</a><a href="#team">Team</a>'
        pages = {SITE + "/": (200, HTML, page(links))}
        for i in range(10):
            pages[SITE + f"/team/{i}"] = (200, HTML, self.TEAM)
        result, web = scan(pages)
        urls = [u for u, _ in web.calls]
        self.assertEqual(len(urls), privacy_names.MAX_PAGES)
        self.assertEqual(urls[1:], [SITE + f"/team/{i}" for i in range(4)])
        self.assertTrue(all(u.startswith(SITE + "/") for u in urls))
        self.assertIn("other-pages", {s["check"] for s in result.checks_skipped})

    def test_only_get_through_safe_get(self):
        with mock.patch.object(netguard, "safe_get", side_effect=FakeWeb({})) as get:
            _Scanner().run(_Target("www.shop.example.co.uk"))
        self.assertTrue(get.called)
        for call in get.call_args_list:
            self.assertNotIn("method", call.kwargs)
            self.assertNotIn("data", call.kwargs)

    def test_redirect_to_other_host_is_not_followed(self):
        home = page('<a href="/about">About us</a>')
        result, web = scan({
            SITE + "/": (200, HTML, home),
            SITE + "/about": (302, {**HTML, "Location": "https://evil.example.net/about"}, b""),
        })
        self.assertEqual([u for u, _ in web.calls], [SITE + "/", SITE + "/about"])
        reasons = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("another site", reasons["names-in-page-text:www.shop.example.co.uk/about"])

    def test_same_host_redirect_is_followed(self):
        home = page('<a href="/about">About us</a>')
        result, web = scan({
            SITE + "/": (200, HTML, home),
            SITE + "/about": (301, {**HTML, "Location": "/about-us/"}, b""),
            SITE + "/about-us/": (200, HTML, self.TEAM),
        })
        self.assertEqual([u for u, _ in web.calls][-1], SITE + "/about-us/")
        self.assertEqual(result.metadata["names_found"], 2)

    def test_failed_and_broken_pages_are_skipped_with_a_reason(self):
        home = page('<a href="/team">Team</a><a href="/staff">Staff</a><a href="/about">About</a>')
        result, _ = scan({
            SITE + "/": (200, HTML, home),
            SITE + "/team": ScannerRunError("timeout"),
            SITE + "/staff": (500, HTML, b"oops"),
            SITE + "/about": (200, {"Content-Type": "application/pdf"}, b"%PDF"),
        })
        reasons = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("failed", reasons["names-in-page-text:www.shop.example.co.uk/team"])
        self.assertIn("HTTP 500", reasons["names-in-page-text:www.shop.example.co.uk/staff"])
        self.assertIn("not HTML", reasons["names-in-page-text:www.shop.example.co.uk/about"])
        self.assertEqual(result.checks_run, privacy_names.CHECKS)  # the home page was read

    def test_home_page_not_readable_skips_everything(self):
        result, web = scan({SITE + "/": (503, HTML, b"down")})
        self.assertEqual(len(web.calls), 1)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.checks_run, [])
        self.assertIn("names-in-page-text", {s["check"] for s in result.checks_skipped})

    def test_script_built_page_is_skipped_not_reported_clean(self):
        app = (b'<!doctype html><html><body><div id="root"></div>'
               b'<script src="/app.js"></script></body></html>')
        result, _ = scan({SITE + "/": (200, HTML, app)})
        self.assertEqual(result.findings, [])
        self.assertEqual(result.checks_run, [])
        reasons = " ".join(s["reason"] for s in result.checks_skipped)
        self.assertIn("JavaScript", reasons)

    def test_text_in_scripts_and_styles_is_ignored(self):
        body = page("<script>var n = 'Sarah Jones';</script><style>/* David Brown */</style>"
                    "<template>Emma Clarke</template>")
        result, _ = scan({SITE + "/": (200, HTML, body)})
        self.assertEqual(result.findings, [])

    def test_body_is_size_capped(self):
        _result, web = scan({SITE + "/": (200, HTML, page(""))})
        self.assertEqual(web.calls[0][1]["max_bytes"], privacy_names.MAX_BODY_BYTES)


class RegistryTests(SimpleTestCase):
    def test_registered_passive_domain_scanner(self):
        self.assertIs(scanners.get("privacy-names"), PrivacyNamesScanner)
        self.assertFalse(PrivacyNamesScanner.is_active)
        self.assertEqual(tuple(PrivacyNamesScanner.target_kinds), ("domain",))

    def test_public_check_leaves_it_to_the_full_check(self):
        # Not one of the free check's three areas; a logged-in user's check runs it.
        from apps.web.domains import passive_domain_scanners

        self.assertNotIn("privacy-names", service.passive_slugs())
        self.assertIn("privacy-names", passive_domain_scanners())


class PageHtmlKeepCaseTests(SimpleTestCase):
    def test_keep_case_only_when_asked(self):
        html = "<p>Sarah   Jones</p><a href='/x'>Our Team</a>"
        self.assertEqual(page_html.parse(html).text, "sarah jones our team")
        kept = page_html.parse(html, keep_case=True)
        self.assertEqual(kept.text, "Sarah Jones Our Team")
        self.assertEqual(kept.links[0].text, "our team")
