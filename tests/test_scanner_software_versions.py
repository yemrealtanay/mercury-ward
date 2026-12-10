"""S3-03: software-versions scanner, version comparator and local CVE data.

No network: DNS (``netguard.resolve_host``) and HTTP (``netguard._open``) are
mocked, sockets are made to fail if anything tries to use them.
"""

import ast
import copy
import json
import socket
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from apps.scans.models import Target
from explanations.loader import get_explanation
from explanations.loader import plain_texts as get_explanation_plain
from scanners import cve_data
from scanners import software_versions as sv
from scanners.base import ScannerRunError
from scanners.cve_data import CveDataError, load_cve_data, parse_cve_data
from scanners.registry import scanners
from scanners.versions import InvalidVersion, Version, in_range
from tests.test_redirect_scope import _Net, _raw

SCANNERS_DIR = Path(sv.__file__).resolve().parent


def _data(products=None, *, seed=False):
    """A small valid document (decoded JSON)."""
    return {
        "schema_version": 1,
        "generated_at": "2026-11-01",
        "seed_data": seed,
        "sources": [{"name": "NVD", "url": "https://nvd.nist.gov/vuln"}],
        "products": products if products is not None else {
            "nginx": {"vulnerabilities": [
                {"cve": "CVE-2021-23017", "cvss": 7.7, "cvss_version": "3.1", "kev": False,
                 "affected": [{"start_including": "0.6.18", "end_excluding": "1.20.1"}]},
                {"cve": "CVE-2024-7347", "cvss": 4.7, "kev": False,
                 "affected": [{"start_including": "1.5.13", "end_excluding": "1.26.2"}]},
            ]},
            "apache-httpd": {"vulnerabilities": [
                {"cve": "CVE-2021-42013", "cvss": 9.8, "kev": True,
                 "affected": [{"exact": "2.4.49"}, {"exact": "2.4.50"}]},
                {"cve": "CVE-2021-41773", "cvss": 7.5, "kev": True,
                 "affected": [{"exact": "2.4.49"}]},
                {"cve": "CVE-2023-25690", "cvss": 9.8, "kev": False,
                 "affected": [{"start_including": "2.4.0", "end_including": "2.4.55"}]},
                {"cve": "CVE-2021-44790", "cvss": 9.8, "kev": False,
                 "affected": [{"end_including": "2.4.51"}]},
                {"cve": "CVE-2024-38475", "cvss": 9.1, "kev": True,
                 "affected": [{"start_including": "2.4.0", "end_excluding": "2.4.60"}]},
                {"cve": "CVE-2099-0001", "cvss": 5.0, "kev": False,
                 "affected": [{"start_including": "2.4.0", "end_excluding": "2.4.60"}]},
            ], "unsupported_branches": [
                {"branch": "2.2", "since": "2017-07-11", "source": "https://httpd.apache.org/"},
            ]},
            "php": {"vulnerabilities": [
                {"cve": "CVE-2024-4577", "cvss": None, "kev": True,
                 "affected": [{"start_including": "8.1.0", "end_excluding": "8.1.29"}]},
            ], "unsupported_branches": [
                {"branch": "7", "since": "2022-11-28", "source": "https://www.php.net/eol.php"},
            ]},
            "jquery": {"vulnerabilities": [
                {"cve": "CVE-2019-11358", "cvss": 6.1, "kev": False,
                 "affected": [{"end_excluding": "3.4.0"}]},
            ]},
            "drupal": {"vulnerabilities": [
                {"cve": "CVE-2018-7600", "cvss": 9.8, "kev": True,
                 "affected": [{"end_excluding": "7.58"}]},
            ], "unsupported_branches": [
                {"branch": "7", "since": "2025-01-05", "source": "https://www.drupal.org/"},
            ]},
            "openssl": {"vulnerabilities": [
                {"cve": "CVE-2014-0160", "cvss": 7.5, "kev": True,
                 "affected": [{"start_including": "1.0.1", "end_including": "1.0.1f"}]},
            ]},
        },
    }


def _parsed(**kwargs):
    return parse_cve_data(_data(**kwargs))


def _by_code(findings, code):
    return [f for f in findings if f.code == code]


# ---------------------------------------------------------------------------
# Version comparator
# ---------------------------------------------------------------------------

class VersionTests(SimpleTestCase):
    def test_numeric_parts_compare_as_numbers(self):
        self.assertGreater(Version("1.10"), Version("1.9"))
        self.assertGreater(Version("1.10.0"), Version("1.9.99"))
        self.assertLess(Version("2.4.9"), Version("2.4.10"))
        self.assertGreater(Version("10.0"), Version("8.5"))

    def test_missing_parts_are_zero(self):
        self.assertEqual(Version("1.0"), Version("1.0.0"))
        self.assertEqual(Version("6.0"), Version("6"))
        self.assertEqual(hash(Version("1.0")), hash(Version("1.0.0")))

    def test_prereleases_sort_before_the_release(self):
        ordered = ["3.0.0-alpha", "3.0.0-alpha2", "3.0.0-beta1", "3.0.0-rc.1",
                   "3.0.0-rc2", "3.0.0", "3.0.1"]
        versions = [Version(v) for v in ordered]
        self.assertEqual(sorted(versions), versions)
        self.assertTrue(Version("6.4RC1").is_prerelease)
        self.assertLess(Version("6.4RC1"), Version("6.4"))
        self.assertFalse(Version("6.4").is_prerelease)
        self.assertEqual(Version("1.2.3beta"), Version("1.2.3-beta"))

    def test_openssl_letter_releases(self):
        ordered = ["1.0.1", "1.0.1a", "1.0.1f", "1.0.1z", "1.0.1za", "1.0.2", "1.0.2zd", "1.1.0"]
        versions = [Version(v) for v in ordered]
        self.assertEqual(sorted(versions), versions)

    def test_invalid_versions_are_refused(self):
        for bad in ("", "x", "1.x", "v1.2", "1..2", "1.2.3.4.5", "1.2-dev", "1.2.3gamma",
                    "1234567.1", "1.2.3abc", " ", "1.2.3; drop", None, 12):
            with self.assertRaises(InvalidVersion, msg=repr(bad)):
                Version(bad)

    def test_branch(self):
        self.assertTrue(Version("7.4.3").in_branch(Version("7")))
        self.assertTrue(Version("7.4.3").in_branch(Version("7.4")))
        self.assertFalse(Version("7.4.3").in_branch(Version("7.3")))
        self.assertFalse(Version("3.10.1").in_branch(Version("3.1")))
        self.assertFalse(Version("8.0.1").in_branch(Version("7")))


class RangeTests(SimpleTestCase):
    RANGE = {"start_including": "1.5.13", "end_excluding": "1.26.2"}

    def check(self, version, affected):
        return in_range(Version(version), affected)

    def test_including_and_excluding_bounds(self):
        self.assertTrue(self.check("1.5.13", self.RANGE))     # start included
        self.assertFalse(self.check("1.5.12", self.RANGE))
        self.assertTrue(self.check("1.26.1", self.RANGE))
        self.assertFalse(self.check("1.26.2", self.RANGE))    # end excluded
        self.assertFalse(self.check("1.27.0", self.RANGE))
        r = {"start_excluding": "2.0", "end_including": "2.4.51"}
        self.assertFalse(self.check("2.0", r))
        self.assertFalse(self.check("2.0.0", r))
        self.assertTrue(self.check("2.0.1", r))
        self.assertTrue(self.check("2.4.51", r))
        self.assertFalse(self.check("2.4.52", r))

    def test_ten_is_after_nine(self):
        r = {"end_excluding": "1.10"}
        self.assertTrue(self.check("1.9", r))
        self.assertTrue(self.check("1.9.9", r))
        self.assertFalse(self.check("1.10", r))
        self.assertFalse(self.check("1.10.1", r))

    def test_prerelease_of_fixed_version_is_still_affected(self):
        r = {"end_excluding": "3.5.0"}
        self.assertTrue(self.check("3.5.0-beta1", r))
        self.assertTrue(self.check("3.5.0-rc1", r))
        self.assertFalse(self.check("3.5.0", r))

    def test_exact_and_letters(self):
        self.assertTrue(self.check("2.4.49", {"exact": "2.4.49"}))
        self.assertFalse(self.check("2.4.48", {"exact": "2.4.49"}))
        self.assertTrue(self.check("6.0", {"exact": "6.0"}))
        heartbleed = {"start_including": "1.0.1", "end_including": "1.0.1f"}
        self.assertTrue(self.check("1.0.1", heartbleed))
        self.assertTrue(self.check("1.0.1f", heartbleed))
        self.assertFalse(self.check("1.0.1g", heartbleed))
        self.assertFalse(self.check("1.0.0", heartbleed))


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

class HeaderExtractionTests(SimpleTestCase):
    def found(self, headers):
        return [(d.product, d.version, d.source) for d in sv.extract_from_headers(headers)]

    def test_server_header_products_and_versions(self):
        self.assertEqual(self.found({"Server": "nginx/1.25.3"}),
                         [("nginx", "1.25.3", "Server header")])
        self.assertEqual(
            self.found({"server": "Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2-1ubuntu2.14"}),
            [("apache-httpd", "2.4.58", "Server header"), ("openssl", "3.0.2", "Server header"),
             ("php", "8.1.2", "Server header")])
        self.assertEqual(self.found({"Server": "Microsoft-IIS/10.0"}),
                         [("microsoft-iis", "10.0", "Server header")])
        self.assertEqual(self.found({"Server": "Apache/2.2.15 (CentOS) OpenSSL/1.0.1e-fips"}),
                         [("apache-httpd", "2.2.15", "Server header"),
                          ("openssl", "1.0.1e", "Server header")])

    def test_x_powered_by(self):
        self.assertEqual(self.found({"X-Powered-By": "PHP/7.4.3"}),
                         [("php", "7.4.3", "X-Powered-By header")])
        self.assertEqual(self.found({"X-Powered-By": "Express"}), [])
        self.assertEqual(self.found({"X-Powered-By": "ASP.NET"}), [])

    def test_product_without_version_is_version_unknown(self):
        self.assertEqual(self.found({"Server": "nginx"}), [("nginx", None, "Server header")])
        self.assertEqual(self.found({"Server": "Apache"}),
                         [("apache-httpd", None, "Server header")])

    def test_distribution_hint(self):
        detections = sv.extract_from_headers(
            {"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3-4ubuntu2.19"})
        self.assertEqual({d.distro for d in detections}, {"Ubuntu"})
        self.assertEqual(sv.extract_from_headers({"Server": "nginx/1.18.0"})[0].distro, "")
        self.assertEqual(
            sv.extract_from_headers({"X-Powered-By": "PHP/7.3.31-1~deb10u1"})[0].distro, "Debian")

    def test_fake_and_broken_values_give_no_version(self):
        for value in ("nginx/abc", "nginx/1.x", "nginx/../../etc", "nginx/1.25.3<script>",
                      "nginx/1.2.3.4.5.6", "nginx/" + "9" * 50, "nginx/1.2;rm -rf",
                      "nginx/-1.2"):
            with self.subTest(value=value):
                self.assertEqual(self.found({"Server": value}), [("nginx", None, "Server header")])

    def test_other_products_and_lookalikes_are_ignored(self):
        for value in ("Apache-Coyote/1.1", "openresty/1.21.4.1", "cloudflare", "LiteSpeed",
                      "gws", "nginxx/1.2.3", "Microsoft-HTTPAPI/2.0", ""):
            with self.subTest(value=value):
                self.assertEqual(self.found({"Server": value}), [])

    def test_header_is_bounded(self):
        long = "x/1 " * 1000 + "nginx/1.25.3"
        self.assertEqual(self.found({"Server": long}), [])


class HtmlExtractionTests(SimpleTestCase):
    def found(self, html):
        return [(d.product, d.version, d.source) for d in sv.extract_from_html(html)]

    def test_meta_generator(self):
        self.assertEqual(self.found('<meta name="generator" content="WordPress 6.4.2">'),
                         [("wordpress", "6.4.2", "meta generator")])
        self.assertEqual(self.found("<META NAME='Generator' CONTENT='Drupal 10 (https://www.drupal.org)'>"),
                         [("drupal", "10", "meta generator")])
        self.assertEqual(
            self.found('<meta name="generator" content="Joomla! - Open Source Content Management">'),
            [("joomla", None, "meta generator")])
        self.assertEqual(self.found('<meta name="generator" content="WordPress">'),
                         [("wordpress", None, "meta generator")])

    def test_meta_negatives(self):
        for html in ('<meta name="description" content="WordPress 6.4.2">',
                     '<meta name="generator" content="Hugo 0.120.0">',
                     '<meta name="generator" content="WordPressX 6.4.2">',
                     '<meta name="generator" content="Powered by WordPress 6.4.2">',
                     '<p>WordPress 6.4.2</p>'):
            with self.subTest(html=html):
                self.assertEqual(self.found(html), [])
        self.assertEqual(self.found('<meta name="generator" content="WordPress 6.x">'),
                         [("wordpress", None, "meta generator")])

    def test_versioned_file_names(self):
        cases = {
            '<script src="/js/jquery-3.4.1.min.js"></script>': ("jquery", "3.4.1"),
            '<script src="https://code.jquery.com/jquery-1.12.4.js"></script>': ("jquery", "1.12.4"),
            '<script src="jquery-3.6.0.slim.min.js"></script>': ("jquery", "3.6.0"),
            '<link rel="stylesheet" href="/css/bootstrap-4.6.0.min.css">': ("bootstrap", "4.6.0"),
            '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js"></script>':
                ("jquery", "3.4.1"),
            '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">':
                ("bootstrap", "5.3.2"),
            '<link href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css">':
                ("bootstrap", "4.5.2"),
            '<link href="//cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.3.7/css/bootstrap.min.css">':
                ("bootstrap", "3.3.7"),
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>': ("jquery", "3.7.1"),
            '<script src="/js/bootstrap.bundle.min.js?v=5.1.3"></script>': ("bootstrap", "5.1.3"),
        }
        for html, (product, version) in cases.items():
            with self.subTest(html=html):
                self.assertEqual(self.found(html), [(product, version, sv.SOURCE_SCRIPT if "<script" in html
                                                     else sv.SOURCE_LINK)])

    def test_file_names_without_a_clear_version(self):
        unknown = ('<script src="/js/jquery.min.js"></script>',
                   '<script src="/js/jquery.min.js?ver=latest"></script>',
                   '<link href="/css/bootstrap.css?ver=abc">')
        for html in unknown:
            with self.subTest(html=html):
                self.assertEqual([v for _p, v, _s in self.found(html)], [None])
        ignored = ('<script src="/js/jquery-ui-1.12.1.min.js"></script>',
                   '<script src="/js/jquery-migrate-3.4.1.min.js"></script>',
                   '<script src="/js/jquery.validate.min.js?ver=1.19.5"></script>',
                   '<script src="/js/bootstrap-datepicker.min.js?ver=1.9.0"></script>',
                   '<script src="/js/app.js?ver=3.4.1"></script>',
                   '<script src="/js/jquery-3.4.1-custom.min.js"></script>',
                   '<a href="/js/jquery-3.4.1.min.js">download</a>',
                   '<img src="/img/jquery-3.4.1.min.js">',
                   '<script>var s = "jquery-3.4.1.min.js";</script>')
        for html in ignored:
            with self.subTest(html=html):
                self.assertEqual(self.found(html), [])

    def test_wordpress_version_on_a_library_file_is_not_taken(self):
        html = ('<meta name="generator" content="WordPress 6.4.2">'
                '<link href="/wp-content/themes/x/bootstrap.min.css?ver=6.4.2">')
        self.assertEqual(self.found(html), [("wordpress", "6.4.2", "meta generator"),
                                            ("bootstrap", None, "link href")])

    def test_broken_html_does_not_raise(self):
        for html in ("<meta name=generator content=", "<<<script src=>", "\x00\xff<script",
                     "<script src='jquery-3.4.1.min.js'" * 3):
            sv.extract_from_html(html)

    def test_tag_count_is_bounded(self):
        html = '<script src="/a.js"></script>' * (sv.MAX_TAGS + 5)
        html += '<script src="/jquery-3.4.1.min.js"></script>'
        self.assertEqual(self.found(html), [])


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

class AnalysisTests(SimpleTestCase):
    def analyse(self, headers=None, html="", data=None):
        detections = sv.extract_from_headers(headers or {}) + sv.extract_from_html(html)
        return sv.analyse(detections, data or _parsed(), url="https://example.com/")

    def test_version_disclosed_once_for_all_products(self):
        outcome = self.analyse({"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.3.20"},
                               '<script src="/jquery-3.7.1.min.js"></script>')
        disclosed = _by_code(outcome["findings"], "software-versions.version-disclosed")
        self.assertEqual(len(disclosed), 1)
        self.assertEqual(disclosed[0].severity, "low")
        self.assertEqual(disclosed[0].evidence["software"], [
            "nginx 1.25.3 - Server header", "PHP 8.3.20 - X-Powered-By header",
            "jQuery 3.7.1 - script src: jquery-3.7.1.min.js"])

    def test_known_vulnerable_evidence_is_short_and_capped_at_high(self):
        outcome = self.analyse({"Server": "Apache/2.4.49 (Ubuntu)"})
        [finding] = _by_code(outcome["findings"], "software-versions.known-vulnerable")
        self.assertEqual(finding.severity, "high")  # highest CVSS 9.8 -> capped
        ev = finding.evidence
        self.assertEqual(ev["product"], "Apache httpd")
        self.assertEqual(ev["version"], "2.4.49")
        self.assertEqual(ev["seen_in"], "Server header")
        self.assertEqual(ev["cve_count"], 6)
        self.assertEqual(len(ev["cve_ids"]), sv.MAX_CVE_IDS)
        # KEV first, then by CVSS.
        self.assertEqual(ev["cve_ids"][:3], ["CVE-2021-42013", "CVE-2024-38475", "CVE-2021-41773"])
        self.assertEqual(ev["highest_cvss"], 9.8)
        self.assertIs(ev["in_cisa_kev"], True)
        self.assertEqual(ev["kev_cve_ids"], ["CVE-2021-42013", "CVE-2024-38475", "CVE-2021-41773"])
        self.assertEqual(ev["distribution_hint"], "Ubuntu")
        self.assertIn("without changing the version", ev["note"])
        self.assertNotIn("critical", {f.severity for f in outcome["findings"]})
        self.assertLessEqual(len(json.dumps(ev)), 1000)

    def test_never_critical(self):
        for cvss in (10.0, 9.8, 9.0, 7.0):
            self.assertEqual(sv.severity_for_cvss(cvss), "high")
        self.assertEqual(sv.severity_for_cvss(6.9), "medium")
        self.assertEqual(sv.severity_for_cvss(4.0), "medium")
        self.assertEqual(sv.severity_for_cvss(3.9), "low")
        self.assertEqual(sv.severity_for_cvss(None), "medium")

    def test_kev_shown_as_no(self):
        outcome = self.analyse({"Server": "nginx/1.20.0"})
        [finding] = _by_code(outcome["findings"], "software-versions.known-vulnerable")
        self.assertIs(finding.evidence["in_cisa_kev"], False)
        self.assertEqual(finding.evidence["kev_cve_ids"], [])
        self.assertEqual(finding.severity, "high")  # 7.7
        outcome = self.analyse({"Server": "nginx/1.25.3"})
        [finding] = _by_code(outcome["findings"], "software-versions.known-vulnerable")
        self.assertEqual(finding.severity, "medium")  # only CVE-2024-7347 (4.7)
        self.assertEqual(finding.evidence["cve_ids"], ["CVE-2024-7347"])

    def test_missing_cvss_is_medium_and_kev_still_shown(self):
        outcome = self.analyse({"X-Powered-By": "PHP/8.1.2"})
        [finding] = _by_code(outcome["findings"], "software-versions.known-vulnerable")
        self.assertEqual(finding.severity, "medium")
        self.assertIsNone(finding.evidence["highest_cvss"])
        self.assertTrue(finding.evidence["in_cisa_kev"])

    def test_fixed_version_has_no_match(self):
        outcome = self.analyse({"Server": "nginx/1.26.2"})
        self.assertEqual(_by_code(outcome["findings"], "software-versions.known-vulnerable"), [])
        self.assertEqual(outcome["detected_software"][0]["cve_matching"], "done: 0 match(es)")

    def test_no_version_no_cve_matching(self):
        outcome = self.analyse({"Server": "Apache", "X-Powered-By": "PHP"},
                               '<script src="/js/jquery.min.js"></script>')
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(
            [d["version"] for d in outcome["detected_software"]], ["version unknown"] * 3)
        self.assertEqual({d["cve_matching"] for d in outcome["detected_software"]},
                         {"skipped: version not shown"})
        skipped = {s["check"] for s in outcome["checks_skipped"]}
        self.assertEqual(skipped, {"known-vulnerabilities:apache-httpd",
                                   "known-vulnerabilities:php", "known-vulnerabilities:jquery"})

    def test_major_only_version_is_not_matched_but_branch_is(self):
        outcome = self.analyse(html='<meta name="generator" content="Drupal 7 (http://drupal.org)">')
        self.assertEqual(_by_code(outcome["findings"], "software-versions.known-vulnerable"), [])
        [old] = _by_code(outcome["findings"], "software-versions.outdated-major")
        self.assertEqual(old.severity, "medium")
        self.assertEqual(old.evidence["unsupported_branch"], "7")
        self.assertEqual(old.evidence["unsupported_since"], "2025-01-05")
        self.assertIn("known-vulnerabilities:drupal", {s["check"] for s in outcome["checks_skipped"]})

    def test_outdated_major_only_when_marked(self):
        outcome = self.analyse({"X-Powered-By": "PHP/7.4.33"})
        [old] = _by_code(outcome["findings"], "software-versions.outdated-major")
        self.assertEqual(old.evidence["version"], "7.4.33")
        # nginx has no unsupported branches in the data: nothing is invented.
        outcome = self.analyse({"Server": "nginx/0.7.1"})
        self.assertEqual(_by_code(outcome["findings"], "software-versions.outdated-major"), [])
        # PHP 8.3 is not marked.
        outcome = self.analyse({"X-Powered-By": "PHP/8.3.1"})
        self.assertEqual(_by_code(outcome["findings"], "software-versions.outdated-major"), [])

    def test_product_without_data_is_reported_as_skipped(self):
        outcome = self.analyse({"Server": "Microsoft-IIS/10.0"})
        self.assertIn({"check": "known-vulnerabilities:microsoft-iis",
                       "reason": "no local data for Microsoft IIS"}, outcome["checks_skipped"])

    def test_seed_data_is_never_presented_as_complete(self):
        outcome = self.analyse({"Server": "nginx/1.26.2"}, data=_parsed(seed=True))
        self.assertIn("known-vulnerabilities:complete-data",
                      {s["check"] for s in outcome["checks_skipped"]})
        self.assertTrue(outcome["cve_data"]["seed_data"])
        outcome = self.analyse({"Server": "nginx/1.26.2"})
        self.assertNotIn("known-vulnerabilities:complete-data",
                         {s["check"] for s in outcome["checks_skipped"]})

    def test_same_product_seen_twice_is_merged(self):
        outcome = self.analyse({"Server": "Apache/2.4.58 PHP/8.3.1", "X-Powered-By": "PHP/8.3.1"})
        php = [d for d in outcome["detected_software"] if d["product"] == "PHP"]
        self.assertEqual(php, [{"product": "PHP", "version": "8.3.1",
                                "seen_in": "Server header; X-Powered-By header",
                                "cve_matching": "done: 0 match(es)"}])

    def test_openssl_heartbleed_range(self):
        outcome = self.analyse({"Server": "Apache/2.4.62 OpenSSL/1.0.1f"})
        [finding] = _by_code(outcome["findings"], "software-versions.known-vulnerable")
        self.assertEqual(finding.evidence["cve_ids"], ["CVE-2014-0160"])
        outcome = self.analyse({"Server": "Apache/2.4.62 OpenSSL/1.0.1g"})
        self.assertEqual(_by_code(outcome["findings"], "software-versions.known-vulnerable"), [])

    def test_explanations_exist_and_business_text_avoids_jargon(self):
        for code in sv.FINDING_CODES:
            entry = get_explanation(code)
            self.assertNotEqual(entry["title"], "No explanation available yet.", code)
            texts = dict(get_explanation_plain(code), who_fixes=entry["who_fixes"])
            for name, text in texts.items():
                self.assertNotIn("CVE", text, f"{code}.{name}")
                self.assertNotIn("CVSS", text, f"{code}.{name}")


# ---------------------------------------------------------------------------
# Data file
# ---------------------------------------------------------------------------

class CveDataTests(SimpleTestCase):
    def setUp(self):
        cve_data.clear_cache()
        self.addCleanup(cve_data.clear_cache)

    def test_shipped_file_is_full_data_for_listed_products_only(self):
        data = load_cve_data()
        self.assertFalse(data.seed_data)
        self.assertEqual(set(data.products), set(sv.PRODUCTS))
        for product_id, product in data.products.items():
            self.assertTrue(product.vulnerabilities, product_id)
            for vuln in product.vulnerabilities:
                self.assertRegex(vuln.cve, r"^CVE-\d{4}-\d{4,}$")
        raw = json.loads(cve_data.DEFAULT_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("SEED DATA", raw["sources"][0]["note"])
        # Every end-of-life branch names the vendor's own page, not an aggregator.
        for product_id, product in data.products.items():
            for branch in product.unsupported_branches:
                self.assertTrue(branch.source.startswith("https://"), product_id)
                self.assertNotIn("endoflife.date", branch.source, product_id)

    def shipped(self, headers):
        return sv.analyse(sv.extract_from_headers(headers), load_cve_data())["findings"]

    def test_shipped_iis_data_has_no_ftp_service_flaw(self):
        # CVE-2010-3972 is in the IIS FTP service, not the web server the
        # Server header names: matching it would be a false alarm.
        ids = {v.cve for v in load_cve_data().product("microsoft-iis").vulnerabilities}
        self.assertNotIn("CVE-2010-3972", ids)
        findings = self.shipped({"Server": "Microsoft-IIS/7.5"})
        [known] = _by_code(findings, "software-versions.known-vulnerable")
        self.assertNotIn("CVE-2010-3972", known.evidence["cve_ids"])
        self.assertIn("CVE-2010-2730", known.evidence["cve_ids"])  # FastCGI, the web server
        self.assertEqual(len(_by_code(findings, "software-versions.outdated-major")), 1)

    def test_shipped_openssl_3_0_is_unsupported(self):
        [old] = _by_code(self.shipped({"Server": "nginx OpenSSL/3.0.13"}),
                         "software-versions.outdated-major")
        self.assertEqual(old.evidence["unsupported_branch"], "3.0")
        self.assertEqual(old.evidence["unsupported_since"], "2026-09-07")
        self.assertEqual(old.evidence["source"],
                         "https://openssl-library.org/post/2026-09-16-eol30/")
        [newer] = _by_code(self.shipped({"Server": "nginx OpenSSL/3.4.1"}),
                           "software-versions.outdated-major")
        self.assertEqual((newer.evidence["unsupported_branch"],
                          newer.evidence["unsupported_since"]), ("3.4", "2026-10-22"))
        for version in ("3.5.1", "3.10.0"):
            findings = self.shipped({"Server": f"nginx OpenSSL/{version}"})
            self.assertEqual(_by_code(findings, "software-versions.outdated-major"), [], version)

    def test_valid_document(self):
        data = _parsed()
        self.assertEqual(data.generated_at, "2026-11-01")
        self.assertEqual(len(data.product("apache-httpd").vulnerabilities), 6)
        self.assertIsNone(data.product("wordpress"))

    def broken(self, mutate):
        doc = _data()
        mutate(doc)
        with self.assertRaises(CveDataError):
            parse_cve_data(doc)

    def test_schema_errors(self):
        vuln = lambda d: d["products"]["nginx"]["vulnerabilities"][0]  # noqa: E731
        cases = {
            "not an object": lambda d: d.clear() or d.update({"x": 1}) or None,
            "schema version": lambda d: d.update(schema_version=2),
            "date": lambda d: d.update(generated_at="yesterday"),
            "impossible date": lambda d: d.update(generated_at="2026-02-30"),
            "seed flag": lambda d: d.update(seed_data="yes"),
            "unknown product": lambda d: d["products"].update(tomcat={"vulnerabilities": []}),
            "products list": lambda d: d.update(products=[]),
            "cve id": lambda d: vuln(d).update(cve="CVE-21-1"),
            "cve injection": lambda d: vuln(d).update(cve="CVE-2021-1234<script>"),
            "cvss too high": lambda d: vuln(d).update(cvss=11),
            "cvss bool": lambda d: vuln(d).update(cvss=True),
            "cvss string": lambda d: vuln(d).update(cvss="9.8"),
            "kev missing": lambda d: vuln(d).pop("kev"),
            "no ranges": lambda d: vuln(d).update(affected=[]),
            "empty range": lambda d: vuln(d).update(affected=[{}]),
            "bad version": lambda d: vuln(d).update(affected=[{"exact": "1.x"}]),
            "number version": lambda d: vuln(d).update(affected=[{"exact": 1.2}]),
            "unknown range key": lambda d: vuln(d).update(affected=[{"before": "1.0"}]),
            "two starts": lambda d: vuln(d).update(
                affected=[{"start_including": "1.0", "start_excluding": "1.0"}]),
            "exact plus bound": lambda d: vuln(d).update(
                affected=[{"exact": "1.0", "end_excluding": "2.0"}]),
            "extra key": lambda d: vuln(d).update(description="free text"),
            "branch shape": lambda d: d["products"]["php"]["unsupported_branches"][0].update(
                branch="7.x"),
            "branch source": lambda d: d["products"]["php"]["unsupported_branches"][0].update(
                source="http://www.php.net/eol.php"),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.broken(mutate)

    def write(self, content: bytes) -> Path:
        tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tmp.write(content)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink)
        return Path(tmp.name)

    def test_broken_files(self):
        for content in (b"", b"{not json", b"\xff\xfe\x00", b"[]", b"null",
                        json.dumps({"schema_version": 1}).encode()):
            with self.subTest(content=content[:20]):
                with self.assertRaises(CveDataError):
                    load_cve_data(self.write(content))
        with self.assertRaises(CveDataError):
            load_cve_data(Path(tempfile.gettempdir()) / "does-not-exist-mw.json")

    def test_oversized_file_is_refused_before_parsing(self):
        path = self.write(json.dumps(_data()).encode())
        with patch.object(cve_data, "MAX_FILE_BYTES", 100), \
                patch.object(cve_data, "parse_cve_data") as parse:
            with self.assertRaises(CveDataError):
                load_cve_data(path)
        parse.assert_not_called()

    def test_error_message_does_not_quote_the_file(self):
        path = self.write(b'{"schema_version": 1, "secret-ish": "AKIAIOSFODNN7EXAMPLE"')
        with self.assertRaises(CveDataError) as ctx:
            load_cve_data(path)
        self.assertNotIn("AKIA", str(ctx.exception))


# ---------------------------------------------------------------------------
# Scanner (network mocked)
# ---------------------------------------------------------------------------

PAGE = (b'<html><head><meta name="generator" content="WordPress 5.8.1">'
        b'<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.3.1"></script>'
        b'</head><body>hello</body></html>')


def _no_socket(*args, **kwargs):
    raise AssertionError("real network access attempted")


class ScannerTests(SimpleTestCase):
    def setUp(self):
        cve_data.clear_cache()
        self.addCleanup(cve_data.clear_cache)
        for name in ("create_connection", "getaddrinfo"):
            p = patch.object(socket, name, side_effect=_no_socket)
            p.start()
            self.addCleanup(p.stop)

    def scan(self, routes, value="example.com", data_path=None):
        net = _Net(routes)
        scanner = sv.SoftwareVersionsScanner()
        scanner.data_path = data_path
        target = Target(kind=Target.Kind.DOMAIN, value=value)
        p_resolve, p_open = net.patch()
        with p_resolve, p_open:
            scanner.validate(target)
            result = scanner.run(target)
        return result, net

    def test_registered_and_passive(self):
        self.assertIs(scanners.get("software-versions"), sv.SoftwareVersionsScanner)
        self.assertFalse(sv.SoftwareVersionsScanner.is_active)

    def test_one_get_of_the_page_and_nothing_else(self):
        headers = {"Server": "Apache/2.4.49 (Ubuntu)", "Content-Type": "text/html; charset=utf-8"}
        result, net = self.scan({("https", "example.com", "/"): _raw(200, headers, PAGE)})
        self.assertEqual(net.requests, [("https", "example.com", "/")])
        self.assertEqual(set(net.resolved), {"example.com"})
        codes = sorted(f.code for f in result.findings)
        self.assertEqual(codes, ["software-versions.known-vulnerable"] * 3
                         + ["software-versions.version-disclosed"])
        self.assertEqual(result.checks_run, sv.CHECKS)
        self.assertEqual(result.metadata["cve_data"]["seed_data"], False)
        self.assertNotIn("known-vulnerabilities:complete-data",
                         [s["check"] for s in result.checks_skipped])
        self.assertIn({"product": "jQuery", "version": "3.3.1",
                       "seen_in": "script src: jquery.min.js (ver= parameter)",
                       "cve_matching": "done: 3 match(es)"},
                      result.metadata["detected_software"])
        # No raw HTML anywhere in the result.
        dumped = json.dumps([f.evidence for f in result.findings]) + json.dumps(result.metadata)
        self.assertNotIn("<html", dumped)
        self.assertNotIn("hello", dumped)

    def test_body_is_capped(self):
        calls = []
        real = sv.SoftwareVersionsScanner.fetch

        def spy(self, url, **kwargs):
            calls.append(kwargs)
            return real(self, url, **kwargs)

        with patch.object(sv.SoftwareVersionsScanner, "fetch", spy):
            self.scan({("https", "example.com", "/"): _raw(200, {}, b"")})
        self.assertEqual(calls, [{"max_bytes": sv.MAX_BODY_BYTES}])

    def test_redirect_on_same_site_is_followed_within_the_single_visit(self):
        routes = {
            ("https", "example.com", "/"): _raw(301, {"Location": "/en/"}),
            ("https", "example.com", "/en/"): _raw(200, {"Server": "nginx/1.25.3"}, b"<p>x</p>"),
        }
        result, net = self.scan(routes)
        self.assertEqual([path for _s, _h, path in net.requests], ["/", "/en/"])
        self.assertEqual(result.metadata["final_url"], "https://example.com/en/")

    def test_non_html_or_error_page_skips_html_checks(self):
        cases = [
            (_raw(200, {"Content-Type": "application/json", "Server": "nginx/1.25.3"}, b"{}"),
             "the page is not HTML"),
            (_raw(503, {"Server": "nginx/1.25.3"}, b"<p>down</p>"),
             "the page answered HTTP 503, so its HTML was not read"),
            (_raw(200, {"Server": "nginx/1.25.3"}, b""), "the page body is empty"),
        ]
        for raw, reason in cases:
            with self.subTest(reason=reason):
                result, _net = self.scan({("https", "example.com", "/"): raw})
                self.assertNotIn("html-meta-generator", result.checks_run)
                self.assertIn({"check": "html-meta-generator", "reason": reason},
                              result.checks_skipped)
                self.assertIn("software-versions.version-disclosed",
                              {f.code for f in result.findings})

    def test_broken_data_file_fails_safely_before_any_request(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tmp.write(b'{"schema_version": 1, "products": ')
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink)
        with self.assertRaises(ScannerRunError) as ctx:
            self.scan({}, data_path=Path(tmp.name))
        self.assertIn("Known-vulnerability data cannot be used", str(ctx.exception))

    def test_internal_targets_are_refused(self):
        net = _Net({}, dns={"internal.test": ["10.0.0.5"]})
        target = Target(kind=Target.Kind.DOMAIN, value="internal.test")
        p_resolve, p_open = net.patch()
        with p_resolve, p_open, self.assertRaises(Exception):
            sv.SoftwareVersionsScanner().run(target)
        self.assertEqual(net.requests, [])


class NoOutsideServiceTests(SimpleTestCase):
    """The scanner modules only fetch through netguard; no HTTP library is imported."""

    MODULES = ("software_versions.py", "cve_data.py", "versions.py")
    FORBIDDEN = {"requests", "urllib3", "socket", "http.client", "urllib.request", "httpx",
                 "aiohttp"}

    def test_no_network_imports(self):
        for name in self.MODULES:
            tree = ast.parse((SCANNERS_DIR / name).read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported |= {a.name for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
            self.assertEqual(imported & self.FORBIDDEN, set(), name)
            self.assertNotIn("apps.scans.management", imported, name)

    def test_data_is_not_mutated_by_analysis(self):
        data = _parsed()
        before = copy.deepcopy(data)
        sv.analyse(sv.extract_from_headers({"Server": "Apache/2.4.49"}), data)
        self.assertEqual(data, before)
