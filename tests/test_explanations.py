"""Tests for the explanation library and stable finding codes (no internet)."""

import re
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import Finding, Scan, Target
from apps.scans.tasks import run_scan
from explanations import loader
from explanations.loader import REQUIRED_FIELDS, TEXT_FIELDS, get_explanation
from scanners import (
    admin_exposure,
    asset_discovery,
    cookie_flags,
    email_security,
    exposed_files,
    http_headers,
    insecure_forms,
    nuclei_checks,
    privacy_consent,
    privacy_data_leaks,
    privacy_names,
    privacy_notice,
    privacy_trackers,
    software_versions,
    tls_certificate,
    tls_check,
)
from scanners.base import (
    FINDING_CODE_RE,
    BaseScanner,
    FindingData,
    ScanResult,
)
from scanners import page_html
from scanners.registry import scanners

#: Plain texts use no abbreviations (two or more capital letters in a row).
ABBREVIATION = re.compile(r"\b[A-Z]{2,}s?\b")
#: Technical words a business owner should not meet in a plain text.
PLAIN_JARGON = re.compile(
    r"(?i)\b(headers?|json|https?|cookie flags?|flags?|encryption|encrypted|ciphers?|"
    r"protocols?|(?:dns|txt|domain|mx) records?|tls|ssl|dns|spf|dkim|dmarc|mta-sts|hsts|csp|xss|url|"
    r"ip address(?:es)?|httponly|samesite|plugins?|tags?|scripts? tags?|server tokens?)\b"
)
#: "cookie" is the one allowed term; where it first appears this follows it.
COOKIE_EXPLANATION = "small file"

SCANNER_MODULES = {
    "http-headers": http_headers,
    "email-security": email_security,
    "tls-certificate": tls_certificate,
    "asset-discovery": asset_discovery,
    "exposed-files": exposed_files,
    "nuclei-checks": nuclei_checks,
    "tls-check": tls_check,
    "software-versions": software_versions,
    "privacy-trackers": privacy_trackers,
    "privacy-consent": privacy_consent,
    "cookie-flags": cookie_flags,
    "privacy-data-leaks": privacy_data_leaks,
    "privacy-notice": privacy_notice,
    "insecure-forms": insecure_forms,
    "privacy-names": privacy_names,
    "admin-exposure": admin_exposure,
}
ALL_CODES = [code for module in SCANNER_MODULES.values() for code in module.FINDING_CODES]


def _emitted_header_codes():
    cases = [
        {},  # everything missing
        {"Strict-Transport-Security": "max-age=0",
         "Content-Security-Policy-Report-Only": "default-src 'self'",
         "X-Frame-Options": "ALLOW-FROM https://a.example",
         "Server": "nginx/1.25.3"},
    ]
    return {f.code for h in cases for f in http_headers.check_headers(h, url="https://x.test")}


def _emitted_email_codes():
    findings = []
    findings += email_security.check_email_security(domain="x.test")  # all missing
    findings += email_security.check_email_security(
        spf={"valid": False, "record": "v=spf1", "error": "Multiple SPF records"},
        dmarc={"valid": False, "record": "v=DMARC1", "error": "bad"},
        mta_sts={"valid": True, "policy": {"mode": "none"}},
        domain="x.test",
    )
    findings += email_security.check_email_security(
        spf={"valid": False, "record": "v=spf1 x", "error": "syntax"},
        dmarc={"valid": True, "record": "v=DMARC1; p=none",
               "tags": {"p": {"value": "none"}}},
        mta_sts={"valid": True, "policy": {"mode": "testing"}},
        domain="x.test",
    )
    findings += email_security.check_email_security(
        spf={"valid": True, "record": "v=spf1 +all", "parsed": {"all": "pass"},
             "dns_lookups": 11},
        domain="x.test",
    )
    findings += email_security.check_email_security(
        spf={"valid": True, "record": "v=spf1 ?all", "parsed": {"all": "neutral"}},
        domain="x.test",
    )
    findings += email_security.check_email_security(  # no SPF, DMARC enforced
        dmarc={"valid": True, "record": "v=DMARC1; p=reject",
               "tags": {"p": {"value": "reject"}, "rua": {"value": "mailto:d@x.test"}}},
        domain="x.test",
    )
    return {f.code for f in findings}


def _emitted_tls_codes():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    year_ago, in_year = now - timedelta(days=365), now + timedelta(days=365)
    cases = [
        dict(not_before=year_ago, not_after=now - timedelta(days=1)),
        dict(not_before=year_ago, not_after=now + timedelta(days=5)),
        dict(not_before=year_ago, not_after=now + timedelta(days=20)),
        dict(not_before=now + timedelta(days=1), not_after=in_year,
             san=["other.test"], is_self_signed=True, protocol="TLSv1"),
        dict(not_before=year_ago, not_after=in_year, chain_trusted=False),
    ]
    codes = set()
    for case in cases:
        case.setdefault("san", ["x.test"])
        codes |= {f.code for f in tls_certificate.check_tls_certificate(
            **case, hostname="x.test", now=now)}
    return codes


def _emitted_asset_codes():
    target = Target(kind=Target.Kind.DOMAIN, value="example.com")
    with patch.object(asset_discovery, "fetch_crtsh",
                      return_value=["dev.example.com", "www.example.com"]), \
         patch.object(asset_discovery, "fetch_certspotter", return_value=[]), \
         patch.object(asset_discovery, "resolve_host", return_value=["93.184.216.34"]):
        result = asset_discovery.AssetDiscoveryScanner().run(target)
    return {f.code for f in result.findings}


def _emitted_exposed_codes():
    from tests.test_scanner_exposed_files import FormatCheckTests

    bodies = FormatCheckTests.POSITIVE
    codes = {exposed_files.classify(p, 200, {}, bodies[p.path]).code
             for p in exposed_files.PROBES}
    codes.add(exposed_files.classify(
        exposed_files.ROOT_PROBE, 200, {}, b"<title>Index of /</title>").code)
    return codes


def _emitted_nuclei_codes():
    loaded = nuclei_checks.load_templates()
    events = [{"template-id": item.template.template_id, "matcher-status": True,
               "ip": "93.184.216.34", "host": "93.184.216.34", "port": "443",
               "scheme": "https", "url": "https://93.184.216.34",
               "matched-at": "https://93.184.216.34" + item.paths[0]}
              for item in loaded]
    outcome = nuclei_checks.analyse(events, scheme="https", ip="93.184.216.34",
                                    host="example.com", loaded=loaded)
    return {f.code for f in outcome["findings"]}


def _emitted_tls_check_codes():
    from tests.test_scanner_tls_check import changed, fixture, run_analyse

    cases = [
        fixture("legacy"), fixture("expired"), fixture("mismatch"), fixture("selfsigned"),
        changed(fixture("good"), SSLv2="offered", SSLv3="offered", TLS1_2="not offered",
                TLS1_3="not offered", FS="not offered", cert_notAfter="2026-12-10 12:00",
                cert_notBefore="2026-12-01 00:00"),
        changed(fixture("good"), cert_chain_of_trust="failed (chain incomplete)."),
    ]
    return {f.code for items in cases for f in run_analyse(items)["findings"]}


def _emitted_software_versions_codes():
    from tests.test_scanner_software_versions import _parsed

    detections = software_versions.extract_from_headers(
        {"Server": "Apache/2.4.49", "X-Powered-By": "PHP/7.4.3"})
    outcome = software_versions.analyse(detections, _parsed(), url="https://x.test/")
    return {f.code for f in outcome["findings"]}


def _emitted_privacy_trackers_codes():
    from tests.test_scanner_privacy_trackers import SITE, capture, full_capture, req

    catalogue = privacy_trackers.load_tracker_data()
    chat = capture(requests=[req("https://widget.intercom.io/widget/abc")], cookies=[])
    return {f.code for c in (full_capture(), chat)
            for f in privacy_trackers.analyse(c, catalogue, site_host=SITE)["findings"]}


def _emitted_privacy_consent_codes():
    from scanners.consent_data import load_consent_data
    from tests.test_scanner_privacy_consent import SITE, all_codes_captures

    catalogue, consent = privacy_trackers.load_tracker_data(), load_consent_data()
    return {f.code for captures in all_codes_captures()
            for f in privacy_consent.analyse(captures, catalogue, consent, site_host=SITE)["findings"]}


def _emitted_cookie_flags_codes():
    lines = ["PHPSESSID=x; Path=/", "widget=y; SameSite=None"]
    cookies = [cookie_flags.parse_set_cookie(line, host="x.test", https=True) for line in lines]
    outcome = cookie_flags.analyse(cookies, cookie_flags.load_session_names(), site_host="x.test",
                                   https_site=True, url="https://x.test/")
    return {f.code for f in outcome["findings"]}


def _emitted_privacy_data_leaks_codes():
    from tests.test_scanner_privacy_data_leaks import AnalysisTests

    case = AnalysisTests()
    from tests.test_scanner_privacy_data_leaks import CANARY, PAGE, quote, sha256
    outcome = case.outcome([
        ("https://www.facebook.com/tr?dl=" + quote(CANARY.url(PAGE), safe=""), "GET", None),
        ("https://analytics.tiktok.com/p?em=" + sha256(CANARY.email.lower()), "GET", None),
    ], natural_requests=["https://www.facebook.com/tr?em=jane%40mail.example"])
    return {f.code for f in outcome["findings"]}


def _emitted_privacy_notice_codes():
    from tests.test_scanner_privacy_notice import GOOD_POLICY, HTML, SITE, page, scan

    found = set()
    for pages in (
        {SITE + "/": (200, HTML, page("<p>nothing</p>"))},
        {SITE + "/": (200, HTML, page('<a href="/privacy">Privacy</a>')),
         SITE + "/privacy": (404, HTML, b"")},
        {SITE + "/": (200, HTML, page('<a href="/privacy">Privacy</a>')),
         SITE + "/privacy": (200, HTML, page("<p>Personal data.</p>"))},
    ):
        found |= {f.code for f in scan(pages)[0].findings}
    return found


def _emitted_insecure_forms_codes():
    form = '<form action="http://x.example.net/f"><input type="password"></form>'
    page = page_html.parse(form)
    return ({f.code for f in insecure_forms.analyse("http://x.test/", page)["findings"]}
            | {f.code for f in insecure_forms.analyse("https://x.test/", page)["findings"]})


def _emitted_privacy_names_codes():
    from tests.test_scanner_privacy_names import HTML, SITE, page, scan

    return {f.code for f in scan({SITE + "/": (200, HTML, page("<p>Ask Sarah Jones.</p>"))})[0]
            .findings}


def _emitted_admin_exposure_codes():
    from tests import test_scanner_admin_exposure as t

    bodies = {"/wp-login.php": t.WP_LOGIN, "/administrator/": t.JOOMLA,
              "/user/login": t.DRUPAL, "/admin/login/": t.DJANGO,
              "/phpmyadmin/": t.PMA, "/cpanel": t.CPANEL, "/admin/": t.GENERIC}
    probes = {p.path: p for p in admin_exposure.PROBES}
    return {admin_exposure.classify(probes[path], 200, body).code
            for path, body in bodies.items()}


class FindingCodeTests(SimpleTestCase):
    def test_codes_are_unique_well_formed_and_prefixed_with_slug(self):
        self.assertEqual(len(ALL_CODES), len(set(ALL_CODES)))
        for slug, module in SCANNER_MODULES.items():
            for code in module.FINDING_CODES:
                self.assertRegex(code, FINDING_CODE_RE)
                self.assertEqual(code.split(".", 1)[0], slug, code)

    def test_every_code_is_emitted_and_nothing_else(self):
        """Each FINDING_CODES list matches exactly what the analysis can emit."""
        emitted = {
            "http-headers": _emitted_header_codes(),
            "email-security": _emitted_email_codes(),
            "tls-certificate": _emitted_tls_codes(),
            "asset-discovery": _emitted_asset_codes(),
            "exposed-files": _emitted_exposed_codes(),
            "nuclei-checks": _emitted_nuclei_codes(),
            "tls-check": _emitted_tls_check_codes(),
            "software-versions": _emitted_software_versions_codes(),
            "privacy-trackers": _emitted_privacy_trackers_codes(),
            "privacy-consent": _emitted_privacy_consent_codes(),
            "cookie-flags": _emitted_cookie_flags_codes(),
            "privacy-data-leaks": _emitted_privacy_data_leaks_codes(),
            "privacy-notice": _emitted_privacy_notice_codes(),
            "insecure-forms": _emitted_insecure_forms_codes(),
            "privacy-names": _emitted_privacy_names_codes(),
            "admin-exposure": _emitted_admin_exposure_codes(),
        }
        for slug, codes in emitted.items():
            self.assertNotIn("", codes, f"{slug} emitted a finding without a code")
            self.assertEqual(codes, set(SCANNER_MODULES[slug].FINDING_CODES), slug)

    def test_finding_data_rejects_malformed_code(self):
        for bad in ("nodot", "Upper.case", "a.b c", "a..b", "x." + "y" * 100):
            with self.assertRaises(ValueError, msg=bad):
                FindingData(severity="low", title="t", code=bad)
        self.assertEqual(FindingData(severity="low", title="t").code, "")


class ExplanationLibraryTests(SimpleTestCase):
    def setUp(self):
        loader.clear_cache()

    def test_every_scanner_code_has_a_complete_entry(self):
        for code in ALL_CODES:
            self.assertTrue(loader.has_explanation(code), f"missing explanation for {code}")
            entry = get_explanation(code)
            self.assertEqual(set(entry) - set(loader.OPTIONAL_FIELDS), set(REQUIRED_FIELDS), code)
            if "checked" in entry:
                checked = entry["checked"]
                self.assertIsInstance(checked, str, code)
                self.assertTrue(checked.strip(), f"{code}.checked is empty")
                self.assertTrue(checked[0].islower(), f"{code}.checked must start lower case")
                self.assertFalse(checked.rstrip().endswith("."), f"{code}.checked ends in '.'")
                self.assertNotIn("@", checked, code)
            for name in TEXT_FIELDS:
                self.assertIsInstance(entry[name], str, f"{code}.{name}")
                self.assertTrue(entry[name].strip(), f"{code}.{name} is empty")
            refs = entry["references"]
            self.assertIsInstance(refs, list, code)
            self.assertTrue(1 <= len(refs) <= 3, f"{code}: 1-3 references expected")
            for url in refs:
                self.assertTrue(url.startswith("https://"), f"{code}: bad reference {url}")

    def test_every_code_has_complete_plain_texts(self):
        """``plain``: title, what it means, what to do; all filled in."""
        self.assertTrue(ALL_CODES)
        for code in ALL_CODES:
            plain = get_explanation(code)["plain"]
            self.assertIsInstance(plain, dict, f"{code}.plain must be a mapping")
            self.assertEqual(set(plain), set(loader.PLAIN_FIELDS), code)
            for name in loader.PLAIN_FIELDS:
                self.assertIsInstance(plain[name], str, f"{code}.plain.{name}")
                self.assertTrue(plain[name].strip(), f"{code}.plain.{name} is empty")
            # The fallback is never used for a real code.
            self.assertNotEqual(loader.plain_texts(code), loader.PLAIN_PLACEHOLDER, code)

    def test_plain_texts_are_short(self):
        for code in ALL_CODES:
            texts = loader.plain_texts(code)
            words = texts["title"].split()
            self.assertLessEqual(len(words), loader.PLAIN_TITLE_MAX_WORDS,
                                 f"{code}.plain.title: {texts['title']}")
            self.assertFalse(texts["title"].endswith("."), f"{code}.plain.title ends in '.'")
            for name in ("what_it_means", "what_to_do"):
                sentences = [s for s in re.split(r"(?<=[.!?])\s+", texts[name]) if s]
                self.assertTrue(1 <= len(sentences) <= 2,
                                f"{code}.plain.{name}: {len(sentences)} sentences")

    def test_plain_texts_have_no_abbreviations_or_technical_terms(self):
        for code in ALL_CODES:
            for name, text in loader.plain_texts(code).items():
                where = f"{code}.plain.{name}: {text}"
                self.assertIsNone(ABBREVIATION.search(text), where)
                self.assertIsNone(PLAIN_JARGON.search(text), where)

    def test_plain_texts_explain_cookie_where_it_first_appears(self):
        for code in ALL_CODES:
            texts = loader.plain_texts(code)
            self.assertNotRegex(texts["title"], r"(?i)cookie", f"{code}.plain.title")
            text = " ".join(texts[name] for name in loader.PLAIN_FIELDS)
            first = re.search(r"(?i)cookie", text)
            if first:
                self.assertIn(COOKIE_EXPLANATION, text[first.start():first.start() + 60],
                              f"{code}: explain cookies where they first appear")

    def test_plain_jargon_check_itself_works(self):
        for bad in ("Turn on HSTS.", "Add an SPF record.", "Set the header.", "Send JSON.",
                    "Use TLS 1.3.", "Set the cookie flag.", "Fix the DNS record."):
            self.assertTrue(ABBREVIATION.search(bad) or PLAIN_JARGON.search(bad), bad)
        for good in ("Tell your web developer: please use the secure connection.",
                     "Turn on two-step sign-in.", "Ask your privacy adviser."):
            self.assertFalse(ABBREVIATION.search(good) or PLAIN_JARGON.search(good), good)

    def test_yaml_has_no_orphan_codes(self):
        self.assertEqual(set(loader.all_codes()) - set(ALL_CODES), set())

    def test_unknown_and_empty_code_return_placeholder(self):
        for code in ("does-not-exist.unknown", "", None):
            entry = get_explanation(code)
            self.assertEqual(entry["title"], loader.PLACEHOLDER_TEXT)
            self.assertEqual(entry["plain"], loader.PLAIN_PLACEHOLDER)
            self.assertEqual(entry["references"], [])

    def test_returned_entry_is_a_copy(self):
        code = ALL_CODES[0]
        get_explanation(code)["references"].append("https://mutated.test")
        get_explanation("nope.nope")["references"].append("x")
        self.assertNotIn("https://mutated.test", get_explanation(code)["references"])
        self.assertEqual(get_explanation("nope.nope")["references"], [])


class StubCodeScanner(BaseScanner):
    slug = "stub-code"
    name = "Stub scanner with a finding code"
    target_kinds = ("domain",)

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult(findings=[
            FindingData(severity="low", title="Stub", code="stub-code.something"),
        ])


class FindingCodePersistenceTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubCodeScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubCodeScanner.slug)
        super().tearDownClass()

    @override_settings(SCAN_API_REQUIRE_AUTH=False)
    def test_code_is_stored_and_returned_by_api(self):
        target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.com")
        scan = Scan.objects.create(target=target, scanner="stub-code")
        outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "succeeded", outcome)
        self.assertEqual(Finding.objects.get(scan=scan).code, "stub-code.something")
        body = self.client.get(f"/api/scans/{scan.id}/").json()
        self.assertEqual(body["findings"][0]["code"], "stub-code.something")
