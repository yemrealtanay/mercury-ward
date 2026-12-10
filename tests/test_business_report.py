"""S3-01: the business report (HTML and PDF), plain language for business owners.

No test touches the network: the report reads only the database and
``explanations/findings.yaml``; the PDF tests also block every socket.
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
import tempfile
from pathlib import Path

from django.core.management import call_command
from django.test import SimpleTestCase, TestCase
from django.utils.html import escape

from apps.scans.models import Scan, Target
from explanations import loader
from explanations.loader import (
    BUSINESS_FIELDS,
    BUSINESS_PLACEHOLDER,
    PLAIN_FIELDS,
    PLAIN_PLACEHOLDER,
    get_explanation,
    plain_texts,
)
from reports import business, render_report
from reports import severity as scale
from reports.business import (
    GREEN_CAVEAT,
    LIGHTS,
    build_context,
    render_business_html,
    traffic_light,
)
from tests import test_explanations
from tests.test_reports import NO_SOCKETS, ReportFixtures, _pdf_layout_text

SECRET = "SECRET-EVIDENCE-XYZ"


def setUpModule():
    logging.disable(logging.CRITICAL)  # WeasyPrint logs the refused fetches


def tearDownModule():
    logging.disable(logging.NOTSET)

#: Sector-specific words that must not appear in general business texts.
SECTOR_WORDS = re.compile(
    r"(?i)\b(estate[ -]agen\w*|propert(?:y|ies)|landlords?|tenan(?:t|ts|cy|cies)|"
    r"lettings?|letting[ -]agents?|conveyanc\w*|mortgages?|rentals?|realtors?|"
    r"homeowners?|house[ -]?buyers?|vendors?)\b"
)

#: Technical terms a business owner should not need to know. "cookie(s)",
#: "cookie banner" and "consent" are allowed (S4-02): everyone in the UK
#: knows them from the banners.
JARGON = re.compile(
    r"\b(HTTPS?|HSTS|CSP|TLS|SSL|DNS|SPF|DKIM|DMARC|MTA-STS|MX|XSS|MIME|API|URL|"
    r"[Hh]eaders?|\.env|\.git|SQL|nginx|Apache|Secure|HttpOnly|SameSite|PECR|ICO)\b"
)

#: Made-up stand-ins for "cookies" (S4-01) that read unnaturally; say
#: "cookies" / "cookie banner" instead.
UNNATURAL = re.compile(r"(?i)\b(tracking files|privacy choices?|consent pop-ups?)\b")


def _business_texts():
    """Every business text the report can show: library, fallbacks, constants."""
    texts = []
    for code in loader.all_codes():
        entry = get_explanation(code)
        texts += [entry[name] for name in BUSINESS_FIELDS]
        texts += list(plain_texts(code).values())
    texts += list(BUSINESS_PLACEHOLDER.values())
    texts += list(PLAIN_PLACEHOLDER.values())
    texts += [business.COOKIE_INTRO, business.COOKIE_WHAT_TO_DO]
    for light in LIGHTS.values():
        texts += list(light.values())
    texts += [GREEN_CAVEAT, business.DISCLAIMER, business.SEND_TECHNICAL,
              business.SKIP_REASON_FALLBACK]
    texts += [plain for _, plain in business.SKIP_REASONS]
    texts += [level.plain for level in scale.LEVELS.values()]
    return texts


class BusinessFixtures(ReportFixtures):
    def bhtml(self, scan) -> str:
        return render_report(scan, "business", "html").decode("utf-8")


# --------------------------------------------------------------------------- #
# Library: every scanner code has business texts
# --------------------------------------------------------------------------- #

class BusinessLibraryTests(SimpleTestCase):
    def setUp(self):
        loader.clear_cache()

    def test_every_finding_code_has_business_fields(self):
        self.assertTrue(test_explanations.ALL_CODES)
        for code in test_explanations.ALL_CODES:
            self.assertTrue(loader.has_explanation(code), code)
            entry = get_explanation(code)
            for name in BUSINESS_FIELDS:
                self.assertIsInstance(entry.get(name), str, f"{code}.{name}")
                self.assertTrue(entry[name].strip(), f"{code}.{name} is empty")
            # How urgent a finding is comes only from its severity.
            self.assertNotIn("priority", entry, code)

    def test_business_texts_have_no_technical_terms(self):
        for code in test_explanations.ALL_CODES:
            for name, text in plain_texts(code).items():
                self.assertIsNone(JARGON.search(text), f"{code}.plain.{name}: {text}")
            who = get_explanation(code)["who_fixes"]
            self.assertIsNone(JARGON.search(who), f"{code}.who_fixes: {who}")

    def test_business_texts_say_cookies_plainly(self):
        for code in test_explanations.ALL_CODES:
            texts = dict(plain_texts(code), who_fixes=get_explanation(code)["who_fixes"])
            for name, text in texts.items():
                self.assertIsNone(UNNATURAL.search(text), f"{code}.{name}: {text}")
        # Allowed since S4-02; other technical terms stay forbidden.
        self.assertIsNone(JARGON.search("Your cookie banner asks for consent to cookies."))
        self.assertIsNotNone(JARGON.search("Set the HttpOnly flag on the session cookie."))
        self.assertIsNotNone(JARGON.search("Only over HTTPS."))

    def test_analytics_rules_are_dated_correctly(self):
        # The law is from 2025; its cookie rules came into force in 2026.
        for code in loader.all_codes():
            for name, text in plain_texts(code).items():
                self.assertNotRegex(text, r"(?i)\bthe 2026 (UK )?rules\b", f"{code}.{name}")
        for code in ("privacy-trackers.analytics-before-consent",
                     "privacy-consent.analytics-after-reject"):
            self.assertIn("Since 2026 the rules allow this", plain_texts(code)["what_it_means"],
                          code)

    def test_unknown_code_gets_safe_general_text(self):
        for code in ("does-not-exist.unknown", "", None):
            entry = get_explanation(code)
            for name in BUSINESS_FIELDS:
                self.assertEqual(entry[name], BUSINESS_PLACEHOLDER[name])
            self.assertEqual(plain_texts(code), PLAIN_PLACEHOLDER)
        self.assertNotIn("priority", BUSINESS_PLACEHOLDER)


class SectorNeutralityTests(SimpleTestCase):
    def test_business_texts_are_not_sector_specific(self):
        for text in _business_texts():
            self.assertIsNone(SECTOR_WORDS.search(text), text)

    def test_template_is_not_sector_specific(self):
        path = Path(business.TEMPLATE_DIR) / business.TEMPLATE_NAME
        self.assertIsNone(SECTOR_WORDS.search(path.read_text(encoding="utf-8")))

    def test_the_check_itself_works(self):
        for word in ("estate agent", "Estate Agency", "property", "properties", "landlord",
                     "tenants", "lettings"):
            self.assertIsNotNone(SECTOR_WORDS.search(f"for your {word} business"), word)
        for word in ("your business", "your customers", "your website"):
            self.assertIsNone(SECTOR_WORDS.search(word), word)


# --------------------------------------------------------------------------- #
# Traffic light
# --------------------------------------------------------------------------- #

class TrafficLightRuleTests(SimpleTestCase):
    def test_rule(self):
        self.assertEqual(traffic_light(["critical"]), "red")
        self.assertEqual(traffic_light(["low", "high"]), "red")
        self.assertEqual(traffic_light(["medium", "critical", "info"]), "red")
        self.assertEqual(traffic_light(["medium"]), "amber")
        self.assertEqual(traffic_light(["info", "medium", "low"]), "amber")
        self.assertEqual(traffic_light(["low", "info"]), "green")
        self.assertEqual(traffic_light(["info"]), "green")
        self.assertEqual(traffic_light([]), "green")

    def test_red_light_names_the_labels_of_critical_and_high(self):
        self.assertIn(f"“{scale.plain_label('critical')}”", LIGHTS["red"]["sentence"])
        self.assertIn(f"“{scale.plain_label('high')}”", LIGHTS["red"]["sentence"])


class TrafficLightReportTests(BusinessFixtures, TestCase):
    def finding(self, severity, code="http-headers.referrer-policy-missing"):
        return {"severity": severity, "code": code, "title": "t"}

    def assertLight(self, scan, light):
        html = self.bhtml(scan)
        self.assertEqual(build_context(scan)["light"], light)
        self.assertIn(f'class="lamp lamp-{light}"', html)
        self.assertIn(escape(LIGHTS[light]["sentence"]), html)
        return html

    def test_red_for_critical_or_high(self):
        for severity in ("critical", "high"):
            scan = self.make_scan(findings=[self.finding("low"), self.finding(severity)])
            html = self.assertLight(scan, "red")
            self.assertNotIn(escape(GREEN_CAVEAT), html)

    def test_amber_for_medium(self):
        scan = self.make_scan(findings=[self.finding("info"), self.finding("medium")])
        html = self.assertLight(scan, "amber")
        self.assertNotIn(escape(GREEN_CAVEAT), html)

    def test_green_for_low_and_info_only(self):
        scan = self.make_scan(findings=[self.finding("low"), self.finding("info")])
        html = self.assertLight(scan, "green")
        self.assertIn(escape(GREEN_CAVEAT), html)
        self.assertIn("does not mean your website is completely secure", html)

    def test_green_without_findings_is_not_called_secure(self):
        html = self.assertLight(self.make_scan(), "green")
        self.assertIn(escape(GREEN_CAVEAT), html)
        self.assertIn("did not find anything to report", html)
        self.assertNotRegex(html.lower(), r"\b(all clear|no vulnerabilities|fully secure|passed all)\b")


# --------------------------------------------------------------------------- #
# Content, order and priority labels
# --------------------------------------------------------------------------- #

class BusinessContentTests(BusinessFixtures, TestCase):
    def test_sections_in_order(self):
        scan = self.make_scan(findings=[
            {"severity": "medium", "code": "http-headers.csp-missing", "title": "x"},
        ])
        html = self.bhtml(scan)
        markers = ["Website security check", "example.com", "Checked on", "Overall status",
                   "What we found", "What this means for you", "What to do:", "Who can fix this",
                   "What to do next", "What we checked", "not a penetration test"]
        positions = [html.index(m, html.index("<body>")) for m in markers]
        self.assertEqual(positions, sorted(positions), markers)
        self.assertIn(scan.started_at.strftime("%d %B %Y"), html)
        self.assertIn('lang="en-GB"', html)

    def test_findings_sorted_by_severity_with_labels(self):
        codes = {
            "low": "http-headers.referrer-policy-missing",
            "medium": "http-headers.csp-missing",
            "critical": "exposed-files.env-file",
        }
        scan = self.make_scan(findings=[
            {"severity": severity, "code": code, "title": "t"} for severity, code in codes.items()
        ])
        html = self.bhtml(scan)
        titles = [escape(plain_texts(codes[s])["title"])
                  for s in ("critical", "medium", "low")]
        found = html.index("What we found")
        positions = [html.index(t, found) for t in titles]
        self.assertEqual(positions, sorted(positions))
        context = build_context(scan)
        self.assertEqual([f["priority_label"] for f in context["findings"]],
                         ["Fix now", "Good to fix", "Small improvement"])
        self.assertEqual([t["title"] for t in context["todo"]],
                         [plain_texts(codes[s])["title"]
                          for s in ("critical", "medium", "low")])
        for label in ("Fix now", "Good to fix", "Small improvement"):
            self.assertIn(label, html)
        for severity in ("critical", "medium", "low"):
            self.assertIn(f'class="tag sev-{severity}"', html)
        # The to-do list follows the same order.
        todo = html[html.index("What to do next"):]
        positions = [todo.index(t) for t in titles]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("Send the technical report to your web developer", html)

    def test_finding_texts_come_from_the_library(self):
        code = "exposed-files.env-file"
        scan = self.make_scan(findings=[{"severity": "critical", "code": code, "title": "x"}])
        html = self.bhtml(scan)
        for name in PLAIN_FIELDS:
            self.assertIn(escape(plain_texts(code)[name]), html)
        self.assertIn(escape(" ".join(get_explanation(code)["who_fixes"].split())), html)

    def test_label_comes_only_from_the_severity(self):
        for severity in scale.SEVERITY_ORDER:
            scan = self.make_scan(findings=[
                {"severity": severity, "code": "http-headers.referrer-policy-missing",
                 "title": "t"},
            ])
            row = build_context(scan)["findings"][0]
            self.assertEqual(row["priority_label"], scale.LEVELS[severity].plain, severity)
            self.assertEqual(row["severity"], severity)

    def test_unknown_code_uses_the_general_text(self):
        scan = self.make_scan(findings=[
            {"severity": "high", "code": "stub.unexplained", "title": "Weird scanner title"},
            {"severity": "low", "code": "", "title": "No code at all"},
        ])
        html = self.bhtml(scan)
        for text in PLAIN_PLACEHOLDER.values():
            self.assertIn(escape(text), html)
        self.assertNotIn("Weird scanner title", html)
        self.assertNotIn("No code at all", html)
        self.assertNotIn("No explanation available yet.", html)
        labels = [f["priority_label"] for f in build_context(scan)["findings"]]
        self.assertEqual(labels, ["Fix soon", "Small improvement"])

    def test_scope_splits_limits_from_checks_that_could_not_run(self):
        scan = self.make_scan(coverage={
            "checks_run": ["hsts", "csp", "x-frame-options"],
            "checks_skipped": [
                {"check": "/.env", "reason": "not requested: time budget exhausted"},
                {"check": "/.git/HEAD", "reason": "request failed or refused: boom"},
                {"check": "weak-ciphers", "reason": "full protocol/cipher enumeration not implemented yet"},
                {"check": "/backup.zip", "reason": "not requested: time budget exhausted"},
            ],
        })
        html = self.bhtml(scan)
        self.assertIn(business.LIMITS_SENTENCE, html)
        self.assertIn("3 checks could not finish this time", html)
        # No counts of checks run or skipped, no per-reason list.
        self.assertNotIn("We ran", html)
        self.assertNotIn("skipped <strong>", html)
        self.assertNotIn("(1 check)", html)
        for raw in ("/.env", "/.git/HEAD", "weak-ciphers", "time budget", "boom",
                    "enumeration", "hsts", "x-frame-options"):
            self.assertNotIn(raw, html)

    def test_only_known_limits_give_one_calm_sentence(self):
        scan = self.make_scan(coverage={
            "checks_run": ["a"],
            "checks_skipped": [
                {"check": "other-pages",
                 "reason": "only the given page is loaded, not the rest of the website"},
                {"check": "consent-banner-interaction",
                 "reason": "no button is clicked in this scan (first load only)"},
                {"check": "tracker-catalogue:complete-data",
                 "reason": "only the hand-written seed list of common trackers is installed"},
                {"check": "dkim", "reason": "selector unknown; DKIM cannot be verified without it"},
            ],
        })
        html = self.bhtml(scan)
        self.assertIn(business.LIMITS_SENTENCE, html)
        self.assertNotIn("could not finish", html)
        self.assertNotIn("could not be carried out", html)
        self.assertNotIn("<strong>4</strong>", html)

    def test_one_failed_check_is_singular(self):
        coverage = business.plain_coverage(
            ["a"], [{"check": "x", "reason": "request failed or timed out"}])
        self.assertEqual(coverage["failed_count"], 1)
        self.assertEqual(coverage["failed"], business.FAILED_SENTENCE["one"])

    def test_skip_kind_known_limits(self):
        from scanners import browser
        from scanners.privacy_notice import SCRIPT_NOTE

        limits = (
            "only the given page is loaded, not the rest of the website",
            "only the first 512 KB of the page were read",
            "no button is clicked in this scan (first load only)",
            "nothing is typed into forms and nothing is clicked",
            "only the hand-written seed list of common trackers is installed",
            "not performed (passive discovery only)",
            "result capped at 500 hostnames",
            "not checked: no privacy policy link was found",
            "not checked: the link points to another site, which is not fetched",
            f"not checked: {SCRIPT_NOTE}",
            f"not checked: page not loaded: {browser.REASON_NAVIGATION}",
            "the page was not reached over HTTPS, so the Secure flag check does not apply",
            "selector unknown; DKIM cannot be verified without it",
            "the time limit was reached; requests after that were not seen",
            "the page was still loading 5 s after it opened; requests made later were not seen",
            f"3 requests were recorded but not sent (2 x {browser.REASON_FAILED}; "
            f"1 x {browser.REASON_WEBSOCKET}); cookies those servers would set may be missing",
            "the page made more than 200 requests; the rest were not sent",
            "not checked: no page text could be read",
            "needs many TLS connections: done by the active tls-check scanner (testssl.sh) "
            "on verified hosts only",
            "",
            None,
        )
        for reason in limits:
            self.assertEqual(business.skip_kind(reason), "limit", reason)

    def test_skip_kind_checks_that_could_not_run(self):
        from reports.combined import REASON_FAILED, REASON_NOT_FINISHED
        from scanners import browser

        failed = (
            "not requested: time budget exhausted",
            "request failed or refused: boom",
            f"request {browser.REASON_FAILED}",
            "not requested: the server asked us to slow down (HTTP 429), so the scan stopped",
            "server answered HTTP 503; could not tell whether the file exists",
            "source unavailable: lookup failed",
            f"not checked: page not loaded: {browser.REASON_FAILED}",
            f"not run: {browser.NO_BROWSER_IMAGE_REASON}",
            "not run: Chromium could not start with its sandbox (No usable sandbox!).",
            "not run: Playwright is not installed in this image.",
            REASON_NOT_FINISHED,
            REASON_FAILED.format(error="ScannerRunError: x"),
        )
        for reason in failed:
            self.assertEqual(business.skip_kind(reason), "failed", reason)

    def test_browser_check_reasons_have_their_own_sentences(self):
        from scanners import browser
        from scanners.privacy_notice import SCRIPT_NOTE

        cases = {
            "not run: Chromium could not start with its sandbox (No usable sandbox!). "
            "The scan does not run without the sandbox.": "protected mode",
            "not run: Chromium could not start (Executable doesn't exist, error). "
            "The scan does not run without the sandbox.": "could not be started",
            "not run: Playwright is not installed in this image.": "could not be started",
            f"not checked: {SCRIPT_NOTE}": "created by scripts",
            "only forms in the page's HTML are read; forms added by scripts, and scripts "
            "that send form data somewhere else, are not seen": "created by scripts",
            "not checked: the link points to another site, which is not fetched":
                "privacy policy is on another website",
            f"not checked: page not loaded: {browser.REASON_NAVIGATION}":
                "took us to another page",
            "the time limit was reached; requests after that were not seen": "out of time",
            "the page was still loading 5 s after it opened; requests made later were not seen":
                "out of time",
            f"request {browser.REASON_FAILED}": "no usable answer",
        }
        for reason, expected in cases.items():
            plain = business.skip_reasons([{"check": "x", "reason": reason}])
            self.assertEqual(len(plain), 1, reason)
            self.assertIn(expected, plain[0]["reason"], reason)
            self.assertNotEqual(plain[0]["reason"], business.SKIP_REASON_FALLBACK, reason)

    def test_fallback_only_for_unknown_reasons(self):
        for reason in ("only the hand-written seed list of common trackers is installed",
                       "", "something new"):
            plain = business.skip_reasons([{"check": "x", "reason": reason}])
            self.assertEqual(plain[0]["reason"], business.SKIP_REASON_FALLBACK, reason)

    def test_browser_reasons_in_the_report(self):
        scan = self.make_scan(coverage={
            "checks_run": ["a"],
            "checks_skipped": [
                {"check": "privacy-policy-reachable",
                 "reason": "not checked: the link points to another site, which is not fetched"},
                {"check": "after-reject",
                 "reason": "not checked: page not loaded: not loaded: the click navigated "
                           "away from the page"},
            ],
        })
        html = self.bhtml(scan)
        # Both are known limits: the calm sentence, no list and no count.
        self.assertIn(business.LIMITS_SENTENCE, html)
        self.assertNotIn("Your privacy policy is on another website.", html)
        self.assertNotIn("could not finish", html)
        self.assertNotIn("Some checks could not be carried out.", html)
        self.assertNotIn("navigated away", html)

    def test_missing_coverage_makes_no_claim(self):
        html = self.bhtml(self.make_scan(coverage={}))
        self.assertIn("do not have a record of which checks ran", html)

    def test_disclaimer_matches_the_technical_one(self):
        html = self.bhtml(self.make_scan())
        self.assertIn("automated check, not a penetration test", html.lower())
        self.assertIn("Checks that were skipped were not carried out", html)

    def test_audience_hook(self):
        scan = self.make_scan()
        self.assertEqual(business.DEFAULT_AUDIENCE, "general")
        self.assertEqual(build_context(scan)["audience"], "general")
        self.assertIn("Website security check", render_business_html(scan, audience="general"))
        with self.assertRaises(ValueError):
            build_context(scan, audience="estate-agents")


# --------------------------------------------------------------------------- #
# No technical detail, masking, escaping
# --------------------------------------------------------------------------- #

class NoTechnicalDetailTests(BusinessFixtures, TestCase):
    def test_evidence_and_technical_fields_never_appear(self):
        code = "exposed-files.env-file"
        scan = self.make_scan(
            scanner="exposed-files",
            findings=[{
                "severity": "critical", "code": code,
                "title": f"Title {SECRET}",
                "location": f"https://example.com/.env?{SECRET}",
                "description": f"Description {SECRET}",
                "evidence": {"status_code": 200, "body": f"DB_PASSWORD={SECRET}",
                             "raw_response": f"HTTP/1.1 200 OK {SECRET}"},
            }],
            coverage={"checks_run": [f"/.env {SECRET}"],
                      "checks_skipped": [{"check": f"/x {SECRET}", "reason": f"error {SECRET}"}]},
        )
        html = self.bhtml(scan)
        self.assertNotIn(SECRET, html)
        entry = get_explanation(code)
        # No address of a finding: the "what we checked" line is technical only.
        self.assertNotIn("https://example.com/.env", html)
        self.assertNotIn('class="checked"', html)
        for text in ("status_code", "raw_response", "DB_PASSWORD", "/.env?", code,
                     "exposed-files", entry["technical"], entry["fix"],
                     "Evidence", "Location"):
            self.assertNotIn(escape(text), html, text)
        for ref in entry["references"]:
            self.assertNotIn(ref, html)
        with NO_SOCKETS:
            text, title = _pdf_layout_text(html)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET, title)

    def test_context_holds_no_scanner_text(self):
        scan = self.make_scan(findings=[{
            "severity": "high", "code": "exposed-files.git-repository", "title": SECRET,
            "location": SECRET, "description": SECRET, "evidence": {"k": SECRET},
        }])
        self.assertNotIn(SECRET, json.dumps(build_context(scan), default=str))

    def test_html_loads_no_external_resources(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": "http-headers.csp-missing", "title": "x",
             "evidence": {"url": "https://cdn.example.net/a.js"}},
        ])
        html = self.bhtml(scan)
        self.assertNotRegex(html, r"(?i)<(link|script|img|iframe|object|embed|video|audio|source)\b")
        self.assertNotRegex(html, r"(?i)\b(src|href)\s*=")
        self.assertNotRegex(html, r"(?i)@import|url\s*\(")
        self.assertIn("<style>", html)


class BusinessTargetMaskingTests(BusinessFixtures, TestCase):
    TARGET_URL = "https://alice:hunter2@example.com/"

    def setUp(self):
        super().setUp()
        url_target = Target.objects.create(kind="url", value=self.TARGET_URL, name=self.TARGET_URL)
        self.scan = self.make_scan(target=url_target)

    def test_target_password_not_in_html(self):
        html = self.bhtml(self.scan)
        self.assertNotIn("hunter2", html)
        title = re.search(r"<title>(.*?)</title>", html, re.S).group(1)
        self.assertIn("[REDACTED:password]", title)
        self.assertIn('<div class="address">https://alice:[REDACTED:password]@example.com/</div>', html)

    def test_target_password_not_in_pdf(self):
        with NO_SOCKETS:
            pdf = render_report(self.scan, "business", "pdf")
            text, title = _pdf_layout_text(self.bhtml(self.scan))
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertNotIn(b"hunter2", pdf)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("hunter2", title)
        self.assertIn("[REDACTED:password]", text)
        self.assertIn("Website security check", text)


class BusinessEscapingTests(BusinessFixtures, TestCase):
    def test_hostile_target_and_finding_text_are_escaped(self):
        hostile = Target.objects.create(
            kind="url", value='https://example.com/"><script>alert(1)</script>',
            name="<img src=x onerror=alert(1)>",
        )
        scan = self.make_scan(target=hostile, findings=[
            {"severity": "high", "code": "<script>alert(2)</script>",
             "title": "<iframe src=//evil>", "description": "<b>bold</b>"},
        ])
        html = self.bhtml(scan)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<iframe", html)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<b>bold", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #

class BusinessPdfTests(BusinessFixtures, TestCase):
    def test_pdf_is_produced_without_network(self):
        scan = self.make_scan(findings=[
            {"severity": "critical", "code": "exposed-files.env-file", "title": "x"},
            {"severity": "medium", "code": "http-headers.csp-missing", "title": "y"},
        ])
        with NO_SOCKETS:
            pdf = render_report(scan, "business", "pdf")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1000)


# --------------------------------------------------------------------------- #
# CLI: report --kind business --format html|pdf
# --------------------------------------------------------------------------- #

class ReportCommandKindTests(BusinessFixtures, TestCase):
    def run_cmd(self, *args):
        out, err = io.StringIO(), io.StringIO()
        call_command("report", *args, stdout=out, stderr=err)
        return out.getvalue(), err.getvalue()

    def test_business_html_to_stdout(self):
        scan = self.make_scan()
        out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--kind", "business",
                              "--user", "alice")
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("Website security check", out)
        self.assertNotIn("Technical report", out)

    def test_business_html_and_pdf_to_file(self):
        scan = self.make_scan()
        with tempfile.TemporaryDirectory() as tmp:
            html_path = os.path.join(tmp, "b.html")
            pdf_path = os.path.join(tmp, "b.pdf")
            out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--kind", "business",
                                  "--user", "alice", "--output", html_path)
            self.assertEqual(out, "")
            with open(html_path, encoding="utf-8") as fh:
                self.assertIn("Website security check", fh.read())
            with NO_SOCKETS:
                self.run_cmd(str(scan.pk), "--format", "pdf", "--kind", "business",
                             "--user", "alice", "--output", pdf_path)
            with open(pdf_path, "rb") as fh:
                self.assertTrue(fh.read().startswith(b"%PDF-"))

    def test_default_kind_is_technical(self):
        scan = self.make_scan()
        out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--user", "alice")
        self.assertIn("Technical report", out)
        out, _ = self.run_cmd(str(scan.pk), "--format", "html", "--kind", "technical",
                              "--user", "alice")
        self.assertIn("Technical report", out)

    def test_kind_is_ignored_for_json(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": "http-headers.csp-missing", "title": "x"},
        ])
        plain, _ = self.run_cmd(str(scan.pk), "--format", "json", "--user", "alice")
        with_kind, _ = self.run_cmd(str(scan.pk), "--format", "json", "--kind", "business",
                                    "--user", "alice")
        self.assertEqual(json.loads(plain), json.loads(with_kind))

    def test_unknown_kind_is_rejected(self):
        from django.core.management.base import CommandError

        scan = self.make_scan()
        with self.assertRaises(CommandError):
            self.run_cmd(str(scan.pk), "--format", "html", "--kind", "executive",
                         "--user", "alice")

    def test_business_report_is_owner_or_staff_only(self):
        from django.core.management.base import CommandError

        scan = self.make_scan()
        with self.assertRaises(CommandError) as ctx:
            self.run_cmd(str(scan.pk), "--format", "html", "--kind", "business", "--user", "bob")
        self.assertIn("not found", str(ctx.exception))


# --------------------------------------------------------------------------- #
# Cookies: counts only, never names
# --------------------------------------------------------------------------- #

COOKIE_NAMES = ("_ga_SECRETNAME", "_fbp_SECRETNAME", "sessionid_SECRETNAME")


def tracker_metadata(total=6):
    """privacy-trackers metadata: 2 advertising cookies, 1 statistics cookie."""
    return {
        "cookie_count": total,
        "detected_trackers": [
            {"vendor": "AdVendor", "category": "advertising", "requests": 2, "cookies": 2},
            {"vendor": "StatsVendor", "category": "analytics", "requests": 1, "cookies": 1},
        ],
        "cookies": [
            {"name": "_fbp_SECRETNAME", "domain": "ads.example.net", "tracker": "AdVendor"},
            {"name": "_ads2_SECRETNAME", "domain": "ads.example.net", "tracker": "AdVendor"},
            {"name": "_ga_SECRETNAME", "domain": "example.com", "tracker": "StatsVendor"},
            {"name": "sessionid_SECRETNAME", "domain": "example.com", "tracker": None},
        ],
    }


class CookieSummaryTests(BusinessFixtures, TestCase):
    def tracker_scan(self, metadata=None, status=Scan.Status.SUCCEEDED):
        scan = self.make_scan(scanner="privacy-trackers", status=status)
        scan.metadata = tracker_metadata() if metadata is None else metadata
        scan.save(update_fields=["metadata"])
        return scan

    def test_counts_and_plain_sentences(self):
        summary = business.cookie_summary([self.tracker_scan()])
        self.assertEqual((summary["total"], summary["advertising"], summary["analytics"]),
                         (6, 2, 1))
        self.assertEqual(summary["text"], (
            "Cookies are small files a website saves in a visitor's browser. Your website "
            "sets 6 cookies before visitors agree to them. 2 of them are used for "
            "advertising. 1 of them is used to count visits."))
        self.assertEqual(summary["what_to_do"], business.COOKIE_WHAT_TO_DO)

    def test_business_report_shows_the_summary_but_no_cookie_names(self):
        html = self.bhtml(self.tracker_scan())
        self.assertIn("Your website sets 6 cookies before visitors agree to them.", html)
        self.assertIn(escape(business.COOKIE_WHAT_TO_DO), html)
        self.assertNotIn("SECRETNAME", html)
        self.assertNotIn("AdVendor", html)
        self.assertNotIn("ads.example.net", html)
        self.assertNotIn("<table", html)

    def test_no_summary_without_a_tracker_result(self):
        self.assertIsNone(business.cookie_summary([self.make_scan()]))
        self.assertIsNone(business.cookie_summary(
            [self.tracker_scan(status=Scan.Status.FAILED)]))
        self.assertIsNone(business.cookie_summary([self.tracker_scan(metadata={})]))
        self.assertIsNone(business.cookie_summary(
            [self.tracker_scan(metadata={"cookie_count": 0})]))
        self.assertIsNone(business.cookie_summary(
            [self.tracker_scan(metadata={"cookie_count": "6"})]))
        self.assertNotIn("before visitors agree to them", self.bhtml(self.make_scan()))

    def test_necessary_cookies_are_named_as_needed(self):
        metadata = {**tracker_metadata(), "necessary_cookie_count": 2}
        summary = business.cookie_summary([self.tracker_scan(metadata)])
        self.assertEqual(summary["necessary"], 2)
        self.assertTrue(summary["text"].endswith(
            "2 of them are needed for the website to work, for example for security or "
            "logins."))
        one = {"cookie_count": 1, "necessary_cookie_count": 1, "cookies": []}
        self.assertIn("It is needed for the website to work",
                      business.cookie_summary([self.tracker_scan(one)])["text"])
        for bad in (True, "2", -1, None):
            with self.subTest(bad=bad):
                metadata = {**tracker_metadata(), "necessary_cookie_count": bad}
                summary = business.cookie_summary([self.tracker_scan(metadata)])
                self.assertEqual(summary["necessary"], 0)
                self.assertNotIn("needed for the website", summary["text"])
        capped = {**tracker_metadata(), "necessary_cookie_count": 99}
        self.assertEqual(business.cookie_summary([self.tracker_scan(capped)])["necessary"], 6)

    def test_one_cookie_reads_naturally(self):
        metadata = {"cookie_count": 1,
                    "detected_trackers": [{"vendor": "AdVendor", "category": "advertising"}],
                    "cookies": [{"name": "x", "tracker": "AdVendor"}]}
        text = business.cookie_summary([self.tracker_scan(metadata)])["text"]
        self.assertIn("Your website sets 1 cookie before visitors agree to them. "
                      "It is used for advertising.", text)

    def test_cookie_texts_have_no_technical_terms(self):
        summary = business.cookie_summary([self.tracker_scan()])
        for text in (summary["text"], summary["what_to_do"]):
            self.assertIsNone(JARGON.search(text), text)
