"""The "what we checked" line under each finding (reports.evidence).

Pure functions and rendered reports; no network.
"""

import secrets

from django.test import SimpleTestCase, TestCase

from apps.scans.models import Finding, Scan, Target
from explanations.loader import get_explanation
from reports import render_report
from reports.evidence import MAX_LINE_CHARS, evidence_line, safe_where

HSTS = "http-headers.hsts-missing"


class SafeWhereTests(SimpleTestCase):
    def test_url_keeps_scheme_host_and_path_only(self):
        self.assertEqual(safe_where("https://Example.co.uk/a/b?x=1#frag"),
                         "https://example.co.uk/a/b")
        self.assertEqual(safe_where("https://example.co.uk"), "https://example.co.uk/")
        self.assertEqual(safe_where("http://example.co.uk:8080/"), "http://example.co.uk:8080/")

    def test_user_info_is_dropped(self):
        # User name and password are put together here (made per run), so the
        # file holds no literal credential URL.
        userinfo = "admin" + ":" + secrets.token_urlsafe(12)
        url = "https://" + userinfo + "@" + "example.co.uk/x"
        self.assertEqual(safe_where(url), "https://example.co.uk/x")

    def test_hostnames_and_host_port(self):
        self.assertEqual(safe_where("example.co.uk"), "example.co.uk")
        self.assertEqual(safe_where("example.co.uk:443"), "example.co.uk:443")

    def test_unusable_locations_give_nothing(self):
        for value in ("", None, "/relative/path", "jane.doe@example.co.uk",
                      "mailto:jane@example.co.uk", "ftp://example.co.uk/",
                      "some free text", "javascript:alert(1)", "https:///nohost",
                      'https://example.co.uk/"><img src=x>'):
            self.assertEqual(safe_where(value), "", value)

    def test_token_like_path_is_reduced_to_the_site(self):
        self.assertEqual(safe_where("https://example.co.uk/reset/a1b2c3d4e5f6a7b8c9d0e1f2"),
                         "https://example.co.uk/")
        self.assertEqual(safe_where("https://example.co.uk/x/%41%42"), "https://example.co.uk/")
        # Ordinary paths stay.
        self.assertEqual(safe_where("https://example.co.uk/wp-login.php"),
                         "https://example.co.uk/wp-login.php")
        self.assertEqual(safe_where("https://example.co.uk/blog/2024/05/"),
                         "https://example.co.uk/blog/2024/05/")

    def test_long_path_is_shortened(self):
        where = safe_where("https://example.co.uk/" + "/".join(["section"] * 20))
        self.assertTrue(where.endswith("…"))
        self.assertLess(len(where), 120)


class EvidenceLineTests(SimpleTestCase):
    def test_example_sentence(self):
        line = evidence_line({"code": HSTS, "location": "https://example.co.uk/"})
        self.assertEqual(line, "Checked https://example.co.uk/: the Strict-Transport-Security "
                               "header was not present.")

    def test_no_location_no_line(self):
        self.assertEqual(evidence_line({"code": HSTS, "location": ""}), "")
        self.assertEqual(evidence_line({"code": HSTS}), "")

    def test_unknown_code_no_line(self):
        self.assertEqual(evidence_line({"code": "nope.unknown",
                                        "location": "https://example.co.uk/"}), "")
        self.assertEqual(evidence_line({"code": "", "location": "https://example.co.uk/"}), "")

    def test_title_is_used_without_a_checked_text(self):
        code = "exposed-files.env-file"
        entry = get_explanation(code)
        self.assertNotIn("checked", entry)
        line = evidence_line({"code": code, "location": "https://example.co.uk/.env"})
        self.assertTrue(line.startswith("Checked https://example.co.uk/.env: "))
        self.assertIn(entry["title"][1:].rstrip("."), line)

    def test_one_sentence_and_capped(self):
        line = evidence_line({"code": HSTS,
                              "location": "https://example.co.uk/" + "a/" * 200})
        self.assertLessEqual(len(line), MAX_LINE_CHARS)
        self.assertEqual(line.count(". "), 0)

    def test_personal_data_findings_show_only_the_site(self):
        for code in ("privacy-names.names-on-pages",
                     "privacy-data-leaks.personal-data-in-third-party-request"):
            line = evidence_line({"code": code,
                                  "location": "https://example.co.uk/team/jane-smith"})
            self.assertTrue(line.startswith("Checked https://example.co.uk/: "), line)
            self.assertNotIn("jane", line)

    def test_evidence_values_are_never_used(self):
        line = evidence_line({"code": HSTS, "location": "https://example.co.uk/",
                              "title": "TITLE-X", "description": "DESC-X",
                              "evidence": {"body": "BODY-X", "email": "a@b.example"}})
        for marker in ("TITLE-X", "DESC-X", "BODY-X", "@"):
            self.assertNotIn(marker, line)


class ReportsShowTheLineTests(TestCase):
    def setUp(self):
        target = Target.objects.create(kind="domain", value="example.co.uk",
                                       name="example.co.uk")
        self.scan = Scan.objects.create(target=target, scanner="http-headers",
                                        status=Scan.Status.SUCCEEDED,
                                        coverage={"checks_run": ["http-headers:hsts"]})
        Finding.objects.create(scan=self.scan, severity="medium", code=HSTS,
                               title="t", location="https://example.co.uk/?sid=SID-SECRET")
        Finding.objects.create(scan=self.scan, severity="low",
                               code="http-headers.referrer-policy-missing", title="t")

    def test_technical_report_only(self):
        expected = ("Checked https://example.co.uk/: the Strict-Transport-Security header "
                    "was not present.")
        html = render_report(self.scan, "technical", "html").decode()
        self.assertIn(expected, html)
        self.assertEqual(html.count('<p class="checked">'), 1)
        # The business report shows plain texts only (no header names, no address).
        html = render_report(self.scan, "business", "html").decode()
        self.assertNotIn(expected, html)
        self.assertNotIn('class="checked"', html)
        self.assertNotIn("Strict-Transport-Security", html)
        self.assertNotIn("SID-SECRET", html)
