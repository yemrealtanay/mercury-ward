"""insecure-forms scanner (S4-03): form actions, page scheme, severities (no network)."""

import json
from unittest import mock

from django.test import SimpleTestCase

from scanners import insecure_forms, netguard, page_html
from scanners.insecure_forms import InsecureFormsScanner, analyse
from tests.test_scanner_privacy_notice import HTML, FakeWeb, _Target, page

HTTPS = "https://www.shop.example.co.uk/"
HTTP = "http://www.shop.example.co.uk/"


def run(url, body, status=200):
    web = FakeWeb({url: (status, HTML, body)})
    with mock.patch.object(netguard, "safe_get", side_effect=web):
        result = InsecureFormsScanner().run(_Target(url))
    return result, web


def by_code(result):
    out = {}
    for finding in result.findings:
        out.setdefault(finding.code, []).append(finding)
    return out


LOGIN = ('<form action="{action}" method="post"><input type="email" name="user_mail">'
         '<input type="password" name="secretpw"><input type="hidden" name="csrf" value="TOKEN123">'
         '<button>Log in</button></form>')
SEARCH = '<form action="{action}"><input type="search" name="q"><select name="sort"></select></form>'


class ActionTests(SimpleTestCase):
    def test_https_page_with_http_action(self):
        result, web = run(HTTPS, page(LOGIN.format(action="http://login.example.net/auth?next=x")))
        found = by_code(result)
        self.assertEqual(set(found), {"insecure-forms.form-sends-over-http"})
        [finding] = found["insecure-forms.form-sends-over-http"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["action"], "login.example.net/auth")  # no query
        self.assertEqual(finding.evidence["field_types"], ["email", "password"])
        self.assertEqual(finding.evidence["method"], "post")
        self.assertEqual(len(web.calls), 1)

    def test_https_page_with_https_or_relative_action_is_fine(self):
        for action in ("/login", "https://login.example.net/auth", "", "javascript:void(0)"):
            with self.subTest(action=action):
                result, _ = run(HTTPS, page(LOGIN.format(action=action)))
                self.assertEqual(result.findings, [])
                self.assertEqual(result.checks_run, insecure_forms.CHECKS)

    def test_http_page_relative_action_gives_page_finding_only(self):
        result, _ = run(HTTP, page(LOGIN.format(action="/login")))
        self.assertEqual(set(by_code(result)), {"insecure-forms.form-page-over-http"})
        self.assertFalse(result.metadata["page_https"])

    def test_http_page_with_hard_coded_http_action_gives_both(self):
        result, _ = run(HTTP, page(LOGIN.format(action="http://www.shop.example.co.uk/login")))
        self.assertEqual(set(by_code(result)), {"insecure-forms.form-sends-over-http",
                                                "insecure-forms.form-page-over-http"})

    def test_base_href_is_honoured(self):
        body = page(LOGIN.format(action="login"), head='<base href="http://old.example.co.uk/">')
        result, _ = run(HTTPS, body)
        [finding] = result.findings
        self.assertEqual(finding.evidence["action"], "old.example.co.uk/login")


class SeverityTests(SimpleTestCase):
    def test_field_types_decide_severity(self):
        cases = {
            '<input type="password">': "high",
            '<input type="email">': "high",
            '<input type="tel">': "high",
            '<input type="text" name="first_name">': "high",
            '<input type="text" autocomplete="given-name">': "high",
            '<input name="fullName">': "high",
            '<input type="text" name="topic">': "medium",
            '<textarea name="message"></textarea>': "medium",
            '<input type="number" name="qty">': "medium",
            '<input type="text" name="username_hint_box">': "medium",
        }
        for field, expected in cases.items():
            with self.subTest(field=field):
                body = page(f'<form action="http://x.example.net/f" method="post">{field}</form>')
                result, _ = run(HTTPS, body)
                [finding] = result.findings
                self.assertEqual(finding.severity, expected)

    def test_name_field_is_reported_as_type_not_name(self):
        body = page('<form action="http://x.example.net/f"><input name="surname" value="Smith">'
                    '<input type="email" name="private_mail_field"></form>')
        result, _ = run(HTTPS, body)
        evidence = result.findings[0].evidence
        self.assertEqual(evidence["field_types"], ["email", "text (name)"])
        dump = json.dumps([[f.title, f.description, f.evidence] for f in result.findings]
                          + [result.metadata])
        for name in ("surname", "private_mail_field", "Smith", "TOKEN123"):
            self.assertNotIn(name, dump)

    def test_forms_without_visitor_fields_and_dialogs_are_ignored(self):
        body = page('<form action="http://x.example.net/cart" method="post">'
                    '<input type="hidden" name="id" value="1"><button>Add</button></form>'
                    '<form method="dialog"><input type="text" name="q"></form>')
        result, _ = run(HTTPS, body)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.metadata["forms_ignored"], 2)

    def test_one_finding_per_form(self):
        body = page(LOGIN.format(action="http://a.example.net/1")
                    + SEARCH.format(action="http://a.example.net/2"))
        result, _ = run(HTTPS, body)
        self.assertEqual([(f.evidence["form"], f.severity) for f in result.findings],
                         [(1, "high"), (2, "medium")])


class SafetyTests(SimpleTestCase):
    def test_form_is_never_submitted(self):
        body = page(LOGIN.format(action="http://login.example.net/auth"))
        result, web = run(HTTPS, body)
        self.assertEqual([u for u, _ in web.calls], [HTTPS])  # the page only
        self.assertTrue(result.findings)

    def test_scripts_coverage_note_and_error_page(self):
        result, _ = run(HTTPS, page("<p>no forms</p>"))
        self.assertIn("forms-built-by-scripts", {s["check"] for s in result.checks_skipped})
        result, _ = run(HTTPS, b"err", status=500)
        self.assertEqual(result.checks_run, [])
        self.assertTrue({"forms-on-page", "form-targets", "page-encryption"}
                        <= {s["check"] for s in result.checks_skipped})

    def test_parser_limits(self):
        many = "".join(f'<form action="http://x.example.net/{i}"><input type="text"></form>'
                       for i in range(page_html.MAX_FORMS + 5))
        parsed = page_html.parse(page(many).decode())
        self.assertEqual(len(parsed.forms), page_html.MAX_FORMS)
        self.assertTrue(parsed.truncated)
        outcome = analyse(HTTPS, parsed)
        self.assertLessEqual(len(outcome["findings"]), insecure_forms.MAX_FINDINGS_PER_CODE)

    def test_registered_as_passive(self):
        from scanners.registry import scanners

        self.assertIs(scanners.get("insecure-forms"), InsecureFormsScanner)
        self.assertFalse(InsecureFormsScanner.is_active)
