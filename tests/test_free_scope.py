"""The free public check: three areas only, an honest scope and a calm offer.

A logged-in user's check is not affected (it keeps every passive scanner).
"""

from unittest import mock

from django.core import mail
from django.test import SimpleTestCase, TestCase, override_settings

from apps.public import scope, service
from apps.scans.models import Finding, Scan, Target
from apps.web.domains import passive_domain_scanners
from explanations.loader import plain_texts
from reports import business, combined, render_combined_report
from scanners.registry import scanners
from tests.test_public_check import ResultTestCase

ALL_FREE = sorted(scope.FREE_SCANNERS)
#: The three areas as one phrase: a comma before the last "and" (three or more
#: items), so "cookies and cookie consent" is not grouped with the e-mail area.
AREAS = ("a secure connection and a valid certificate, protection against fake e-mails "
         "sent in your name, and cookies and cookie consent")


class JoinTests(SimpleTestCase):
    def test_comma_before_and_from_three_items(self):
        self.assertEqual(scope._join([]), "")
        self.assertEqual(scope._join(["a"]), "a")
        self.assertEqual(scope._join(["a", "b"]), "a and b")
        self.assertEqual(scope._join(["a", "b", "c"]), "a, b, and c")
        self.assertEqual(scope._join(["a", "b", "c", "d"]), "a, b, c, and d")

    def test_areas_text(self):
        self.assertEqual(scope.areas_text(), AREAS)


class AreaTests(SimpleTestCase):
    def test_three_areas_of_registered_passive_domain_scanners(self):
        self.assertEqual([a.key for a in scope.FREE_AREAS], ["connection", "email", "cookies"])
        self.assertEqual(scope.FREE_SCANNERS, {"tls-certificate", "email-security",
                                               "cookie-flags", "privacy-consent",
                                               "privacy-trackers"})
        for slug in scope.FREE_SCANNERS:
            cls = scanners.get(slug)
            self.assertFalse(cls.is_active, slug)
            self.assertIn("domain", cls.target_kinds, slug)

    @override_settings(BROWSER_SCANS="local")
    def test_public_check_starts_only_the_three_areas(self):
        self.assertEqual(service.passive_slugs(), ALL_FREE)

    @override_settings(BROWSER_SCANS="off")
    def test_browser_free_image_leaves_the_browser_checks_out(self):
        self.assertEqual(service.passive_slugs(),
                         ["cookie-flags", "email-security", "tls-certificate"])

    @override_settings(BROWSER_SCANS="local")
    def test_logged_in_check_is_unchanged(self):
        full = set(passive_domain_scanners())
        self.assertTrue(scope.FREE_SCANNERS < full)
        for slug in ("http-headers", "software-versions", "privacy-names", "privacy-data-leaks",
                     "privacy-notice", "insecure-forms", "asset-discovery"):
            self.assertIn(slug, full)
            self.assertNotIn(slug, service.passive_slugs())

    def test_every_passive_scanner_outside_the_free_check_is_named_as_not_covered(self):
        # One plain line per scanner left out (plus "more than one page").
        outside = {cls.slug for cls in scanners.all()
                   if not cls.is_active and "domain" in cls.target_kinds} - scope.FREE_SCANNERS
        # + exposed files, secure delivery of e-mails (MTA-STS), more than one page
        self.assertEqual(len(scope.NOT_COVERED), len(outside) + 3)
        self.assertIn("secure delivery of your e-mails", scope.NOT_COVERED)

    def test_partial_sentence_for_an_area_that_did_not_start(self):
        full = scope.free_check_context(ALL_FREE)
        self.assertEqual(full["partial"], [])
        no_browser = scope.free_check_context(["tls-certificate", "email-security",
                                               "cookie-flags"])
        self.assertEqual(no_browser["partial"], [scope.FREE_AREAS[2].partial])
        self.assertIn("three basic things", full["areas_sentence"])
        self.assertEqual(full["areas_sentence"],
                         f"This free check looks at three basic things: {AREAS}.")
        self.assertEqual(full["cta"], "Want the full check? Contact Iceberg Digital.")


class ContactSettingTests(SimpleTestCase):
    def test_empty_gives_no_link(self):
        for value in ("", "   "):
            with self.settings(PUBLIC_FULL_CHECK_CONTACT=value):
                self.assertIsNone(scope.contact())

    def test_e_mail_address(self):
        with self.settings(PUBLIC_FULL_CHECK_CONTACT="hello@iceberg.example"):
            self.assertEqual(scope.contact(), {"href": "mailto:hello@iceberg.example",
                                               "text": "hello@iceberg.example"})

    def test_https_link(self):
        url = "https://iceberg.example/contact"
        with self.settings(PUBLIC_FULL_CHECK_CONTACT=url):
            self.assertEqual(scope.contact(), {"href": url, "text": url})

    def test_anything_else_is_ignored(self):
        for value in ("http://iceberg.example/", "javascript:alert(1)", "mailto:x@y.example",
                      "not an address", "https://", "data:text/html,hi"):
            with self.settings(PUBLIC_FULL_CHECK_CONTACT=value), \
                    self.assertLogs("apps.public", level="WARNING"):
                self.assertIsNone(scope.contact(), value)


class FreeReportTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.co.uk",
                                            name="example.co.uk")
        self.scans = [Scan.objects.create(
            target=self.target, scanner=slug, status=Scan.Status.SUCCEEDED, requested_by="t",
            coverage={"checks_run": [f"{slug}:a"], "checks_skipped": []}) for slug in ALL_FREE]

    def free(self, **settings):
        with self.settings(**settings):
            return scope.free_check_context(s.scanner for s in self.scans)

    def test_business_report_names_the_areas_and_what_it_does_not_cover(self):
        html = combined.render_business_html(self.scans, free_check=self.free())
        self.assertIn(scope.free_check_context(ALL_FREE)["areas_sentence"], html)
        self.assertIn(AREAS, html)
        technical = combined.render_technical_html(self.scans, free_check=self.free())
        self.assertIn(AREAS, technical)
        self.assertIn("The full check also looks at:", html)
        for item in scope.NOT_COVERED:
            self.assertIn(f"<li>{item.replace(chr(39), '&#x27;')}</li>", html)
        self.assertIn("Want the full check? Contact Iceberg Digital.</p>", html)
        self.assertNotIn(business.COMBINED_LIMITS_SENTENCE, html)
        self.assertNotIn("<a href", html.split("What we checked")[1].split("Please note")[0])

    def test_contact_link_in_the_reports(self):
        free = self.free(PUBLIC_FULL_CHECK_CONTACT="hello@iceberg.example")
        biz = combined.render_business_html(self.scans, free_check=free)
        tech = combined.render_technical_html(self.scans, free_check=free)
        for html in (biz, tech):
            self.assertIn('Contact Iceberg Digital. <a href="mailto:hello@iceberg.example">'
                          'hello@iceberg.example</a>', html)

    def test_technical_report_lists_the_scanners_of_each_area(self):
        html = combined.render_technical_html(self.scans, free_check=self.free())
        self.assertIn("<h4>Free check</h4>", html)
        self.assertIn("cookie-flags, privacy-consent, privacy-trackers", html)
        self.assertIn("The full check also looks at:", html)

    def test_logged_in_reports_have_no_free_check_text(self):
        for kind in ("business", "technical"):
            html = render_combined_report(self.scans, kind, "html").decode()
            self.assertNotIn("Want the full check", html)
            self.assertNotIn("The full check also looks at", html)
        self.assertIn(business.COMBINED_LIMITS_SENTENCE,
                      combined.render_business_html(self.scans))

    def test_findings_outside_the_areas_cannot_appear(self):
        # Only the free scanners are started, so nothing else is in the report;
        # and what is not checked is named, never shown as clean.
        Finding.objects.create(scan=self.scans[0], severity="low",
                               code="cookie-flags.missing-secure", title="x")
        html = combined.render_business_html(self.scans, free_check=self.free())
        self.assertIn("software on your website that is out of date", html)


class FreeEmailTests(ResultTestCase):
    def setUp(self):
        super().setUp()
        self.req = self.scanning_request()
        for slug in ALL_FREE:
            self.add_scan(self.req, slug, coverage={"checks_run": [f"{slug}:a"],
                                                    "checks_skipped": []})
        pdf = mock.patch("reports.pdf.html_to_pdf", return_value=b"%PDF-1.7 test")
        pdf.start()
        self.addCleanup(pdf.stop)

    def body(self):
        service.finalize(self.req.pk)
        return mail.outbox[0].body

    def test_e_mail_lists_what_the_full_check_also_looks_at(self):
        body = self.body()
        self.assertIn("This free check looks at three basic things:", body)
        self.assertIn(AREAS, " ".join(body.split()))  # undo any line wrapping
        self.assertIn("The full check also looks at:\n- the security settings", body)
        for item in scope.NOT_COVERED:
            self.assertIn(f"- {item}\n", body)
        self.assertIn("Want the full check? Contact Iceberg Digital.\n", body)
        self.assertNotIn(business.COMBINED_LIMITS_SENTENCE, body)

    @override_settings(PUBLIC_FULL_CHECK_CONTACT="https://iceberg.example/full-check")
    def test_e_mail_with_contact(self):
        self.assertIn("Want the full check? Contact Iceberg Digital. "
                      "https://iceberg.example/full-check\n", self.body())

    def test_browser_checks_not_started_are_said(self):
        self.req.scans.filter(scanner__in=["privacy-consent", "privacy-trackers"]).delete()
        self.assertIn(scope.FREE_AREAS[2].partial, self.body())


MTA = "email-security.mta-sts-missing"
SPF = "email-security.spf-missing"


class MtaStsFilterTests(TestCase):
    """The free check shows SPF and DMARC only; every other check keeps MTA-STS."""

    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.co.uk",
                                            name="example.co.uk")
        self.scans = []
        for slug in ALL_FREE:
            coverage = {"checks_run": [f"{slug}:a"], "checks_skipped": []}
            if slug == "email-security":
                coverage = {"checks_run": ["spf", "dmarc", "mta-sts"], "checks_skipped": [
                    {"check": "dkim", "reason": "selector unknown; DKIM cannot be verified "
                                                "without it"},
                    {"check": "tls-rpt", "reason": "request failed"}]}
            self.scans.append(Scan.objects.create(
                target=self.target, scanner=slug, status=Scan.Status.SUCCEEDED,
                requested_by="t", coverage=coverage))
        email = next(s for s in self.scans if s.scanner == "email-security")
        Finding.objects.create(scan=email, severity="low", code=MTA, title="Missing MTA-STS",
                               location="example.co.uk")
        Finding.objects.create(scan=email, severity="medium", code=SPF, title="Missing SPF",
                               location="example.co.uk")
        self.free = scope.free_check_context(ALL_FREE)

    def test_free_check_has_no_mta_sts_finding(self):
        tech = combined.render_technical_html(self.scans, free_check=self.free)
        biz = combined.render_business_html(self.scans, free_check=self.free)
        self.assertIn(SPF, tech)
        self.assertNotIn(MTA, tech)
        self.assertNotIn("MTA-STS", tech)  # not even in the scanner's name
        self.assertIn("Email security (SPF, DMARC)", tech)
        self.assertNotIn("<code>mta-sts</code>", tech)
        self.assertIn(plain_texts(SPF)["title"].replace("'", "&#x27;"), biz)
        self.assertNotIn(plain_texts(MTA)["title"].replace("'", "&#x27;"), biz)
        summary = combined.build_summary(self.scans, self.free)
        self.assertEqual(summary["counts"]["total"], 1)
        self.assertEqual(summary["counts"]["low"], 0)

    def test_full_check_keeps_mta_sts(self):
        tech = combined.render_technical_html(self.scans)
        biz = combined.render_business_html(self.scans)
        self.assertIn(MTA, tech)
        self.assertIn("<code>mta-sts</code>", tech)
        self.assertIn("Email security (SPF, DMARC, MTA-STS)", tech)
        self.assertIn(plain_texts(MTA)["title"].replace("'", "&#x27;"), biz)
        self.assertEqual(combined.build_summary(self.scans)["counts"]["total"], 2)
        rows = combined.finding_rows(self.scans)["findings"]  # logged-in result page
        self.assertIn(MTA, {code for row in rows for code in row["codes"]})

    def test_hidden_checks_do_not_count_as_failed(self):
        self.assertEqual(combined.plain_coverage(self.scans, self.free)["failed_count"], 0)
        self.assertEqual(combined.plain_coverage(self.scans)["failed_count"], 1)

    def test_only_email_security_is_filtered(self):
        other = Finding.objects.create(scan=self.scans[0], severity="low",
                                       code="cookie-flags.mta-sts-lookalike", title="x")
        items = combined._finding_items(self.scans, combined.hidden_parts(self.free))
        self.assertIn(other.code, {i["code"] for i in items})
        self.assertNotIn(MTA, {i["code"] for i in items})


class MtaStsEmailTests(ResultTestCase):
    def test_free_e_mail_shows_spf_but_not_mta_sts(self):
        req = self.scanning_request()
        for slug in ALL_FREE:
            scan = self.add_scan(req, slug, coverage={"checks_run": ["a"], "checks_skipped": []})
            if slug == "email-security":
                Finding.objects.create(scan=scan, severity="high", code=MTA, title="x")
                Finding.objects.create(scan=scan, severity="medium", code=SPF, title="y")
        with mock.patch("reports.pdf.html_to_pdf", return_value=b"%PDF-1.7 test"):
            service.finalize(req.pk)
        body = mail.outbox[0].body
        self.assertIn(plain_texts(SPF)["title"], body)
        self.assertNotIn(plain_texts(MTA)["title"], body)
        self.assertIn("- secure delivery of your e-mails\n", body)
        self.assertIn("Overall status: Amber", body)  # the hidden high finding does not count
