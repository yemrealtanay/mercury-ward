"""Technical report summary: known limits and checks that could not run, counted apart.

The business report split skipped checks into known limits and checks that
really could not run (``reports.business.skip_kind``, #52). The technical
report's summary uses the same split, so a free check whose skipped checks
are all known limits no longer reads "could not be carried out".
"""

from django.test import TestCase

from apps.public import scope
from apps.scans.models import Scan, Target
from reports import combined, render_report

LIMIT_REASONS = (
    "only the given page is read, not the rest of the website",
    "selector unknown; DKIM cannot be verified without it",
    "on verified hosts only",
)
TIMEOUT = "request timed out after 10 s"


def make_scan(target, scanner, *, run, skipped):
    return Scan.objects.create(target=target, scanner=scanner, status=Scan.Status.SUCCEEDED,
                               requested_by="t",
                               coverage={"checks_run": list(run), "checks_skipped": list(skipped)})


def limits(prefix, count):
    return [{"check": f"{prefix}:{i}", "reason": LIMIT_REASONS[i % len(LIMIT_REASONS)]}
            for i in range(count)]


def text(html):
    return " ".join(html.split())


class FreeCheckTechnicalSummaryTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.co.uk",
                                            name="example.co.uk")
        # 18 checks ran, 13 skipped as known limits (as in the live free check).
        self.scans = [
            make_scan(self.target, "tls-certificate", run=[f"tls:{i}" for i in range(6)],
                      skipped=limits("tls", 4)),
            make_scan(self.target, "email-security", run=["spf", "dmarc"],
                      skipped=limits("email", 1)),
            make_scan(self.target, "cookie-flags", run=[f"cookie:{i}" for i in range(10)],
                      skipped=limits("cookie", 8)),
        ]
        self.free = scope.free_check_context(s.scanner for s in self.scans)

    def html(self):
        return text(combined.render_technical_html(self.scans, free_check=self.free))

    def test_known_limits_only(self):
        html = self.html()
        self.assertNotIn("could not be carried out", html)
        self.assertNotIn("could not run", html)
        self.assertNotIn("skipped and not performed", html)
        self.assertIn("We ran 18 checks. 13 more checks are outside what this check covers "
                      "(listed under Scope).", html)
        self.assertIn("from 18 checks that ran; 13 more checks are outside what this check "
                      "covers and were not performed.", html)

    def test_a_check_that_timed_out_is_counted_on_its_own(self):
        email = self.scans[1]
        email.coverage["checks_skipped"].append({"check": "spf-lookup", "reason": TIMEOUT})
        email.coverage["checks_skipped"].append({"check": "dmarc-rua", "reason": TIMEOUT})
        email.save()
        html = self.html()
        self.assertNotIn("could not be carried out", html)
        self.assertIn("We ran 18 checks. 13 more checks are outside what this check covers "
                      "(listed under Scope). 2 checks could not run.", html)
        self.assertIn("13 more checks are outside what this check covers and were not "
                      "performed; 2 checks could not run.", html)


class SingleScanTechnicalSummaryTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value="example.co.uk",
                                            name="example.co.uk")

    def html(self, skipped):
        scan = make_scan(self.target, "tls-certificate", run=["a", "b", "c"], skipped=skipped)
        return text(render_report(scan, "technical", "html").decode())

    def test_known_limit(self):
        html = self.html(limits("tls", 1))
        self.assertNotIn("could not be carried out", html)
        self.assertIn("We ran 3 checks. 1 more check is outside what this check covers "
                      "(listed under Scope).", html)
        self.assertIn("from 3 checks that ran; 1 more check is outside what this check "
                      "covers and was not performed.", html)

    def test_timeout(self):
        html = self.html([{"check": "chain", "reason": TIMEOUT}])
        self.assertNotIn("could not be carried out", html)
        self.assertNotIn("outside what this check covers", html)
        self.assertIn("We ran 3 checks. 1 check could not run.", html)
        self.assertIn("from 3 checks that ran; 1 check could not run.", html)

    def test_nothing_skipped(self):
        html = self.html([])
        self.assertIn("We ran 3 checks.", html)
        self.assertIn("from 3 checks that ran.", html)
