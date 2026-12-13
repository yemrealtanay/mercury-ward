"""email-security on an alias (CNAME): SPF and DMARC of the organisational domain.

A hostname such as ``app.mercuryward.co.uk`` that is a CNAME cannot have TXT
records, so "SPF missing" for it was a false alarm. All DNS is mocked: the
CNAME lookup, the SPF/DMARC lookups (``checkdmarc``) and the MX/MTA-STS ones.
"""

from unittest import mock

import dns.resolver
from django.test import SimpleTestCase, TestCase

from apps.scans.models import Scan, Target
from reports import combined, render_report
from scanners import email_security as es
from scanners.email_security import EmailSecurityScanner

ALIAS = "app.mercuryward.co.uk"
ORG = "mercuryward.co.uk"
CNAME_TARGET = "mercury-ward-production.up.railway.app"

SPF_OK = {"valid": True, "record": "v=spf1 include:_spf.example.net -all",
          "parsed": {"all": "fail"}, "dns_lookups": 2}
SPF_NONE = {"valid": False, "record": None, "error": "no SPF record"}
DMARC_NONE = {"valid": False, "record": None, "location": None,
              "error": "A DMARC record does not exist."}


def dmarc(p="reject", sp=None):
    tags = {"p": {"value": p, "explicit": True},
            "rua": {"value": [{"scheme": "mailto", "address": "d@mercuryward.co.uk"}],
                    "explicit": True}}
    tags["sp"] = {"value": sp or p, "explicit": sp is not None}
    record = f"v=DMARC1; p={p};" + (f" sp={sp};" if sp else "") + " rua=mailto:d@mercuryward.co.uk"
    return {"valid": True, "record": record, "location": ORG, "tags": tags, "warnings": []}


class FakeCname:
    def __init__(self, target):
        self.target = target + "."


def resolve(cnames):
    """A ``dns.resolver.resolve`` double that knows only CNAME lookups."""
    def _resolve(name, rdtype, lifetime=None):
        if rdtype != "CNAME":
            raise AssertionError(f"unexpected {rdtype} lookup for {name}")
        if name in cnames:
            return [FakeCname(cnames[name])]
        raise dns.resolver.NoAnswer()
    return _resolve


class T:
    def __init__(self, value):
        self.value = value


class AliasRunTests(SimpleTestCase):
    def run_scan(self, host, *, spf, dmarc_by_domain, cnames=None):
        """Run the scanner with mocked DNS; returns (result, domains asked for SPF/DMARC)."""
        asked = []

        def check_spf(domain, timeout=None):
            asked.append(("spf", domain))
            return spf.get(domain, SPF_NONE)

        def check_dmarc(domain, timeout=None):
            asked.append(("dmarc", domain))
            return dmarc_by_domain.get(domain, DMARC_NONE)

        with mock.patch("scanners.email_security.dns.resolver.resolve",
                        side_effect=resolve(cnames or {})), \
                mock.patch("scanners.email_security.check_spf", side_effect=check_spf), \
                mock.patch("scanners.email_security.check_dmarc", side_effect=check_dmarc), \
                mock.patch("scanners.email_security.has_mx_records", return_value=True), \
                mock.patch("scanners.email_security.check_mta_sts",
                           return_value={"valid": True, "policy": {"mode": "enforce"}}):
            result = EmailSecurityScanner().run(T(host))
        return result, asked

    def codes(self, result):
        return sorted(f.code for f in result.findings)

    def test_alias_with_org_dmarc_covering_subdomains_has_no_spf_missing(self):
        result, asked = self.run_scan(ALIAS, spf={ORG: SPF_OK}, dmarc_by_domain={ORG: dmarc()},
                                      cnames={ALIAS: CNAME_TARGET})
        self.assertEqual(asked, [("spf", ORG), ("dmarc", ORG)])  # never the alias itself
        self.assertEqual(self.codes(result), [])
        self.assertEqual(result.metadata["domain"], ALIAS)
        self.assertEqual(result.metadata["checked_domain"], ORG)
        self.assertEqual(result.metadata["alias_of"], CNAME_TARGET)
        (note,) = result.metadata["notes"]
        self.assertIn(f"{ALIAS} is an alias (CNAME) of {CNAME_TARGET}", note)
        self.assertIn(f"The DMARC record of {ORG} covers its subdomains", note)
        self.assertIn("none is reported as missing", note)

    def test_sp_tag_decides_whether_subdomains_are_covered(self):
        result, _ = self.run_scan(ALIAS, spf={ORG: SPF_OK},
                                  dmarc_by_domain={ORG: dmarc(p="reject", sp="none")},
                                  cnames={ALIAS: CNAME_TARGET})
        (note,) = result.metadata["notes"]
        self.assertIn("policy for subdomains is none", note)
        self.assertNotIn("covers its subdomains", note)
        self.assertEqual(self.codes(result), [])  # SPF exists on the organisational domain

    def test_quarantine_covers_subdomains(self):
        result, _ = self.run_scan(ALIAS, spf={ORG: SPF_OK},
                                  dmarc_by_domain={ORG: dmarc(p="none", sp="quarantine")},
                                  cnames={ALIAS: CNAME_TARGET})
        self.assertIn("covers its subdomains (policy for subdomains: quarantine)",
                      result.metadata["notes"][0])
        # p=none on the organisational domain itself is still reported, for that domain.
        self.assertEqual(self.codes(result), ["email-security.dmarc-policy-none"])
        self.assertEqual(result.findings[0].location, ORG)

    def test_org_without_spf_and_dmarc_is_reported_for_the_org(self):
        result, _ = self.run_scan(ALIAS, spf={}, dmarc_by_domain={},
                                  cnames={ALIAS: CNAME_TARGET})
        self.assertEqual(self.codes(result),
                         ["email-security.dmarc-missing", "email-security.spf-missing"])
        for finding in result.findings:
            self.assertEqual(finding.location, ORG)
            self.assertTrue(finding.title.endswith(f"on {ORG}"), finding.title)
            self.assertIn(f"This is about {ORG}, the organisational domain of {ALIAS}",
                          finding.description)
            self.assertIn(f"{ALIAS} is an alias (CNAME)", finding.description)
            self.assertEqual(finding.evidence["domain"], ORG)
            self.assertEqual(finding.evidence["checked_for"], ALIAS)
        self.assertIn(f"Any finding below is about {ORG}.", result.metadata["notes"][0])

    def test_alias_with_own_spf_target_records_is_not_asked(self):
        # The alias target publishes an SPF record; it says nothing about our domain.
        result, asked = self.run_scan(ALIAS, spf={ALIAS: SPF_OK}, dmarc_by_domain={},
                                      cnames={ALIAS: CNAME_TARGET})
        self.assertNotIn(("spf", ALIAS), asked)
        self.assertIn("email-security.spf-missing", self.codes(result))

    def test_not_an_alias_is_checked_itself_as_before(self):
        result, asked = self.run_scan("shop.example.co.uk", spf={}, dmarc_by_domain={})
        self.assertEqual(asked, [("spf", "shop.example.co.uk"), ("dmarc", "shop.example.co.uk")])
        self.assertIn("email-security.spf-missing", self.codes(result))
        spf = next(f for f in result.findings if f.code == "email-security.spf-missing")
        self.assertEqual(spf.title, "Missing SPF record")
        self.assertEqual(spf.location, "shop.example.co.uk")
        self.assertEqual(result.metadata["notes"], [])
        self.assertIsNone(result.metadata["alias_of"])

    # --- SPF missing while DMARC is enforced --------------------------------------

    def test_spf_missing_with_dmarc_reject_or_quarantine_is_low(self):
        for policy in ("reject", "quarantine"):
            with self.subTest(policy=policy):
                result, _ = self.run_scan(ORG, spf={}, dmarc_by_domain={ORG: dmarc(p=policy)})
                self.assertEqual(self.codes(result),
                                 ["email-security.spf-missing-dmarc-enforced"])
                (finding,) = result.findings
                self.assertEqual(finding.severity, "low")
                self.assertEqual(finding.location, ORG)
                self.assertIn("already sent to spam or rejected", finding.description)
                self.assertEqual(result.metadata["notes"], [])

    def test_spf_missing_with_dmarc_none_keeps_the_old_finding(self):
        result, _ = self.run_scan(ORG, spf={}, dmarc_by_domain={ORG: dmarc(p="none")})
        self.assertEqual(self.codes(result),
                         ["email-security.dmarc-policy-none", "email-security.spf-missing"])
        spf = next(f for f in result.findings if f.code == "email-security.spf-missing")
        self.assertEqual(spf.severity, "medium")
        self.assertEqual(spf.title, "Missing SPF record")

    def test_spf_missing_without_dmarc_keeps_the_old_finding(self):
        result, _ = self.run_scan(ORG, spf={}, dmarc_by_domain={})
        self.assertIn("email-security.spf-missing", self.codes(result))
        self.assertNotIn("email-security.spf-missing-dmarc-enforced", self.codes(result))

    def test_alias_org_without_spf_and_subdomain_quarantine(self):
        # The live case: mercuryward.co.uk has no SPF, DMARC p=quarantine for itself
        # and its subdomains; app.mercuryward.co.uk is a CNAME.
        result, _ = self.run_scan(ALIAS, spf={},
                                  dmarc_by_domain={ORG: dmarc(p="quarantine", sp="quarantine")},
                                  cnames={ALIAS: CNAME_TARGET})
        self.assertEqual(self.codes(result), ["email-security.spf-missing-dmarc-enforced"])
        (finding,) = result.findings
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.location, ORG)
        self.assertTrue(finding.title.endswith(f"on {ORG}"), finding.title)
        (note,) = result.metadata["notes"]
        self.assertIn("covers its subdomains (policy for subdomains: quarantine)", note)
        self.assertIn(f"no SPF record is needed on the alias {ALIAS}", note)
        self.assertIn(f"the SPF finding below is about {ORG} itself.", note)
        # The note no longer says that no SPF finding is reported.
        self.assertNotIn("none is reported as missing", note)

    def test_alias_needs_the_org_domain_itself_to_be_enforced_too(self):
        # sp=quarantine protects the alias, but p=none leaves the organisational
        # domain itself open: the finding about that domain stays the old one.
        result, _ = self.run_scan(ALIAS, spf={},
                                  dmarc_by_domain={ORG: dmarc(p="none", sp="quarantine")},
                                  cnames={ALIAS: CNAME_TARGET})
        self.assertIn("email-security.spf-missing", self.codes(result))
        self.assertNotIn("email-security.spf-missing-dmarc-enforced", self.codes(result))

    def test_alias_with_subdomain_policy_none_keeps_the_old_finding(self):
        result, _ = self.run_scan(ALIAS, spf={},
                                  dmarc_by_domain={ORG: dmarc(p="reject", sp="none")},
                                  cnames={ALIAS: CNAME_TARGET})
        self.assertIn("email-security.spf-missing", self.codes(result))
        self.assertNotIn("email-security.spf-missing-dmarc-enforced", self.codes(result))

    def test_failed_cname_lookup_counts_as_not_an_alias(self):
        with mock.patch("scanners.email_security.dns.resolver.resolve",
                        side_effect=dns.exception.Timeout()):
            self.assertEqual(es.cname_target(ALIAS), "")

    def test_organisational_domain_uses_the_public_suffix_list(self):
        self.assertEqual(es.organisational_domain(ALIAS), ORG)
        self.assertEqual(es.organisational_domain("a.b.example.com"), "example.com")
        self.assertEqual(es.organisational_domain("example.com"), "example.com")


class NoteInReportTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(kind="domain", value=ALIAS, name=ALIAS)
        note = es.alias_note(ALIAS, CNAME_TARGET, ORG, dmarc())
        self.scan = Scan.objects.create(
            target=self.target, scanner="email-security", status=Scan.Status.SUCCEEDED,
            requested_by="t", coverage={"checks_run": ["spf", "dmarc"], "checks_skipped": []},
            metadata={"notes": [note], "checked_domain": ORG})
        self.note = note

    def test_technical_report_explains_it_as_a_note(self):
        html = render_report(self.scan, "technical", "html").decode()
        self.assertIn("<h2>Notes</h2>", html)
        self.assertIn("covers its subdomains", html)
        self.assertNotIn("Missing SPF", html)

    def test_combined_technical_report_lists_the_note_with_its_scanner(self):
        html = combined.render_technical_html([self.scan])
        self.assertIn("<h2>Notes</h2>", html)
        self.assertIn("covers its subdomains", html)

    def test_business_report_does_not_show_notes(self):
        html = render_report(self.scan, "business", "html").decode()
        self.assertNotIn("covers its subdomains", html)
        self.assertNotIn("CNAME", html)


class DmarcEnforcedWordingTests(TestCase):
    """The business report of the new finding says the real risk: real mail in spam."""

    def setUp(self):
        self.target = Target.objects.create(kind="domain", value=ORG, name=ORG)
        self.scan = Scan.objects.create(
            target=self.target, scanner="email-security", status=Scan.Status.SUCCEEDED,
            requested_by="t", coverage={"checks_run": ["spf", "dmarc"], "checks_skipped": []})
        for finding in es.check_email_security(spf=SPF_NONE, dmarc=dmarc(p="quarantine"),
                                               domain=ORG, mta_sts_checked=False):
            self.scan.findings.create(code=finding.code, severity=finding.severity,
                                      title=finding.title, description=finding.description,
                                      location=finding.location, evidence=finding.evidence)

    def test_business_report(self):
        html = render_report(self.scan, "business", "html").decode()
        self.assertIn("Your real e-mails may land in spam", html)
        self.assertNotIn("Others can easily fake emails in your name", html)

    def test_technical_report(self):
        html = render_report(self.scan, "technical", "html").decode()
        self.assertIn("email-security.spf-missing-dmarc-enforced", html)
        self.assertIn("Missing SPF record (DMARC is enforced)", html)
        self.assertIn('<span class="badge sev-low">Low', html)
        self.assertIn("DMARC already stops fake e-mails from your domain. Adding SPF "
                      "improves the delivery of your real e-mails.", html)

    def test_code_is_listed(self):
        self.assertIn("email-security.spf-missing-dmarc-enforced", es.FINDING_CODES)
