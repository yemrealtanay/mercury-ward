"""Every skip reason written in the scanners' code, and the kind the business report gives it.

``reports.business.skip_kind`` decides whether a skipped check is a known
limit of the check (one calm sentence, no count) or a check that really could
not run (counted on the "could not finish" line). A known limit must never
land on that line: the public check would then tell every visitor that
checks failed.

The reasons are read from the scanners' source (``ast``): each
``{"check": ..., "reason": <text>}`` dict and each ``_skip(check, <text>)``
call with a literal or f-string text. Values filled in at run time are shown
as ``{}``. :data:`SCANNER_REASONS` lists every one of them with its kind, so a
new or changed reason fails :meth:`test_scanner_code_matches_the_list` until
it is added here with a decision.
"""

import ast
from pathlib import Path

from django.test import SimpleTestCase

from reports import business, combined
from scanners import browser, privacy_consent, privacy_names, privacy_notice

SCANNERS_DIR = Path(__file__).resolve().parent.parent / "scanners"

LIMIT, FAILED = "limit", "failed"

#: Each literal skip reason in scanners/*.py and its kind.
SCANNER_REASONS = {
    # admin_exposure / exposed_files (active, verified hosts only)
    "not requested: the server asked us to slow down (HTTP 429), so the scan stopped": FAILED,
    "server answered HTTP {}; could not tell whether a login page is there": FAILED,
    "server answered HTTP {}; could not tell whether the file exists": FAILED,
    # asset_discovery
    "not performed (passive discovery only)": LIMIT,
    "result capped at 500 hostnames": LIMIT,
    "source unavailable: {}": FAILED,
    # cookie_flags
    "only cookies in the HTTP response headers of this page and its redirects are checked; "
    "cookies set by scripts, by other pages or after login are not": LIMIT,
    "the page was not reached over HTTPS, so the Secure flag check does not apply": LIMIT,
    # email_security
    "selector unknown; DKIM cannot be verified without it": LIMIT,
    # insecure_forms
    "only forms in the page's HTML are read; forms added by scripts, and scripts that send "
    "form data somewhere else, are not seen": LIMIT,
    "only the given page is read, not the rest of the website": LIMIT,
    "only the first {} KB of the page were read": LIMIT,
    # privacy_consent
    "only the given page is loaded, not the rest of the website": LIMIT,
    "banners are recognised from a local list of consent tools and English button labels; "
    "a banner in another language, inside a closed shadow root or without recognisable "
    "buttons may not be found": LIMIT,
    "only the hand-written seed list of consent tools is installed": LIMIT,
    "only the hand-written seed list of common trackers is installed; a tool not on the list "
    "is not named": LIMIT,
    "{} requests were recorded but not sent ({}); a request the page asked for still counts":
        LIMIT,
    "no cookie banner was found on the first visit, so nothing was clicked": LIMIT,
    "a banner was found, but its accept and reject buttons were not recognised": LIMIT,
    "the time limit was reached; requests after that were not seen": LIMIT,
    # privacy_data_leaks
    "nothing is typed into forms and nothing is clicked, so data a visitor types and that "
    "scripts send on is not checked": LIMIT,
    "only plain, URL-encoded and base64 forms of the test values and their SHA-256 and MD5 "
    "hashes are recognised; other hashes, encryption or splitting are not": LIMIT,
    "on the normal visit only the addresses of third-party requests are checked for personal "
    "data, not POST bodies; on the test-value visit bodies are checked": LIMIT,
    "the page address the browser would send in the Referer header is not checked": LIMIT,
    "only the hand-written seed list of common trackers is installed; a company not on the "
    "list is named by its host only": LIMIT,
    "the page made more than {} requests; the rest were not looked at": LIMIT,
    "more than {} requests went to one site; the rest to that site were not looked at": LIMIT,
    # privacy_names
    "only the home page and at most {} pages it links to about people (team, about, "
    "contact, ...) on the same site are read": LIMIT,
    "names in images, PDFs and other files, and text added by scripts, are not checked": LIMIT,
    "not checked: no page text could be read": LIMIT,
    # privacy_notice
    "only the given page and at most two policy pages it links to on the same site are read":
        LIMIT,
    "the policy text is only checked for a few English words; whether it is complete, correct "
    "or up to date is not checked": LIMIT,
    "not checked: no privacy policy text could be read": LIMIT,
    "{} more policy link(s) on the same site were not fetched (at most {} pages are read)":
        LIMIT,
    "not checked: no privacy policy link was found": LIMIT,
    # privacy_trackers
    "no button is clicked in this scan (first load only); what happens after a visitor "
    "accepts or rejects is checked by the privacy-consent scanner": LIMIT,
    "only the hand-written seed list of common trackers is installed; a tool not on the list "
    "is not named (its third-party cookies are still counted)": LIMIT,
    "the time limit ({} s) was reached; requests after that were not seen": LIMIT,
    "the page made more than {} requests; the rest were not sent": LIMIT,
    "more than {} requests went to one site ({}); the rest to that site were not sent": LIMIT,
    "the size limit for all downloads was reached; the rest were not sent": LIMIT,
    "the page was still loading {} s after it opened; requests made later were not seen":
        LIMIT,
    "{} requests were recorded but not sent ({}); cookies those servers would set may be "
    "missing": LIMIT,
    # software_versions
    "only the small seed data set is installed (a few known flaws per product); a version "
    "without a match may still have known flaws": LIMIT,
    "{} found, but no version is shown": LIMIT,
    "no local data for {}": LIMIT,
    "{}: only the major version is shown, too vague to match": LIMIT,
    # tls_certificate (left to the active tls-check scanner on verified hosts)
    "needs many TLS connections: done by the active tls-check scanner (testssl.sh) on "
    "verified hosts only": LIMIT,
    # tls_check
    "not run by design (RoE): no exploit- or DoS-like probes such as Heartbleed, CCS "
    "injection, ROBOT, renegotiation, CRIME, BREACH or POODLE": LIMIT,
    "not checked: OCSP and CRL servers are third parties and are not contacted": LIMIT,
}

#: Whole-text placeholders: the text is filled in at run time and is checked
#: through the named reasons below.
DYNAMIC = {"not checked: {}"}

#: Reasons built from named constants or run-time problems (not literal in a
#: skip call), with their kind.
NAMED_REASONS = {
    f"not checked: {privacy_names.SCRIPT_NOTE}": LIMIT,
    f"not checked: {privacy_notice.SCRIPT_NOTE}": LIMIT,
    privacy_consent.SECOND_LAYER_NOTE: LIMIT,
    "domain has no MX records (does not receive email)": LIMIT,
    "not checked: the link points to another site, which is not fetched": LIMIT,
    "not checked: the link was not followed": LIMIT,
    "not checked: it redirects to another site, which is not fetched": LIMIT,
    "not checked: the privacy policy could not be read, so whether it mentions cookies is "
    "unknown": LIMIT,
    f"not checked: page not loaded: {browser.REASON_NAVIGATION}": LIMIT,
    f"not checked: page not loaded: {browser.REASON_POPUP}": LIMIT,
    f"not run: {browser.NO_BROWSER_IMAGE_REASON}": FAILED,
    "not checked: page not loaded: the time budget for all runs was used": FAILED,
    f"not checked: page not loaded: {browser.REASON_FAILED}": FAILED,
    f"not checked: page not loaded: {browser.REASON_NOT_PUBLIC}": FAILED,
    f"not checked: page not loaded: {browser.REASON_REDIRECTS}": FAILED,
    f"not checked: page not loaded: {browser.REASON_TIME_LIMIT}": FAILED,
    "not checked: the request failed or timed out": FAILED,
    "not checked: too many redirects": FAILED,
    "not checked: the page could not be loaded with the test values": FAILED,
    combined.REASON_NOT_FINISHED: FAILED,
    combined.REASON_FAILED.format(error="ScannerRunError: x"): FAILED,
}

#: The 30 skipped checks of a passive check of every scanner (a logged-in
#: user's quick check) of an ordinary site, rebuilt from the scanners' code:
#: one page, no cookie banner, the privacy policy on another site, seed tracker
#: and consent lists, the full known-vulnerability data, a web server that names no version, and weak TLS settings left to
#: the active scanner. Every one is a known limit. The free public check runs
#: only the scanners of its three areas (:data:`FREE_CHECK_SCANNERS`).
PUBLIC_CHECK_REASONS = [
    # tls-certificate
    "needs many TLS connections: done by the active tls-check scanner (testssl.sh) on "
    "verified hosts only",
    # email-security
    "selector unknown; DKIM cannot be verified without it",
    # asset-discovery
    "not performed (passive discovery only)",
    # cookie-flags
    "only cookies in the HTTP response headers of this page and its redirects are checked; "
    "cookies set by scripts, by other pages or after login are not",
    # insecure-forms
    "only forms in the page's HTML are read; forms added by scripts, and scripts that send "
    "form data somewhere else, are not seen",
    "only the given page is read, not the rest of the website",
    # software-versions (the full known-vulnerability data is installed, so no
    # "known-vulnerabilities:complete-data" line: see SEED_CVE_DATA_REASON)
    "nginx found, but no version is shown",
    # privacy-trackers
    "no button is clicked in this scan (first load only); what happens after a visitor "
    "accepts or rejects is checked by the privacy-consent scanner",
    "only the given page is loaded, not the rest of the website",
    "only the hand-written seed list of common trackers is installed; a tool not on the list "
    "is not named (its third-party cookies are still counted)",
    # privacy-consent
    "only the given page is loaded, not the rest of the website",
    "banners are recognised from a local list of consent tools and English button labels; "
    "a banner in another language, inside a closed shadow root or without recognisable "
    "buttons may not be found",
    "only the hand-written seed list of consent tools is installed",
    "only the hand-written seed list of common trackers is installed; a tool not on the list "
    "is not named",
    "no cookie banner was found on the first visit, so nothing was clicked",
    "no cookie banner was found on the first visit, so nothing was clicked",
    "no cookie banner was found on the first visit, so nothing was clicked",
    # privacy-data-leaks
    "only the given page is loaded, not the rest of the website",
    "nothing is typed into forms and nothing is clicked, so data a visitor types and that "
    "scripts send on is not checked",
    "only plain, URL-encoded and base64 forms of the test values and their SHA-256 and MD5 "
    "hashes are recognised; other hashes, encryption or splitting are not",
    "on the normal visit only the addresses of third-party requests are checked for personal "
    "data, not POST bodies; on the test-value visit bodies are checked",
    "the page address the browser would send in the Referer header is not checked",
    "only the hand-written seed list of common trackers is installed; a company not on the "
    "list is named by its host only",
    # privacy-names
    f"only the home page and at most {privacy_names.MAX_EXTRA_PAGES} pages it links to about "
    "people (team, about, contact, ...) on the same site are read",
    "names in images, PDFs and other files, and text added by scripts, are not checked",
    # privacy-notice
    "only the given page and at most two policy pages it links to on the same site are read",
    "the policy text is only checked for a few English words; whether it is complete, correct "
    "or up to date is not checked",
    "not checked: the link points to another site, which is not fetched",
    "not checked: the privacy policy could not be read, so whether it mentions cookies is "
    "unknown",
    "not checked: no privacy policy text could be read",
]


#: The scanners of the free public check (apps.public.scope) and their entries
#: of PUBLIC_CHECK_REASONS: tls-certificate, email-security, cookie-flags,
#: privacy-trackers (3) and privacy-consent (7).
FREE_CHECK_SCANNERS = frozenset({"tls-certificate", "email-security", "cookie-flags",
                                 "privacy-trackers", "privacy-consent"})
FREE_CHECK_REASONS = (PUBLIC_CHECK_REASONS[0:2] + PUBLIC_CHECK_REASONS[3:4]
                      + PUBLIC_CHECK_REASONS[7:17])

#: software-versions writes this only while seed CVE data is installed (a
#: partial ``update_cve_data`` of seed data keeps the flag). The shipped data
#: is the full NVD export, so it is not part of an ordinary check any more,
#: but it stays a known limit, never a failed check.
SEED_CVE_DATA_REASON = (
    "only the small seed data set is installed (a few known flaws per product); a version "
    "without a match may still have known flaws")


def _text(node):
    """Literal text of a reason expression; run-time values become ``{}``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def scanner_code_reasons():
    """``{reason text: "file:line"}`` for every literal skip reason in scanners/*.py."""
    found = {}
    for path in sorted(SCANNERS_DIR.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            text = None
            if isinstance(node, ast.Dict):
                keys = [k.value if isinstance(k, ast.Constant) else None for k in node.keys]
                if "check" in keys and "reason" in keys:
                    text = _text(node.values[keys.index("reason")])
            elif (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_skip"
                  and len(node.args) == 2):
                text = _text(node.args[1])
            if text is not None:
                found.setdefault(text, f"{path.name}:{node.lineno}")
    return found


class ScannerReasonKindTests(SimpleTestCase):
    def test_scanner_code_matches_the_list(self):
        found = scanner_code_reasons()
        self.assertGreater(len(found), 40)  # the collector really reads the scanners
        unlisted = {t: where for t, where in found.items()
                    if t not in SCANNER_REASONS and t not in DYNAMIC}
        gone = sorted(set(SCANNER_REASONS) - set(found))
        self.assertEqual(unlisted, {}, "new skip reasons: add them to SCANNER_REASONS")
        self.assertEqual(gone, [], "reasons no longer in the scanners: remove them")

    def test_each_scanner_reason_has_its_kind(self):
        wrong = {text: (business.skip_kind(text), kind)
                 for text, kind in {**SCANNER_REASONS, **NAMED_REASONS}.items()
                 if business.skip_kind(text) != kind}
        self.assertEqual(wrong, {}, "reason: (got, expected)")

    def test_only_four_literal_reasons_are_failures(self):
        # 429, an unusable HTTP answer (two texts) and an unavailable data source;
        # every other literal reason in the scanners is a known limit.
        failed = sorted(t for t, k in SCANNER_REASONS.items() if k == FAILED)
        self.assertEqual(len(failed), 4, failed)

    def test_public_check_of_an_ordinary_site_has_no_failed_check(self):
        self.assertEqual(len(PUBLIC_CHECK_REASONS), 30)
        self.assertNotIn(SEED_CVE_DATA_REASON, PUBLIC_CHECK_REASONS)
        for text in PUBLIC_CHECK_REASONS:
            self.assertEqual(business.skip_kind(text), LIMIT, text)
        skipped = [{"check": f"c{i}", "reason": r} for i, r in enumerate(PUBLIC_CHECK_REASONS)]
        coverage = business.plain_coverage(["a"], skipped,
                                           limits_sentence=business.COMBINED_LIMITS_SENTENCE)
        self.assertEqual(coverage["failed_count"], 0)
        self.assertEqual(coverage["failed"], "")
        self.assertEqual(coverage["limits"], business.COMBINED_LIMITS_SENTENCE)

    def test_seed_cve_data_line_is_a_limit_and_only_written_for_seed_data(self):
        from scanners import cve_data

        self.assertEqual(SCANNER_REASONS[SEED_CVE_DATA_REASON], LIMIT)
        self.assertEqual(business.skip_kind(SEED_CVE_DATA_REASON), LIMIT)
        cve_data.clear_cache()
        self.addCleanup(cve_data.clear_cache)
        self.assertFalse(cve_data.load_cve_data().seed_data)

    def test_free_check_of_an_ordinary_site_has_no_failed_check(self):
        """The free check's 13 skipped checks are known limits too (see #52)."""
        from apps.public import scope

        self.assertEqual(scope.FREE_SCANNERS, FREE_CHECK_SCANNERS)
        reasons = FREE_CHECK_REASONS
        self.assertEqual(len(reasons), 13)
        self.assertIn("selector unknown; DKIM cannot be verified without it", reasons)
        self.assertNotIn("not performed (passive discovery only)", reasons)  # asset-discovery
        self.assertNotIn("nginx found, but no version is shown", reasons)    # software-versions
        skipped = [{"check": f"c{i}", "reason": r} for i, r in enumerate(reasons)]
        coverage = business.plain_coverage(
            ["a"], skipped, limits_sentence=business.COMBINED_LIMITS_SENTENCE)
        self.assertEqual((coverage["failed_count"], coverage["failed"]), (0, ""))
