"""Trackers that load before any consent choice (S4-01), a passive scanner.

What it does:

* Loads the page the user gave **once** in a sandboxed headless browser
  (:mod:`scanners.browser`): no click, no typing, no scrolling, no consent
  banner touched. This is what a first-time visitor's browser does before
  they make any choice.
* Every request the page makes is fetched by us through
  ``netguard.safe_get`` (the browser itself has no network access), so the
  usual SSRF rules hold for the page, every iframe and every script.
* Requests and cookies are matched against the **local**, hand-written
  tracker catalogue (``scanners/data/trackers/trackers.json``, see
  :mod:`scanners.tracker_data`). Nothing is sent to an outside service to
  classify them.

Severity follows the UK rules as of 2026 (UK GDPR + PECR; the Data (Use and
Access) Act 2025 cookie changes in force since 5 February 2026 added a
consent exception for statistics / analytics cookies under conditions):

* advertising / marketing tags and session recording: ``high``;
* social media plugins: ``medium``;
* analytics: ``low``, worded as "review" (it may fall under the exception);
* tag managers: ``info`` (a container on its own says nothing; what it
  loads matters);
* third-party cookies that are not in the catalogue: ``low``, names and
  domains only. Strictly necessary cookies (bot protection, load balancing,
  CSRF, login sessions: :mod:`scanners.necessary_cookies`) are never counted
  as unknown; they are marked ``necessary`` in the cookie list. Generic names
  and session names count as necessary only on the site's own domain.

The texts are not legal advice: "this may need consent, check with your
adviser". Cookie values and response bodies are never stored.

:func:`analyse` is pure (it reads a :class:`browser.PageCapture`);
:meth:`PrivacyTrackersScanner.run` only loads the page.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from django.conf import settings

from . import browser
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, ScannerValidationError
from .http_headers import HttpHeadersScanner
from .necessary_cookies import (NecessaryCookieDataError, NecessaryCookies,
                                default_necessary_cookies)
from .registry import scanners
from .tracker_data import Tracker, TrackerCatalogue, TrackerDataError, load_tracker_data

FINDING_CODES = [
    "privacy-trackers.advertising-before-consent",
    "privacy-trackers.session-replay-before-consent",
    "privacy-trackers.analytics-before-consent",
    "privacy-trackers.social-before-consent",
    "privacy-trackers.embedded-service-before-consent",
    "privacy-trackers.tag-manager-loaded",
    "privacy-trackers.unknown-third-party-cookies",
]

CHECKS = [
    "first-load-without-interaction",
    "tracker-requests",
    "tracker-cookies",
    "third-party-cookies",
]

#: category -> (finding code, severity, label used in titles)
CATEGORY_FINDINGS = {
    "advertising": ("privacy-trackers.advertising-before-consent", "high", "advertising"),
    "session_replay": ("privacy-trackers.session-replay-before-consent", "high",
                       "session recording"),
    "social": ("privacy-trackers.social-before-consent", "medium", "social media"),
    "analytics": ("privacy-trackers.analytics-before-consent", "low", "analytics"),
    "embedded": ("privacy-trackers.embedded-service-before-consent", "low",
                 "embedded service"),
    "tag_manager": ("privacy-trackers.tag-manager-loaded", "info", "tag manager"),
}

MAX_HOSTS = 5
MAX_COOKIE_NAMES = 10
MAX_UNKNOWN_DOMAINS = 10
MAX_LISTED_HOSTS = 30
MAX_LISTED_COOKIES = 50

ANALYTICS_NOTE = (
    "Since 5 February 2026 (Data (Use and Access) Act 2025) some analytics "
    "cookies may be set without consent if conditions are met, such as a clear "
    "explanation and an easy way to object. Review this with your privacy adviser."
)
TAG_MANAGER_NOTE = (
    "A tag manager on its own is not a tracker; what matters is which tags it "
    "loads and when. The tags it loaded are listed as separate findings if they "
    "are in the tracker list."
)
NOT_SENT_NOTE = (
    "The page asked for these requests, but the scanner did not send them "
    "(see checks_skipped), so cookies they would set may be missing."
)
NOT_LEGAL_ADVICE = "Automated check, not legal advice."

#: Two-part public suffixes used to tell first from third parties without a
#: full public suffix list (no new dependency). Anything else: last two labels.
_TWO_PART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk",
    "gov.uk", "nhs.uk", "police.uk", "com.au", "net.au", "org.au", "co.nz",
    "org.nz", "co.za", "co.jp", "com.br", "com.tr", "com.cn", "co.in", "com.mx",
    "co.kr", "com.sg", "co.il", "com.hk",
})


def site_key(host: str) -> str:
    """Approximate registrable domain ("www.shop.example.co.uk" -> "example.co.uk")."""
    host = (host or "").strip().strip("[]").rstrip(".").lstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_third_party(host: str, site_host: str) -> bool:
    return bool(host) and site_key(host) != site_key(site_host)


@dataclass
class _Hit:
    tracker: Tracker
    hosts: List[str] = field(default_factory=list)
    cookie_names: List[str] = field(default_factory=list)
    requests: int = 0
    not_sent: int = 0


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def _coverage_gaps(capture: browser.PageCapture, catalogue: TrackerCatalogue) -> List[Dict[str, str]]:
    skipped = [
        _skip("consent-banner-interaction",
              "no button is clicked in this scan (first load only); what happens after a "
              "visitor accepts or rejects is checked by the privacy-consent scanner"),
        _skip("other-pages", "only the given page is loaded, not the rest of the website"),
    ]
    if catalogue.seed_data:
        skipped.append(_skip(
            "tracker-catalogue:complete-data",
            "only the hand-written seed list of common trackers is installed; a tool not on "
            "the list is not named (its third-party cookies are still counted)"))
    if browser.LIMIT_TIME in capture.limits_hit:
        skipped.append(_skip("complete-page-load",
                             f"the time limit ({browser.MAX_TOTAL_SECONDS:.0f} s) was reached; "
                             "requests after that were not seen"))
    if browser.LIMIT_REQUESTS in capture.limits_hit:
        skipped.append(_skip("all-requests",
                             f"the page made more than {browser.MAX_REQUESTS} requests; the "
                             "rest were not sent"))
    if browser.LIMIT_HOST_REQUESTS in capture.limits_hit:
        hosts = sorted({r.host for r in capture.aborted if r.reason == browser.REASON_HOST_LIMIT})
        skipped.append(_skip("all-requests:per-site",
                             f"more than {browser.MAX_REQUESTS_PER_HOST} requests went to one "
                             f"site ({', '.join(hosts[:5])}); the rest to that site were not "
                             "sent"))
    if browser.LIMIT_BYTES in capture.limits_hit:
        skipped.append(_skip("all-requests:size",
                             "the size limit for all downloads was reached; the rest were "
                             "not sent"))
    if capture.final_url and not capture.network_idle and browser.LIMIT_TIME not in capture.limits_hit:
        skipped.append(_skip("late-requests",
                             f"the page was still loading {browser.SETTLE_SECONDS:.0f} s after "
                             "it opened; requests made later were not seen"))
    reasons = Counter(r.reason for r in capture.aborted
                      if r.reason not in (browser.REASON_REQUEST_LIMIT, browser.REASON_TIME_LIMIT,
                                          browser.REASON_BYTES_LIMIT, browser.REASON_HOST_LIMIT))
    if reasons:
        detail = "; ".join(f"{count} x {reason}" for reason, count in sorted(reasons.items()))
        skipped.append(_skip("requests-not-sent",
                             f"{sum(reasons.values())} requests were recorded but not sent "
                             f"({detail}); cookies those servers would set may be missing"))
    return skipped


def analyse(capture: browser.PageCapture, catalogue: TrackerCatalogue, *,
            site_host: str, necessary: Optional[NecessaryCookies] = None) -> Dict[str, Any]:
    """Turn one page capture into findings, coverage gaps and metadata.

    ``necessary`` defaults to the shipped strictly-necessary cookie list.
    """
    if necessary is None:
        necessary = default_necessary_cookies()
    hits: Dict[str, _Hit] = {}
    third_party_hosts: List[str] = []

    for request in capture.requests:
        if not request.host or not request.url.startswith(("http://", "https://", "ws")):
            continue
        if is_third_party(request.host, site_host) and request.host not in third_party_hosts:
            third_party_hosts.append(request.host)
        tracker = catalogue.match_host(request.host, request.path)
        if tracker is None:
            continue
        hit = hits.setdefault(tracker.id, _Hit(tracker))
        hit.requests += 1
        if request.outcome == "aborted":
            hit.not_sent += 1
        if request.host not in hit.hosts:
            hit.hosts.append(request.host)

    unknown_domains: Counter = Counter()
    cookie_summary: List[Dict[str, Any]] = []
    necessary_count = 0
    for cookie in capture.cookies:
        third = is_third_party(cookie.domain, site_host)
        tracker = catalogue.match_cookie(cookie.name)
        needed = (None if tracker is not None
                  else necessary.match(cookie.name, first_party=not third))
        if needed is not None:
            necessary_count += 1
        cookie_summary.append({
            "name": cookie.name, "domain": cookie.domain, "third_party": third,
            "lifetime": "session" if cookie.session else f"{cookie.expires_days} days",
            "http_only": cookie.http_only, "secure": cookie.secure,
            "same_site": cookie.same_site, "set_by": cookie.set_by,
            "tracker": tracker.vendor if tracker else None,
            "necessary": needed[1] if needed else None,
        })
        if tracker is not None:
            hit = hits.setdefault(tracker.id, _Hit(tracker))
            if cookie.name not in hit.cookie_names:
                hit.cookie_names.append(cookie.name)
        elif third and needed is None:
            unknown_domains[cookie.domain] += 1

    findings: List[FindingData] = []
    location = capture.final_url or capture.requested_url
    order = list(CATEGORY_FINDINGS)
    for hit in sorted(hits.values(), key=lambda h: (
            order.index(h.tracker.category) if h.tracker.category in order else 99,
            h.tracker.vendor)):
        spec = CATEGORY_FINDINGS.get(hit.tracker.category)
        if spec is None:
            continue  # "other" (e.g. consent banners): listed in metadata only
        code, severity, label = spec
        detected_by = [name for name, present in (("request", hit.requests),
                                                   ("cookie", hit.cookie_names)) if present]
        evidence: Dict[str, Any] = {
            "vendor": hit.tracker.vendor,
            "category": hit.tracker.category,
            "hosts": hit.hosts[:MAX_HOSTS],
            "cookie_names": hit.cookie_names[:MAX_COOKIE_NAMES],
            "request_count": hit.requests,
            "detected_by": detected_by,
            "vendor_documentation": hit.tracker.source,
        }
        if hit.not_sent:
            evidence["requests_not_sent"] = hit.not_sent
            evidence["not_sent_note"] = NOT_SENT_NOTE
        if hit.tracker.category == "analytics":
            evidence["note"] = ANALYTICS_NOTE
        elif hit.tracker.category == "tag_manager":
            evidence["note"] = TAG_MANAGER_NOTE
        if hit.tracker.category == "tag_manager":
            title = f"{hit.tracker.vendor} ({label}) is loaded on the first visit"
            description = (f"{hit.tracker.vendor} was requested when the page first loaded, "
                           f"before any consent choice. {TAG_MANAGER_NOTE}")
        else:
            title = f"{hit.tracker.vendor} ({label}) is used before any consent choice"
            description = (
                f"{hit.tracker.vendor} ({label}) was requested or set cookies when the page "
                "first loaded, before the visitor clicked anything. This may need consent; "
                f"check with your privacy adviser. {NOT_LEGAL_ADVICE}")
            if hit.tracker.category == "analytics":
                description += " " + ANALYTICS_NOTE
        findings.append(FindingData(code=code, severity=severity, title=title,
                                    description=description, location=location,
                                    evidence=evidence))

    if unknown_domains:
        count = sum(unknown_domains.values())
        domains = [d for d, _ in sorted(unknown_domains.items(), key=lambda kv: (-kv[1], kv[0]))]
        findings.append(FindingData(
            code="privacy-trackers.unknown-third-party-cookies",
            severity="low",
            title=f"{count} third-party cookie(s) not in the tracker list are set on the first visit",
            description=(
                "Cookies from other companies' domains were set when the page first loaded, "
                "and they are not in Mercury Ward's tracker list. Their purpose is unknown; "
                "check what they do and whether they need consent. " + NOT_LEGAL_ADVICE),
            location=location,
            evidence={"cookie_count": count, "domains": domains[:MAX_UNKNOWN_DOMAINS],
                      "domain_count": len(domains)},
        ))

    detected = [{"vendor": h.tracker.vendor, "category": h.tracker.category,
                 "requests": h.requests, "cookies": len(h.cookie_names)}
                for h in sorted(hits.values(), key=lambda h: h.tracker.vendor)]
    outcomes = Counter(r.outcome for r in capture.requests)
    return {
        "findings": findings,
        "checks_skipped": _coverage_gaps(capture, catalogue),
        "metadata": {
            "detected_trackers": detected,
            "third_party_hosts": sorted(third_party_hosts)[:MAX_LISTED_HOSTS],
            "third_party_host_count": len(third_party_hosts),
            "cookies": cookie_summary[:MAX_LISTED_COOKIES],
            "cookie_count": len(capture.cookies),
            "necessary_cookie_count": necessary_count,
            "requests": {
                "total": len(capture.requests),
                "fetched": outcomes.get("fetched", 0),
                "redirected": outcomes.get("redirected", 0),
                "not_sent": outcomes.get("aborted", 0),
            },
            "not_sent_by_reason": dict(Counter(r.reason for r in capture.aborted)),
            "tracker_catalogue": {"generated_at": catalogue.generated_at,
                                  "seed_data": catalogue.seed_data,
                                  "trackers": len(catalogue.trackers)},
        },
    }


class PrivacyTrackersScanner(BaseScanner):
    """One sandboxed page load; trackers and cookies seen before any consent choice."""

    slug = "privacy-trackers"
    name = "Trackers before consent"
    target_kinds = ("url", "domain")
    is_active = False
    uses_browser = True

    #: Overridable in tests.
    data_path = None
    fetcher: Optional[browser.Fetcher] = None

    def validate(self, target) -> None:
        # Same rules as the http-headers scanner: http(s), public host, default port.
        HttpHeadersScanner().validate(target)

    @staticmethod
    def lab_hosts(url: str) -> Optional[List[str]]:
        """Lab mode (private targets allowed, local only): contact the lab host only."""
        if not getattr(settings, "SCAN_ALLOW_PRIVATE_TARGETS", False):
            return None
        return [browser.url_host(url)]

    def run(self, target, *, scan=None) -> ScanResult:
        # Load (and validate) the catalogue before any traffic: a broken file
        # fails the scan instead of reporting a site as free of trackers.
        try:
            catalogue = load_tracker_data(self.data_path)
        except TrackerDataError as exc:
            raise ScannerRunError(f"Tracker catalogue cannot be used: {exc}") from exc
        try:
            necessary = default_necessary_cookies()
        except NecessaryCookieDataError as exc:
            raise ScannerRunError(f"Necessary cookie list cannot be used: {exc}") from exc

        url = HttpHeadersScanner.build_url(target.value)
        try:
            capture = browser.capture_page(url, fetcher=self.fetcher,
                                           allowed_hosts=self.lab_hosts(url))
        except browser.BrowserUnavailable as exc:
            # Fail closed: never load the page without the sandbox, and say
            # in the coverage that nothing was checked and why.
            reason = f"not run: {exc}"
            raise ScannerRunError(
                f"Browser not available: {exc}",
                checks_skipped=[_skip(check, reason) for check in CHECKS],
            ) from exc
        if not capture.final_url:
            reason = capture.errors[0] if capture.errors else "page not loaded"
            if browser.REASON_NOT_PUBLIC in reason:
                raise ScannerValidationError(f"Target cannot be scanned: {reason}")
            raise ScannerRunError(f"The page could not be loaded: {reason}")

        site_host = browser.url_host(capture.final_url) or browser.url_host(url)
        outcome = analyse(capture, catalogue, site_host=site_host, necessary=necessary)
        metadata = {
            "requested_url": capture.requested_url,
            "final_url": capture.final_url,
            "status_code": capture.status_code,
            "timing_ms": dict(capture.timing),
            "network_idle": capture.network_idle,
            "limits_hit": list(capture.limits_hit),
            "errors": list(capture.errors),
            "lab_mode": capture.lab_mode,
            "interaction": "none (first load only)",
            "finding_count": len(outcome["findings"]),
            **outcome["metadata"],
        }
        return ScanResult(findings=outcome["findings"], checks_run=list(CHECKS),
                          checks_skipped=outcome["checks_skipped"], metadata=metadata)


scanners.register(PrivacyTrackersScanner)
