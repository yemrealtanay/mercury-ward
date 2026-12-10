"""Does the cookie banner work? (S4-02), a passive scanner with a browser.

privacy-trackers (S4-01) says what a page does **before** any choice. This
scanner asks whether the consent buttons do what they say. It loads the page
three times, each time in a fresh browser context (:mod:`scanners.browser`,
same network rules as S4-01: every request fetched by us through
``netguard.safe_get``, ``GET`` only, lab mode contacts only the lab host):

A ``first visit``
    No click. Is there a banner, and which buttons does its first layer
    show?
B ``after reject``
    Click "Reject" on the first layer; if there is none but there is a
    "Settings"/"Manage" button, open it and click "Reject all" or "Save"
    there without ticking anything (at most 2 clicks). Then wait briefly and
    record what loads.
C ``after accept``
    Click "Accept" and record what loads: an inventory only.

Only cookie consent buttons are clicked (rules in :mod:`scanners.browser`).
Runs B and C are not made when A found no banner.

Context: UK GDPR + PECR. ICO guidance: rejecting should be as easy as
accepting (on the same layer), and trackers that need consent must not load
after a visitor rejects. The Data (Use and Access) Act 2025 added an
exception for some analytics, so analytics after reject is a separate,
low-severity "review" finding. Detection is heuristic: "no banner found" is
not "there is no banner", and every text says so. Not legal advice.

Evidence stays short: CMP name, first-layer button labels (at most 5, 60
characters), vendors and categories per run, cookie **names**. No HTML, no
screenshots, no cookie values.

:func:`analyse` is pure (it reads the captures);
:meth:`PrivacyConsentScanner.run` only loads the page.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import browser
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, ScannerValidationError
from .consent_data import ConsentData, ConsentDataError, load_consent_data
from .http_headers import HttpHeadersScanner
from .privacy_trackers import PrivacyTrackersScanner
from .registry import scanners
from .tracker_data import TrackerCatalogue, TrackerDataError, load_tracker_data

FINDING_CODES = [
    "privacy-consent.trackers-without-banner",
    "privacy-consent.no-reject-first-layer",
    "privacy-consent.trackers-after-reject",
    "privacy-consent.analytics-after-reject",
    "privacy-consent.session-replay-in-use",
    "privacy-consent.consent-check-incomplete",
]

CHECKS = [
    "first-visit",
    "banner-detection",
    "reject-on-first-layer",
    "after-reject",
    "after-accept",
    "session-replay-tools",
]

RUN_NAMES = {
    browser.STRATEGY_NONE: "first_visit",
    browser.STRATEGY_REJECT: "after_reject",
    browser.STRATEGY_ACCEPT: "after_accept",
}

#: Categories that need consent (no DUAA exception).
CONSENT_CATEGORIES = ("advertising", "session_replay", "social")
CATEGORY_LABELS = {"advertising": "advertising", "session_replay": "session recording",
                   "social": "social media", "analytics": "analytics",
                   "tag_manager": "tag manager", "embedded": "embedded service",
                   "other": "other"}

MAX_VENDORS = 10
MAX_HOSTS = 5
MAX_COOKIE_NAMES = 20

NOT_LEGAL_ADVICE = "Automated check, not legal advice."
HEURISTIC_NOTE = (
    "Banners are recognised from a local list of consent tools and English button "
    "labels. We could not find one; that does not prove there is none.")
ANALYTICS_NOTE = (
    "Since 5 February 2026 (Data (Use and Access) Act 2025) some analytics cookies may "
    "be set without consent if conditions are met, such as a clear explanation and an "
    "easy way to object. Review this with your privacy adviser.")
REPLAY_NOTE = "Make sure your privacy notice mentions this tool and what it records."
SECOND_LAYER_NOTE = (
    "No box in the settings was ticked or unticked; boxes that were already ticked "
    "were saved as they were.")


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def _vendor_inventory(requests: Sequence[browser.CapturedRequest],
                      cookie_names: Sequence[str], catalogue: TrackerCatalogue
                      ) -> Dict[str, Dict[str, Any]]:
    """Vendor id -> {vendor, category, hosts, cookie_names, requests, not_sent}."""
    found: Dict[str, Dict[str, Any]] = {}

    def entry(tracker):
        return found.setdefault(tracker.id, {
            "vendor": tracker.vendor, "category": tracker.category, "hosts": [],
            "cookie_names": [], "requests": 0, "not_sent": 0})

    for request in requests:
        if not request.host or not request.url.startswith(("http://", "https://", "ws")):
            continue
        tracker = catalogue.match_host(request.host, request.path)
        if tracker is None:
            continue
        item = entry(tracker)
        item["requests"] += 1
        if request.outcome == "aborted":
            item["not_sent"] += 1
        if request.host not in item["hosts"]:
            item["hosts"].append(request.host)
    for name in cookie_names:
        tracker = catalogue.match_cookie(name)
        if tracker is not None:
            item = entry(tracker)
            if name not in item["cookie_names"]:
                item["cookie_names"].append(name)
    return found


def _short(inventory: Dict[str, Dict[str, Any]], categories: Optional[Sequence[str]] = None
           ) -> List[Dict[str, Any]]:
    items = [v for v in inventory.values() if categories is None or v["category"] in categories]
    items.sort(key=lambda v: (v["category"], v["vendor"]))
    return [{"vendor": v["vendor"], "category": v["category"], "hosts": v["hosts"][:MAX_HOSTS],
             "cookie_names": v["cookie_names"][:MAX_COOKIE_NAMES], "requests": v["requests"],
             "requests_not_sent": v["not_sent"]}
            for v in items[:MAX_VENDORS]]


def _names(vendors: List[Dict[str, Any]]) -> str:
    return ", ".join(f"{v['vendor']} ({CATEGORY_LABELS.get(v['category'], v['category'])})"
                     for v in vendors)


def _banner_dict(info: Optional[browser.BannerInfo]) -> Optional[Dict[str, Any]]:
    if info is None:
        return None
    return {"found": info.found, "cmp": info.cmp or None, "detected_by": info.detected_by or None,
            "frame": info.frame or None, "buttons": list(info.buttons)}


def _after_decision(capture: browser.PageCapture, catalogue: TrackerCatalogue
                    ) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Trackers asked for after the decisive click, and cookie names set after it."""
    interaction = capture.consent
    before = set(interaction.cookies_before_decision)
    new_cookies = [c.name for c in capture.cookies if (c.name, c.domain) not in before]
    requests = capture.requests_after(interaction.decision_phase)
    return _vendor_inventory(requests, new_cookies, catalogue), new_cookies


def _cmp_from_requests(capture: browser.PageCapture, consent: ConsentData,
                       catalogue: TrackerCatalogue) -> str:
    for request in capture.requests:
        cmp = consent.cmp_for_host(request.host)
        if cmp is not None:
            return cmp.name
        tracker = catalogue.match_host(request.host, request.path)
        if tracker is not None and tracker.category == "other":
            return tracker.vendor
    return ""


def _run_problem(capture: Optional[browser.PageCapture]) -> str:
    """Why a click run did not give a result ("" if it did)."""
    if capture is None or capture.consent is None:
        return "this run was not made"
    interaction = capture.consent
    if interaction.decided:
        return ""
    if interaction.stopped == browser.STOP_NAVIGATION:
        return ("the click tried to open another page, so the run was stopped before "
                "anything else loaded")
    if interaction.stopped == browser.STOP_CLICK_FAILED:
        return interaction.stop_detail or "the click on the banner button failed"
    if interaction.stopped == browser.STOP_TIME:
        return "the time limit was reached before the click result could be recorded"
    if interaction.stopped == browser.STOP_NOT_LOADED:
        return interaction.stop_detail or "the page could not be loaded"
    if interaction.stopped == browser.STOP_NO_BANNER:
        return interaction.stop_detail or "the banner was not found in this run"
    if interaction.stopped == browser.STOP_NO_BUTTON:
        return interaction.stop_detail or "no matching button was found"
    return interaction.stop_detail or "the click result could not be recorded"


def _run_summary(capture: Optional[browser.PageCapture], catalogue: TrackerCatalogue
                 ) -> Optional[Dict[str, Any]]:
    if capture is None:
        return None
    interaction = capture.consent or browser.ConsentInteraction()
    inventory = _vendor_inventory(capture.requests, [c.name for c in capture.cookies], catalogue)
    summary: Dict[str, Any] = {
        "loaded": bool(capture.final_url),
        "final_url": capture.final_url or None,
        "banner": _banner_dict(interaction.first_layer),
        "second_layer": _banner_dict(interaction.second_layer),
        "clicks": list(interaction.clicks),
        "stopped": interaction.stopped or None,
        "stop_detail": interaction.stop_detail or None,
        "trackers": _short(inventory),
        "cookie_names": sorted({c.name for c in capture.cookies})[:MAX_COOKIE_NAMES * 2],
        "requests": {"total": len(capture.requests),
                     "not_sent": len(capture.aborted)},
        "limits_hit": list(capture.limits_hit),
        "timing_ms": dict(capture.timing),
    }
    if interaction.decided:
        after, new_cookies = _after_decision(capture, catalogue)
        summary["trackers_after_click"] = _short(after)
        summary["cookie_names_after_click"] = sorted(set(new_cookies))[:MAX_COOKIE_NAMES]
    return summary


def analyse(captures: Dict[str, browser.PageCapture], catalogue: TrackerCatalogue,
            consent: ConsentData, *, site_host: str) -> Dict[str, Any]:
    """Turn the three runs (keyed by strategy) into findings, coverage and metadata."""
    first = captures[browser.STRATEGY_NONE]
    reject_run = captures.get(browser.STRATEGY_REJECT)
    accept_run = captures.get(browser.STRATEGY_ACCEPT)
    banner = (first.consent.first_layer if first.consent else browser.BannerInfo())
    location = first.final_url or first.requested_url
    findings: List[FindingData] = []
    skipped: List[Dict[str, str]] = [
        _skip("other-pages", "only the given page is loaded, not the rest of the website"),
        _skip("banner-detection:limits",
              "banners are recognised from a local list of consent tools and English button "
              "labels; a banner in another language, inside a closed shadow root or without "
              "recognisable buttons may not be found"),
    ]
    if consent.seed_data:
        skipped.append(_skip("consent-catalogue:complete-data",
                             "only the hand-written seed list of consent tools is installed"))
    if catalogue.seed_data:
        skipped.append(_skip("tracker-catalogue:complete-data",
                             "only the hand-written seed list of common trackers is installed; "
                             "a tool not on the list is not named"))
    checks_run = ["first-visit", "banner-detection", "session-replay-tools"]
    incomplete: List[str] = []
    cmp_name = banner.cmp or _cmp_from_requests(first, consent, catalogue)

    first_inventory = _vendor_inventory(first.requests, [c.name for c in first.cookies], catalogue)
    needs_consent = _short(first_inventory, CONSENT_CATEGORIES)

    if not banner.found:
        for check in ("reject-on-first-layer", "after-reject", "after-accept"):
            skipped.append(_skip(check, "no cookie banner was found on the first visit, so "
                                        "nothing was clicked"))
        if needs_consent and cmp_name:
            incomplete.append(
                f"a consent tool ({cmp_name}) was loaded, but its banner was not found; it may "
                "be shown later, in another language or in a way the scanner does not read")
        elif needs_consent:
            cookie_names = sorted({n for v in needs_consent for n in v["cookie_names"]})
            findings.append(FindingData(
                code="privacy-consent.trackers-without-banner",
                severity="high",
                title="Trackers that may need consent load, but no cookie banner was found",
                description=(
                    f"The page loaded {_names(needs_consent)} on the first visit, and we could "
                    "not find a cookie banner or consent buttons. Tools like these usually "
                    "need the visitor's consent first; check with your privacy adviser. "
                    f"{HEURISTIC_NOTE} {NOT_LEGAL_ADVICE}"),
                location=location,
                evidence={"banner_found": False, "trackers": needs_consent,
                          "cookie_names": cookie_names[:MAX_COOKIE_NAMES],
                          "note": HEURISTIC_NOTE},
            ))
    else:
        recognised = banner.has("accept") or banner.has("reject")
        if recognised:
            checks_run.append("reject-on-first-layer")
        else:
            skipped.append(_skip("reject-on-first-layer",
                                 "a banner was found, but its accept and reject buttons were "
                                 "not recognised"))
        if banner.has("accept") and not banner.has("reject"):
            second = reject_run.consent.second_layer if (reject_run and reject_run.consent) else None
            if second is not None and second.has("reject"):
                in_settings = "yes: a reject button is shown after opening the settings"
            elif second is not None and second.has("save"):
                in_settings = "no: the settings offer only to save choices"
            elif not banner.has("settings"):
                in_settings = "no settings button was found on the first layer"
            else:
                in_settings = "not checked"
            findings.append(FindingData(
                code="privacy-consent.no-reject-first-layer",
                severity="medium",
                title="The cookie banner shows Accept, but no Reject button on the same layer",
                description=(
                    "The first layer of the cookie banner has a button to accept cookies but "
                    "we could not find one to reject them. UK guidance (ICO) expects rejecting "
                    "to be as easy as accepting. This may need changing; check with your "
                    f"privacy adviser. {NOT_LEGAL_ADVICE}"),
                location=location,
                evidence={"cmp": cmp_name or None, "detected_by": banner.detected_by,
                          "first_layer_buttons": list(banner.buttons),
                          "reject_in_settings": in_settings},
            ))

        # B: after reject
        problem = _run_problem(reject_run)
        if problem:
            skipped.append(_skip("after-reject", f"not checked: {problem}"))
            incomplete.append(f"after reject: {problem}")
        else:
            checks_run.append("after-reject")
            interaction = reject_run.consent
            if interaction.second_layer is not None:
                skipped.append(_skip("second-layer-choices", SECOND_LAYER_NOTE))
            after, new_cookies = _after_decision(reject_run, catalogue)
            clicks = [f"{c['label']} (layer {c['layer']})" for c in interaction.clicks]
            bad = _short(after, CONSENT_CATEGORIES)
            if bad:
                findings.append(FindingData(
                    code="privacy-consent.trackers-after-reject",
                    severity="high",
                    title="Trackers that need consent load after the visitor rejects cookies",
                    description=(
                        f"After we clicked {' then '.join(clicks)}, the page still asked for "
                        f"{_names(bad)}. Rejecting should keep tools like these off. This may "
                        f"not meet UK rules; check with your privacy adviser. {NOT_LEGAL_ADVICE}"),
                    location=location,
                    evidence={"cmp": cmp_name or None, "clicks": list(interaction.clicks),
                              "trackers": bad,
                              "cookie_names_after_reject": sorted(set(new_cookies))[:MAX_COOKIE_NAMES]},
                ))
            analytics = _short(after, ("analytics",))
            if analytics:
                findings.append(FindingData(
                    code="privacy-consent.analytics-after-reject",
                    severity="low",
                    title="Analytics loads after the visitor rejects cookies (review)",
                    description=(
                        f"After we clicked {' then '.join(clicks)}, the page still asked for "
                        f"{_names(analytics)}. {ANALYTICS_NOTE} {NOT_LEGAL_ADVICE}"),
                    location=location,
                    evidence={"cmp": cmp_name or None, "clicks": list(interaction.clicks),
                              "trackers": analytics, "note": ANALYTICS_NOTE},
                ))

        # C: after accept (inventory only)
        problem = _run_problem(accept_run)
        if problem:
            skipped.append(_skip("after-accept", f"not checked: {problem}"))
            incomplete.append(f"after accept: {problem}")
        else:
            checks_run.append("after-accept")

    if incomplete:
        findings.append(FindingData(
            code="privacy-consent.consent-check-incomplete",
            severity="info",
            title="The cookie banner check could not be completed",
            description=(
                "Part of the cookie banner check could not be done: " + "; ".join(incomplete)
                + ". What happens after a visitor's choice was not fully checked, so nothing "
                "here means the banner works correctly."),
            location=location,
            evidence={"cmp": cmp_name or None, "banner_found": banner.found,
                      "reasons": incomplete[:5]},
        ))

    # Session recording in any run (privacy notice reminder).
    replay: Dict[str, Dict[str, Any]] = {}
    for strategy, capture in captures.items():
        if capture is None:
            continue
        inventory = _vendor_inventory(capture.requests, [c.name for c in capture.cookies], catalogue)
        for item in inventory.values():
            if item["category"] != "session_replay":
                continue
            entry = replay.setdefault(item["vendor"], {"vendor": item["vendor"], "runs": [],
                                                       "hosts": [], "cookie_names": []})
            if RUN_NAMES[strategy] not in entry["runs"]:
                entry["runs"].append(RUN_NAMES[strategy])
            entry["hosts"] = sorted(set(entry["hosts"]) | set(item["hosts"]))[:MAX_HOSTS]
            entry["cookie_names"] = sorted(set(entry["cookie_names"])
                                           | set(item["cookie_names"]))[:MAX_COOKIE_NAMES]
    if replay:
        vendors = sorted(replay.values(), key=lambda v: v["vendor"])[:MAX_VENDORS]
        findings.append(FindingData(
            code="privacy-consent.session-replay-in-use",
            severity="info",
            title="A session recording or heatmap tool is used",
            description=(
                f"{', '.join(v['vendor'] for v in vendors)} can record how visitors use the "
                f"page (clicks, scrolling, sometimes typing). {REPLAY_NOTE}"),
            location=location,
            evidence={"vendors": vendors, "note": REPLAY_NOTE},
        ))

    for name, capture in captures.items():
        if capture is None:
            continue
        if browser.LIMIT_TIME in capture.limits_hit and capture.final_url:
            skipped.append(_skip(f"complete-page-load:{RUN_NAMES[name]}",
                                 "the time limit was reached; requests after that were not seen"))
    reasons = Counter(r.reason for c in captures.values() if c is not None for r in c.aborted
                      if r.reason not in (browser.REASON_REQUEST_LIMIT, browser.REASON_TIME_LIMIT,
                                          browser.REASON_BYTES_LIMIT))
    if reasons:
        detail = "; ".join(f"{count} x {reason}" for reason, count in sorted(reasons.items()))
        skipped.append(_skip("requests-not-sent",
                             f"{sum(reasons.values())} requests were recorded but not sent "
                             f"({detail}); a request the page asked for still counts"))

    order = {code: i for i, code in enumerate(FINDING_CODES)}
    findings.sort(key=lambda f: order.get(f.code, 99))
    return {
        "findings": findings,
        "checks_run": [c for c in CHECKS if c in checks_run],
        "checks_skipped": skipped,
        "metadata": {
            "cmp": cmp_name or None,
            "banner_found": banner.found,
            "runs": {RUN_NAMES[name]: _run_summary(capture, catalogue)
                     for name, capture in captures.items()},
            "consent_catalogue": {"generated_at": consent.generated_at,
                                  "seed_data": consent.seed_data, "cmps": len(consent.cmps)},
            "tracker_catalogue": {"generated_at": catalogue.generated_at,
                                  "seed_data": catalogue.seed_data,
                                  "trackers": len(catalogue.trackers)},
        },
    }


class PrivacyConsentScanner(BaseScanner):
    """Three sandboxed page loads: first visit, after reject, after accept."""

    slug = "privacy-consent"
    name = "Cookie banner check"
    target_kinds = ("url", "domain")
    is_active = False
    uses_browser = True

    #: Overridable in tests.
    tracker_data_path = None
    cmps_path = None
    texts_path = None
    fetcher: Optional[browser.Fetcher] = None
    total_seconds = browser.CONSENT_TOTAL_SECONDS

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def run(self, target, *, scan=None) -> ScanResult:
        # Load (and validate) both data sets before any traffic: a broken file
        # fails the scan instead of reporting a site as fine.
        try:
            catalogue = load_tracker_data(self.tracker_data_path)
            consent = load_consent_data(self.cmps_path, self.texts_path)
        except (TrackerDataError, ConsentDataError) as exc:
            raise ScannerRunError(f"Local data cannot be used: {exc}") from exc

        url = HttpHeadersScanner.build_url(target.value)
        try:
            runs = browser.capture_consent_runs(
                url, consent.browser_rules(), fetcher=self.fetcher,
                total_seconds=self.total_seconds,
                allowed_hosts=PrivacyTrackersScanner.lab_hosts(url))
        except browser.BrowserUnavailable as exc:
            reason = f"not run: {exc}"
            raise ScannerRunError(
                f"Browser not available: {exc}",
                checks_skipped=[_skip(check, reason) for check in CHECKS],
            ) from exc
        first = runs[0]
        if not first.final_url:
            reason = first.errors[0] if first.errors else "page not loaded"
            if browser.REASON_NOT_PUBLIC in reason:
                raise ScannerValidationError(f"Target cannot be scanned: {reason}")
            raise ScannerRunError(f"The page could not be loaded: {reason}")

        captures = dict(zip(browser.STRATEGIES, runs))
        site_host = browser.url_host(first.final_url) or browser.url_host(url)
        outcome = analyse(captures, catalogue, consent, site_host=site_host)
        metadata = {
            "requested_url": first.requested_url,
            "final_url": first.final_url,
            "status_code": first.status_code,
            "lab_mode": first.lab_mode,
            "interaction": ("consent buttons only: reject (or settings, then reject/save) "
                            "and accept, each in a fresh browser context"),
            "finding_count": len(outcome["findings"]),
            **outcome["metadata"],
        }
        return ScanResult(findings=outcome["findings"], checks_run=outcome["checks_run"],
                          checks_skipped=outcome["checks_skipped"], metadata=metadata)


scanners.register(PrivacyConsentScanner)
