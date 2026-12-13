"""Business report (S3-01): UK English, for a non-technical business owner.

Sections, in this order: cover (scanned address, date, "Website security
check"), overall status (one traffic light), "What we found" (plain title,
what it means for the business, plain label of the severity, who can fix it), "What to do next"
(short to-do list, most severe first), scope (the limits of the check in one
sentence, and how many checks could not run) and the "automated check, not a penetration test" notice.

Rules this module keeps:

* **Texts come from** ``explanations/findings.yaml`` (the ``plain`` mapping:
  title, what it means, what to do; plus ``who_fixes``) keyed by the
  finding code, never from AI. An unknown code gets a safe,
  general text.
* **No technical detail.** Evidence values, descriptions, addresses, finding
  codes, scanner titles and check names are never put into the context, so
  the template cannot show them (the "what we checked" line of
  :mod:`reports.evidence` is in the technical report only). The scope
  section gives no check counts: known limits of the check are one calm
  sentence and checks that really could not run are one line with their
  count (:func:`plain_coverage`). The plain reasons of :data:`SKIP_REASONS`
  are for the web pages. Cookies appear only as counts
  (:func:`cookie_summary`), never by name.
* **The target is masked** with ``redact_text`` exactly as in the technical
  report.
* **Not sector-specific.** ``audience`` is a hook for sector wording in V2;
  only ``"general"`` exists today.
"""

from __future__ import annotations

from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

from django.template import Context, Engine

from apps.scans.api import serialize_scan
from explanations.loader import BUSINESS_PLACEHOLDER, get_explanation, plain_texts

from . import severity as scale
from .technical import SEVERITY_ORDER, _target, _when

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "reports/business.html"

#: Sector wording is added in V2; today only the general text exists.
AUDIENCES = ("general",)
DEFAULT_AUDIENCE = "general"

LIGHTS = {
    "red": {
        "label": "Red",
        "headline": "Action needed now",
        "sentence": (
            "We found at least one serious problem that could put your business "
            "or your customers at risk. Please deal with the items marked "
            f"“{scale.plain_label('critical')}” and “{scale.plain_label('high')}” first."
        ),
    },
    "amber": {
        "label": "Amber",
        "headline": "Some things need attention",
        "sentence": (
            "We found problems that are not urgent emergencies but are worth "
            "fixing to keep your website and your customers safe."
        ),
    },
    "green": {
        "label": "Green",
        "headline": "No serious problems found",
        "sentence": (
            "The checks we ran found no serious problems. Any items listed below "
            "are small improvements."
        ),
    },
}

GREEN_CAVEAT = (
    "This does not mean your website is completely secure. It only means that "
    "the checks we ran did not find a serious problem at the time of the check."
)

DISCLAIMER = (
    "This is an automated check, not a penetration test. It reports only what "
    "our automated checks could see at the time they ran. Checks that were "
    "skipped were not carried out, and nothing in this report says that "
    "anything we did not check is safe."
)

SEND_TECHNICAL = (
    "Send the technical report to your web developer. It has the details they "
    "need to fix each item."
)

#: Plain reasons for skipped checks. Each scanner reason is matched against
#: these keywords (lower case); the first match wins. Scanner text itself is
#: never shown. The browser-based checks (S4-01/02/03) come first: their
#: reasons often quote a browser error, which would otherwise match the
#: general "no usable answer" keywords below.
SKIP_REASONS = (
    # The browser-free image (hosted without Chromium's sandbox).
    (("runs without a browser", "browser-free image"),
     "The checks that load your website like a visitor need our test browser, "
     "which this service does not run at the moment, so they were not carried out."),
    # Every Chromium start failure ends "does not run without the sandbox",
    # so only the sandbox's own failure is matched here.
    (("with its sandbox", "no usable sandbox", "sandbox not available",
      "sandbox is not available"),
     "Our test browser could not start in its protected mode, and we never open "
     "websites without it, so the checks that load your website like a visitor "
     "were not carried out."),
    (("browser not available", "chromium could not start", "playwright is not installed",
      "browser could not"),
     "Our test browser could not be started, so the checks that load your website "
     "like a visitor were not carried out."),
    (("built by javascript", "built by scripts", "added by scripts"),
     "Parts of your website are created by scripts in the visitor's browser. Some "
     "checks read the page without running scripts, so those parts were not checked."),
    (("points to another site", "another host", "on another website"),
     "Your privacy policy is on another website. We only check your own website, so "
     "we did not open it."),
    (("navigated away", "click navigated"),
     "A button we clicked took us to another page, so what happens after that "
     "choice could not be fully checked."),
    (("429", "rate limit", "too many requests"),
     "Your website asked us to slow down, so we did not finish some checks."),
    (("no result", "request failed", "refused", "server answered", "unreachable",
      "connection", "unavailable", "error"),
     "Some of our requests got no usable answer, so those checks could not be completed."),
    (("time budget", "time limit", "timed out", "timeout", "deadline", "still loading"),
     "We ran out of time for some checks."),
    (("not implemented", "planned", "passive", "not performed", "capped"),
     "Some checks are not part of this type of check yet."),
    (("no mx", "does not receive email"),
     "Some checks did not apply, for example email checks for a domain that does not receive email."),
    (("unknown", "without it"),
     "Some checks need information we do not have yet."),
)
SKIP_REASON_FALLBACK = "Some checks could not be carried out."

#: The scope section of the business report and the public check e-mail
#: split skipped checks into two kinds (:func:`skip_kind`):
#:
#: * ``"limit"``: a known limit of the check (one page, nothing clicked, seed
#:   data lists such as the tracker and consent lists or seed CVE data, out
#:   of scope, does not apply). Shown as one calm sentence, no count; the
#:   technical report lists each of them.
#: * ``"failed"``: a check that really could not run (no answer, time-out,
#:   error, refused, the test browser could not run). Shown as one short line
#:   with the count.
#:
#: Matched in this order, lower case; a reason matching neither list is a
#: limit (the static "only the given page ..." texts of the scanners).
SKIP_LIMIT_FIRST = (
    # The page itself loaded; some requests it made were held back by design
    # (their detail can mention "timed out" or "connections").
    "were recorded but not sent",
    # The page loaded; only requests after the settle time were not seen.
    "requests after that were not seen", "requests made later were not seen",
    # A click took the browser to another page (the click limit).
    "navigated away", "click navigated", "popups are closed",
    # Left to the active scanner on verified hosts, or never run by design
    # (tls-certificate: "needs many TLS connections: done by the active ...").
    "on verified hosts only", "done by the active", "not run by design",
)
SKIP_FAILED = (
    # The test browser could not run (browser-free image, no sandbox, no start).
    "runs without a browser", "browser-free image", "sandbox", "could not start",
    "playwright is not installed", "browser not available", "browser could not",
    # The website or the network did not give a usable answer.
    "429", "rate limit", "too many requests", "slow down", "request failed", "refused",
    "server answered", "unreachable", "connection", "unavailable", "error", "no result",
    "could not be fetched", "page not loaded", "could not be loaded", "too many redirects",
    # Not "could not be read": "no privacy policy text could be read" and the like
    # follow from another skip (policy on another site, a page built by scripts);
    # a real fetch failure is in that other skip's own reason.
    # Out of time.
    "timed out", "timeout", "time limit", "time budget", "deadline",
    "did not finish", "not finished",
)

#: The calm sentence for known limits: one scan, and the combined (public and
#: web) check of every passive scanner on one website.
LIMITS_SENTENCE = (
    "Like every automated check, this one has limits; the technical report lists what it "
    "does not cover."
)
COMBINED_LIMITS_SENTENCE = (
    "This check looks at your home page the way a visitor sees it; the technical report "
    "lists what it does not cover."
)
FAILED_SENTENCE = {
    "one": ("1 check could not finish this time, so this report says nothing about what it "
            "would have looked at. Running the check again may help."),
    "other": ("{count} checks could not finish this time, so this report says nothing about "
              "what they would have looked at. Running the check again may help."),
}
NO_COVERAGE_SENTENCE = (
    "We do not have a record of which checks ran, so this report makes no claim about any "
    "of them."
)

#: The scanner whose page load counts the cookies set before any choice.
COOKIE_SCANNER = "privacy-trackers"
COOKIE_INTRO = "Cookies are small files a website saves in a visitor's browser."
COOKIE_WHAT_TO_DO = (
    "Cookies your website needs to work are fine. Ask your web developer to make sure "
    "the others are only set after a visitor clicks Accept."
)
#: Plain purpose of strictly necessary cookies (security, load balancing, login,
#: shopping cart: ``scanners/data/cookies/necessary_cookies.json``).
COOKIE_NECESSARY = "needed for the website to work, for example for security or logins"
#: Tracker categories counted in the cookie summary, with their plain purpose.
COOKIE_PURPOSES = (
    ("advertising", "used for advertising"),
    ("analytics", "used to count visits"),
)

# Own engine, as in the technical report: no dependency on settings.TEMPLATES,
# always autoescaped.
_ENGINE = Engine(dirs=[str(TEMPLATE_DIR)], autoescape=True, debug=False)


def render_business_html(scan, audience: str = DEFAULT_AUDIENCE) -> str:
    """The business report of ``scan`` as one self-contained HTML document."""
    template = _ENGINE.get_template(TEMPLATE_NAME)
    return template.render(Context(build_context(scan, audience=audience)))


def build_context(scan, audience: str = DEFAULT_AUDIENCE) -> Dict[str, Any]:
    if audience not in AUDIENCES:
        raise ValueError(f"Unknown audience {audience!r}; expected one of {AUDIENCES}.")
    from apps.scans.feedback import codes_for_scan

    data = serialize_scan(scan)
    active, marked = split_not_applicable(data["findings"], codes_for_scan(scan))
    findings = sort_findings(finding_context(item) for item in active)
    severities = [f["severity"] for f in findings]
    light = traffic_light(severities)
    coverage = data.get("coverage") or {}
    checks_run = coverage.get("checks_run") or []
    checks_skipped = coverage.get("checks_skipped") or []
    target = _target(data["target"])
    return {
        "audience": audience,
        "target": target["value"],
        "check_date": _date(scan.started_at or scan.created_at),
        "generated_at": _when(datetime.now(dt_timezone.utc)),
        "light": light,
        "light_info": LIGHTS[light],
        "green_caveat": GREEN_CAVEAT,
        "findings": findings,
        "not_applicable": not_applicable_rows(marked),
        "todo": _todo(findings),
        "send_technical": SEND_TECHNICAL,
        "checks_run_count": len(checks_run),
        "checks_skipped_count": len(checks_skipped),
        "skip_reasons": skip_reasons(checks_skipped),
        "coverage_reported": bool(checks_run or checks_skipped),
        "coverage": plain_coverage(checks_run, checks_skipped),
        "disclaimer": DISCLAIMER,
        "severity_css": scale.severity_css(),
        "summary": _summary(scan, audience),
        "cookies": cookie_summary([scan]),
        "not_applicable_heading": NOT_APPLICABLE_HEADING,
        "not_applicable_note": NOT_APPLICABLE_NOTE,
    }


def split_not_applicable(items: Iterable[Dict[str, Any]], codes: Iterable[str]):
    """``(active, marked)``: findings whose code the user marked "not applicable" go to ``marked``.

    Marked findings are not deleted: the reports list them in their own
    section and leave them out of the traffic light, counts and to-do lists.
    A finding without a code is never marked.
    """
    codes = frozenset(c for c in codes if c)
    active, marked = [], []
    for item in items:
        (marked if item.get("code") in codes else active).append(item)
    return active, marked


def not_applicable_rows(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One plain title per marked finding code (with how often it was found), sorted.

    Only library texts: never the user's note, a location or scanner text.
    """
    rows: Dict[str, Dict[str, Any]] = {}
    for item in items:
        code = item.get("code") or ""
        row = rows.get(code)
        if row is None:
            rows[code] = {"title": plain_texts(code)["title"], "count": 1}
        else:
            row["count"] += 1
    return sorted(rows.values(), key=lambda r: r["title"])


NOT_APPLICABLE_HEADING = "Marked as not applicable by the user"
NOT_APPLICABLE_NOTE = (
    "These items were found, but you told us they do not apply to your website. They are "
    "not counted in the overall status. You can undo this on your result page."
)


def cookie_summary(scans: Iterable[Any]) -> Dict[str, Any] | None:
    """Plain cookie counts from the tracker check, or ``None``.

    Reads only counts from the metadata of succeeded ``privacy-trackers``
    scans: how many cookies were set before any consent choice, and how many
    of them belong to an advertising or statistics tool in the tracker list,
    and how many are strictly necessary (security, load balancing, login).
    Cookie names, domains and vendors are never returned (they stay in the
    technical report and the scan data). ``None`` when that check did not run or
    saw no cookies (nothing is claimed then).
    """
    from apps.scans.models import Scan

    total, necessary, seen = 0, 0, False
    per_purpose = {category: 0 for category, _ in COOKIE_PURPOSES}
    for scan in scans:
        if scan.scanner != COOKIE_SCANNER or scan.status != Scan.Status.SUCCEEDED:
            continue
        metadata = scan.metadata if isinstance(scan.metadata, dict) else {}
        count = metadata.get("cookie_count")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            continue
        seen = True
        total += count
        needed = metadata.get("necessary_cookie_count")
        if isinstance(needed, int) and not isinstance(needed, bool) and needed > 0:
            necessary += min(needed, count)
        categories = {t.get("vendor"): t.get("category")
                      for t in metadata.get("detected_trackers") or [] if isinstance(t, dict)}
        for cookie in metadata.get("cookies") or []:
            if not isinstance(cookie, dict) or not cookie.get("tracker"):
                continue
            category = categories.get(cookie["tracker"])
            if category in per_purpose:
                per_purpose[category] += 1
    if not seen or total == 0:
        return None
    sentences = [COOKIE_INTRO,
                 f"Your website sets {total} cookie{'s' if total != 1 else ''} "
                 "before visitors agree to them."]
    for category, purpose in COOKIE_PURPOSES:
        n = min(per_purpose[category], total)
        if n:
            verb = "is" if n == 1 else "are"
            sentences.append(f"{n} of them {verb} {purpose}." if total > 1
                             else f"It {verb} {purpose}.")
    if necessary:
        n = min(necessary, total)
        verb = "is" if n == 1 else "are"
        sentences.append(f"{n} of them {verb} {COOKIE_NECESSARY}." if total > 1
                         else f"It {verb} {COOKIE_NECESSARY}.")
    return {"total": total, "necessary": min(necessary, total),
            **{category: per_purpose[category] for category, _ in COOKIE_PURPOSES},
            "text": " ".join(sentences), "what_to_do": COOKIE_WHAT_TO_DO}


def _summary(scan, audience: str) -> Dict[str, Any]:
    """The S3-04 summary without finding codes (no technical detail here)."""
    from .summary import build_summary

    summary = build_summary(scan, audience=audience)
    changes = summary["changes_since_last"]
    if changes is not None:
        changes = {
            **changes,
            "new": [{"title": i["title"], "count": i["count"]} for i in changes["new"]],
            "resolved": [{"title": i["title"], "count": i["count"]} for i in changes["resolved"]],
        }
    # No headline: the "Overall status" box already shows the traffic light.
    return {"text": summary["text"], "changes": changes}


def traffic_light(severities: Iterable[str]) -> str:
    """``red`` for any critical/high, ``amber`` for any medium, else ``green``."""
    seen = set(severities)
    if seen & {"critical", "high"}:
        return "red"
    if "medium" in seen:
        return "amber"
    return "green"


def sort_findings(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Most severe first (the plain label follows the severity), then by title."""
    return sorted(findings, key=lambda f: (scale.rank(f["severity"]), f["title"]))


def skip_reasons(checks_skipped: Iterable[Any]) -> List[Dict[str, Any]]:
    """Plain reasons with how many checks each covers, in first-seen order."""
    counts: Dict[str, int] = {}
    for item in checks_skipped:
        reason = item.get("reason") if isinstance(item, dict) else ""
        plain = _plain_reason(str(reason or ""))
        counts[plain] = counts.get(plain, 0) + 1
    return [{"reason": reason, "count": count} for reason, count in counts.items()]


def skip_kind(reason: Any) -> str:
    """``"failed"`` for a check that really could not run, else ``"limit"``."""
    text = str(reason or "").lower()
    if any(phrase in text for phrase in SKIP_LIMIT_FIRST):
        return "limit"
    if any(word in text for word in SKIP_FAILED):
        return "failed"
    return "limit"


def skip_counts(checks_skipped: Iterable[Any]) -> Dict[str, int]:
    """``{"limit": n, "failed": n}``: skipped checks of each :func:`skip_kind`."""
    counts = {"limit": 0, "failed": 0}
    for item in checks_skipped or []:
        counts[skip_kind(item.get("reason") if isinstance(item, dict) else "")] += 1
    return counts


def plain_coverage(checks_run: Iterable[Any], checks_skipped: Iterable[Any],
                   limits_sentence: str = LIMITS_SENTENCE) -> Dict[str, Any]:
    """The plain scope text for a non-technical reader.

    ``{"reported", "limits", "failed_count", "failed"}``: ``limits`` is one
    calm sentence (no count), ``failed`` one line with the number of checks
    that could not run (``""`` when none did). How many checks ran and how
    many were skipped as known limits is never given here: the technical
    report lists every check. Without any coverage record ``limits`` is the
    "no claim" sentence.
    """
    run, skipped = list(checks_run or []), list(checks_skipped or [])
    if not run and not skipped:
        return {"reported": False, "limits": NO_COVERAGE_SENTENCE, "failed_count": 0,
                "failed": ""}
    failed = skip_counts(skipped)["failed"]
    text = ""
    if failed:
        text = (FAILED_SENTENCE["one"] if failed == 1
                else FAILED_SENTENCE["other"].format(count=failed))
    return {"reported": True, "limits": limits_sentence, "failed_count": failed, "failed": text}


def _plain_reason(reason: str) -> str:
    text = reason.lower()
    for keywords, plain in SKIP_REASONS:
        if any(word in text for word in keywords):
            return plain
    return SKIP_REASON_FALLBACK


def finding_context(item: Dict[str, Any]) -> Dict[str, Any]:
    """Template row for one finding of the business report.

    ``item`` is one element of ``serialize_scan(scan)["findings"]`` (only
    ``code`` and ``severity`` are read). Only the library's plain texts
    (``title``, ``impact`` = what it means, ``what_to_do``), the plain label
    of the severity (:mod:`reports.severity`, ``priority_label``) and who can
    fix it. Nothing the scanner wrote (no location, evidence values or
    description). Ownership is not checked here: that is the caller's job.
    """
    explanation = get_explanation(item["code"])
    severity = scale.normalise(item["severity"])
    texts = {
        name: " ".join(str(explanation.get(name) or BUSINESS_PLACEHOLDER[name]).split())
        for name in BUSINESS_PLACEHOLDER
    }
    plain = plain_texts(item["code"])
    return {
        "severity": severity,
        "title": plain["title"],
        "impact": plain["what_it_means"],
        "what_to_do": plain["what_to_do"],
        "priority_label": scale.plain_label(severity),
        "who_fixes": texts["who_fixes"],
    }


# Deprecated: use finding_context. Kept for open branches.
_finding = finding_context


def _todo(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One line per distinct finding title, already in order (most severe first)."""
    seen, items = set(), []
    for f in findings:
        if f["title"] in seen:
            continue
        seen.add(f["title"])
        items.append({"title": f["title"], "what_to_do": f["what_to_do"],
                      "severity": f["severity"], "priority_label": f["priority_label"],
                      "who_fixes": f["who_fixes"]})
    return items


def _date(value) -> str:
    if value is None:
        return "—"
    return value.astimezone(dt_timezone.utc).strftime("%d %B %Y")
