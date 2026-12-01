"""Business report (S3-01): UK English, for a non-technical business owner.

Sections, in this order: cover (scanned address, date, "Website security
check"), overall status (one traffic light), "What we found" (plain title,
what it means for the business, priority, who can fix it), "What to do next"
(short to-do list in priority order), scope (how many checks ran, why some
were skipped) and the "automated check, not a penetration test" notice.

Rules this module keeps:

* **Texts come from** ``explanations/findings.yaml`` (``business_*``,
  ``priority``, ``who_fixes``) keyed by the finding code, never from AI. An
  unknown code gets a safe, general text.
* **No technical detail.** Evidence values, descriptions, finding codes,
  scanner titles and check names are never put into the context, so the
  template cannot show them. The one exception is the short "what we checked"
  line under each finding (:mod:`reports.evidence`): the address that was
  checked (reduced to ``scheme://host/path``, redacted) and a library
  sentence; findings without a usable address get no line. Skipped checks
  appear only as a count plus a plain reason chosen from a fixed list
  (:data:`SKIP_REASONS`).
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
from explanations.loader import BUSINESS_PLACEHOLDER, PRIORITIES, get_explanation

from .evidence import evidence_line
from .technical import SEVERITY_ORDER, _target, _when

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "reports/business.html"

#: Sector wording is added in V2; today only the general text exists.
AUDIENCES = ("general",)
DEFAULT_AUDIENCE = "general"

PRIORITY_LABELS = {
    "fix_now": "Fix now",
    "fix_soon": "Fix soon",
    "good_to_fix": "Good to fix",
}

#: The least urgent priority a finding of this severity may get, so the
#: priority shown never contradicts the traffic light.
SEVERITY_PRIORITY_FLOOR = {
    "critical": "fix_now",
    "high": "fix_now",
    "medium": "fix_soon",
    "low": "good_to_fix",
    "info": "good_to_fix",
}

LIGHTS = {
    "red": {
        "label": "Red",
        "headline": "Action needed now",
        "sentence": (
            "We found at least one serious problem that could put your business "
            "or your customers at risk. Please deal with the items marked "
            "“Fix now” straight away."
        ),
    },
    "amber": {
        "label": "Amber",
        "headline": "Some things need attention",
        "sentence": (
            "We found problems that are not urgent emergencies but should be "
            "fixed soon to keep your website and your customers safe."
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
    data = serialize_scan(scan)
    findings = sort_findings(finding_context(item) for item in data["findings"])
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
        "todo": _todo(findings),
        "send_technical": SEND_TECHNICAL,
        "checks_run_count": len(checks_run),
        "checks_skipped_count": len(checks_skipped),
        "skip_reasons": skip_reasons(checks_skipped),
        "coverage_reported": bool(checks_run or checks_skipped),
        "disclaimer": DISCLAIMER,
        "summary": _summary(scan, audience),
    }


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


def effective_priority(priority: str, severity: str) -> str:
    """The more urgent of the library priority and the severity floor."""
    floor = SEVERITY_PRIORITY_FLOOR.get(severity, "good_to_fix")
    if priority not in PRIORITIES:
        priority = floor
    return min(priority, floor, key=PRIORITIES.index)


def sort_findings(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Most urgent priority first, then most severe, then by title."""
    return sorted(
        findings,
        key=lambda f: (PRIORITIES.index(f["priority"]),
                       SEVERITY_ORDER.index(f["severity"]),
                       f["title"]),
    )


def skip_reasons(checks_skipped: Iterable[Any]) -> List[Dict[str, Any]]:
    """Plain reasons with how many checks each covers, in first-seen order."""
    counts: Dict[str, int] = {}
    for item in checks_skipped:
        reason = item.get("reason") if isinstance(item, dict) else ""
        plain = _plain_reason(str(reason or ""))
        counts[plain] = counts.get(plain, 0) + 1
    return [{"reason": reason, "count": count} for reason, count in counts.items()]


def _plain_reason(reason: str) -> str:
    text = reason.lower()
    for keywords, plain in SKIP_REASONS:
        if any(word in text for word in keywords):
            return plain
    return SKIP_REASON_FALLBACK


def finding_context(item: Dict[str, Any]) -> Dict[str, Any]:
    """Template row for one finding of the business report.

    ``item`` is one element of ``serialize_scan(scan)["findings"]`` (only
    ``code``, ``severity`` and ``location`` are read). Only library texts and
    the severity, plus the one-sentence "what we checked" line
    (:func:`reports.evidence.evidence_line`: the location reduced to a safe
    address, redacted, and a library sentence). Nothing else the scanner wrote
    (no evidence values or description). Ownership is not checked here: that
    is the caller's job.
    """
    explanation = get_explanation(item["code"])
    severity = item["severity"] if item["severity"] in SEVERITY_ORDER else "info"
    texts = {
        name: str(explanation.get(name) or BUSINESS_PLACEHOLDER[name]).strip()
        for name in BUSINESS_PLACEHOLDER
    }
    priority = effective_priority(texts["priority"], severity)
    return {
        "severity": severity,
        "title": texts["business_title"],
        "impact": texts["business_impact"],
        "priority": priority,
        "priority_label": PRIORITY_LABELS[priority],
        "who_fixes": texts["who_fixes"],
        "checked": evidence_line(item),
    }


# Deprecated: use finding_context. Kept for open branches.
_finding = finding_context


def _todo(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One line per distinct finding title, already in priority order."""
    seen, items = set(), []
    for f in findings:
        if f["title"] in seen:
            continue
        seen.add(f["title"])
        items.append({"title": f["title"], "priority": f["priority"],
                      "priority_label": f["priority_label"], "who_fixes": f["who_fixes"]})
    return items


def _date(value) -> str:
    if value is None:
        return "—"
    return value.astimezone(dt_timezone.utc).strftime("%d %B %Y")
