"""Combined reports: one report for a group of scans of the same target.

Used by the public check (``apps.public``), which runs every passive scanner
on one hostname and sends one business and one technical report. The single
scan reports (:func:`reports.render_report`) are unchanged.

Rules, the same as for one scan:

* every scan in the group must have the same ``Target`` row;
* findings come only from scans that **succeeded**;
* the scope section merges the checks that ran and the checks that were
  skipped of every scan. A scan that failed adds its own skipped checks (for
  example the browser checks in the browser-free image, which list every
  check with the reason) or, if it reported none, one skipped entry for the
  whole scanner; a scan that had not finished when the group was reported
  (time limit) adds one skipped entry as well. Nothing that did not run is
  shown as clean;
* the business report keeps its rules: library texts only, no evidence
  values, description, code or check name (the location only as the
  redacted "what we checked" line, :mod:`reports.evidence`), and skipped
  checks only as plain reasons (:func:`reports.business.skip_reasons`);
* the technical report redacts titles, locations, descriptions, evidence,
  check names, reasons and errors with ``scanners.redact``;
* the summary is rule-based (``explanations/summary.yaml``), no AI. There is
  no "changes since last time": the group has no account to compare with.
"""

from __future__ import annotations

from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

from django.template import Context, Engine

from apps.scans.api import serialize_scan
from apps.scans.models import Scan
from scanners.redact import redact_text
from scanners.registry import scanners as registry

from . import business, technical
from .summary import LIMITED_DATA_CHECKS, _counts, _plural, fill

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TECHNICAL_TEMPLATE = "reports/technical_combined.html"

#: Reasons for scans that did not give a result. Worded so that the business
#: report's plain-reason table (``business.SKIP_REASONS``) maps them.
REASON_NOT_FINISHED = ("not finished within the time limit of this check; its results "
                       "are unknown")
REASON_FAILED = "the check did not finish (error): {error}"
MAX_ERROR_CHARS = 300

STATUS_LABELS = {
    Scan.Status.SUCCEEDED: "completed",
    Scan.Status.FAILED: "did not finish",
    Scan.Status.QUEUED: "not finished in time",
    Scan.Status.RUNNING: "not finished in time",
}

_ENGINE = Engine(dirs=[str(TEMPLATE_DIR)], autoescape=True, debug=False)


class CombinedReportError(ValueError):
    """The scans cannot be reported together."""


def group(scans: Iterable[Scan]) -> List[Scan]:
    """The scans in a stable order; raises for an empty or mixed group.

    Raises :class:`CombinedReportError` (a ``ValueError``) for no scans or
    scans of different targets, and :class:`reports.ReportNotReady` when not
    one scan succeeded.
    """
    from . import ReportNotReady

    items = list(scans)
    if not items:
        raise CombinedReportError("A combined report needs at least one scan.")
    if len({scan.target_id for scan in items}) != 1:
        raise CombinedReportError("All scans of a combined report must have the same target.")
    if not any(scan.status == Scan.Status.SUCCEEDED for scan in items):
        raise ReportNotReady("No scan in this group succeeded; there is nothing to report.")
    return sorted(items, key=lambda s: (s.scanner, s.created_at, str(s.pk)))


def _succeeded(scans: List[Scan]) -> List[Scan]:
    return [scan for scan in scans if scan.status == Scan.Status.SUCCEEDED]


def _coverage(scan: Scan) -> Dict[str, Any]:
    return scan.coverage if isinstance(scan.coverage, dict) else {}


def scan_coverage(scan: Scan) -> Dict[str, List[Any]]:
    """``{"checks_run", "checks_skipped"}`` that one scan adds to the group."""
    coverage = _coverage(scan)
    if scan.status == Scan.Status.SUCCEEDED:
        return {"checks_run": list(coverage.get("checks_run") or []),
                "checks_skipped": list(coverage.get("checks_skipped") or [])}
    if scan.status == Scan.Status.FAILED:
        skipped = list(coverage.get("checks_skipped") or [])
        if not skipped:
            error = redact_text(scan.error or "no error recorded")[:MAX_ERROR_CHARS]
            skipped = [{"check": f"{scan.scanner} (all checks)",
                        "reason": REASON_FAILED.format(error=error)}]
        return {"checks_run": [], "checks_skipped": skipped}
    return {"checks_run": [],
            "checks_skipped": [{"check": f"{scan.scanner} (all checks)",
                                "reason": REASON_NOT_FINISHED}]}


def combined_coverage(scans: Iterable[Scan]) -> Dict[str, List[Any]]:
    run: List[Any] = []
    skipped: List[Any] = []
    for scan in scans:
        part = scan_coverage(scan)
        run.extend(part["checks_run"])
        skipped.extend(part["checks_skipped"])
    return {"checks_run": run, "checks_skipped": skipped}


def _finding_items(scans: List[Scan]) -> List[Dict[str, Any]]:
    """Serialized findings of the succeeded scans, each with its scanner slug."""
    items = []
    for scan in _succeeded(scans):
        for item in serialize_scan(scan)["findings"]:
            items.append({**item, "scanner": scan.scanner})
    return items


def _target_value(scans: List[Scan]) -> str:
    return redact_text(str(scans[0].target.value or ""))


def _first_started(scans: List[Scan]):
    values = [s.started_at or s.created_at for s in scans if (s.started_at or s.created_at)]
    return min(values) if values else None


def _last_finished(scans: List[Scan]):
    values = [s.finished_at for s in scans if s.finished_at]
    return max(values) if values else None


def _uses_limited_data(scans: List[Scan]) -> bool:
    for scan in scans:
        for item in scan_coverage(scan)["checks_skipped"]:
            if isinstance(item, dict) and item.get("check") in LIMITED_DATA_CHECKS:
                return True
        metadata = scan.metadata if isinstance(scan.metadata, dict) else {}
        cve = metadata.get("cve_data")
        if isinstance(cve, dict) and cve.get("seed_data") is True:
            return True
    return False


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

def build_summary(scans: Iterable[Scan]) -> Dict[str, Any]:
    """Rule-based summary of the group, same keys as :func:`reports.summary.build_summary`.

    ``changes_since_last`` is always ``None``.
    """
    items = group(scans)
    findings = business.sort_findings(
        business.finding_context({"code": i["code"], "severity": i["severity"]})
        for i in _finding_items(items))
    light = business.traffic_light(f["severity"] for f in findings)
    counts = _counts(f["severity"] for f in findings)
    top_actions = business._todo(findings)[:3]
    status = business.LIGHTS[light]["headline"]
    headline = fill(f"headline.{light if counts['total'] else 'none'}", status=status)
    sentences = [fill("intro", target=_target_value(items),
                      date=business._date(_first_started(items)))]
    if counts["total"]:
        sentences.append(_plural("findings.some", counts["total"]))
        sentences.append(fill("first_action", title=top_actions[0]["title"]))
    else:
        sentences.append(fill("findings.none"))
    return {
        "audience": business.DEFAULT_AUDIENCE,
        "light": light,
        "headline": headline,
        "counts": counts,
        "top_actions": top_actions,
        "coverage_note": coverage_note(items),
        "changes_since_last": None,
        "text": " ".join(sentences),
    }


def coverage_note(scans: List[Scan]) -> str:
    coverage = combined_coverage(scans)
    run, skipped = coverage["checks_run"], coverage["checks_skipped"]
    if not run and not skipped:
        return fill("coverage.unknown")
    if skipped:
        note = fill("coverage.ran_and_skipped", run=_plural("checks", len(run)),
                    skipped=_plural("checks", len(skipped)))
    else:
        note = fill("coverage.ran", run=_plural("checks", len(run)))
    if _uses_limited_data(scans):
        note += " " + fill("coverage.limited_data")
    return note


# --------------------------------------------------------------------------- #
# Business report (same template as one scan)
# --------------------------------------------------------------------------- #

def build_business_context(scans: Iterable[Scan],
                           audience: str = business.DEFAULT_AUDIENCE) -> Dict[str, Any]:
    if audience not in business.AUDIENCES:
        raise ValueError(f"Unknown audience {audience!r}; expected one of {business.AUDIENCES}.")
    items = group(scans)
    # Only code, severity and location reach the business helpers; the
    # location is used only for the redacted "what we checked" line.
    findings = business.sort_findings(
        business.finding_context({"code": i["code"], "severity": i["severity"],
                                  "location": i.get("location")})
        for i in _finding_items(items))
    light = business.traffic_light(f["severity"] for f in findings)
    coverage = combined_coverage(items)
    summary = build_summary(items)
    return {
        "audience": audience,
        "target": _target_value(items),
        "check_date": business._date(_first_started(items)),
        "generated_at": technical._when(datetime.now(dt_timezone.utc)),
        "light": light,
        "light_info": business.LIGHTS[light],
        "green_caveat": business.GREEN_CAVEAT,
        "findings": findings,
        "todo": business._todo(findings),
        "send_technical": business.SEND_TECHNICAL,
        "checks_run_count": len(coverage["checks_run"]),
        "checks_skipped_count": len(coverage["checks_skipped"]),
        "skip_reasons": business.skip_reasons(coverage["checks_skipped"]),
        "coverage_reported": bool(coverage["checks_run"] or coverage["checks_skipped"]),
        "disclaimer": business.DISCLAIMER,
        "summary": {"text": summary["text"], "changes": None},
    }


def render_business_html(scans: Iterable[Scan]) -> str:
    template = _ENGINE.get_template(business.TEMPLATE_NAME)
    return template.render(Context(build_business_context(scans)))


# --------------------------------------------------------------------------- #
# Technical report
# --------------------------------------------------------------------------- #

def _scanner_name(slug: str) -> str:
    return registry.get(slug).name if registry.has(slug) else slug


def build_technical_context(scans: Iterable[Scan]) -> Dict[str, Any]:
    items = group(scans)
    rows = []
    for item in _finding_items(items):
        row = technical.finding_context(item)
        row["scanner"] = _scanner_name(item["scanner"])
        rows.append(row)
    rows.sort(key=lambda r: (technical.SEVERITY_ORDER.index(r["severity"]), r["scanner"],
                             r["code"]))
    counts = {severity: 0 for severity in technical.SEVERITY_ORDER}
    for row in rows:
        counts[row["severity"]] += 1
    checks_run: List[Dict[str, str]] = []
    checks_skipped: List[Dict[str, str]] = []
    scanner_rows = []
    for scan in items:
        part = scan_coverage(scan)
        name = _scanner_name(scan.scanner)
        checks_run.extend({"scanner": name, "check": redact_text(str(c))}
                          for c in part["checks_run"])
        checks_skipped.extend({"scanner": name, **technical.skipped_context(s)}
                              for s in part["checks_skipped"])
        scanner_rows.append({
            "slug": scan.scanner,
            "name": name,
            "status": STATUS_LABELS.get(scan.status, scan.status),
            "duration": technical._duration(scan.duration_seconds),
            "checks_run": len(part["checks_run"]),
            "checks_skipped": len(part["checks_skipped"]),
            "scan_id": str(scan.pk),
        })
    summary = build_summary(items)
    return {
        "target": {"value": _target_value(items), "kind": items[0].target.kind},
        "started_at": technical._when(_first_started(items)),
        "finished_at": technical._when(_last_finished(items)),
        "generated_at": technical._when(datetime.now(dt_timezone.utc)),
        "scanners": scanner_rows,
        "summary": [{"severity": s, "label": s.capitalize(), "count": counts[s]}
                    for s in technical.SEVERITY_ORDER],
        "total_findings": len(rows),
        "findings": rows,
        "checks_run": checks_run,
        "checks_skipped": checks_skipped,
        "coverage_reported": bool(checks_run or checks_skipped),
        "disclaimer": technical.DISCLAIMER,
        "overview": {"headline": summary["headline"], "text": summary["text"],
                     "coverage_note": summary["coverage_note"]},
    }


def render_technical_html(scans: Iterable[Scan]) -> str:
    template = _ENGINE.get_template(TECHNICAL_TEMPLATE)
    return template.render(Context(build_technical_context(scans)))
