"""Technical report (S2-06): English, for developers.

Sections: cover (target, scan date, scanner, duration), summary (counts per
severity), one block per finding (code, severity, title, location, evidence,
technical explanation, why it matters, fix, references), scope (checks run and
checks skipped with their reasons) and the "automated scan, not a penetration
test" notice.

All explanation texts come from ``explanations/findings.yaml`` keyed by the
finding code, never from AI. Evidence is shown as stored, which is already
redacted by the worker (S2-04); it is passed through ``scanners.redact`` once
more so that rows written before S2-04 cannot leak a secret into a report.
The target value is masked the same way wherever the report shows it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List

from django.template import Context, Engine

from apps.scans.api import serialize_scan
from explanations.loader import get_explanation
from scanners.redact import redact_text, redact_value
from scanners.registry import scanners

from . import severity as scale
from .evidence import evidence_line

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "reports/technical.html"

#: Most severe first, as in the findings list (the one scale: reports.severity).
SEVERITY_ORDER = scale.SEVERITY_ORDER

DISCLAIMER = (
    "This is an automated scan, not a penetration test. It reports only what "
    "the checks listed under Scope observed at the time of the scan. Checks "
    "that were skipped were not performed, and nothing in this report says "
    "that anything outside the checks that ran is secure."
)

# Own engine: the report does not depend on TEMPLATES in settings.py or on
# the app being in INSTALLED_APPS, and it always autoescapes.
_ENGINE = Engine(dirs=[str(TEMPLATE_DIR)], autoescape=True, debug=False)


def render_technical_html(scan) -> str:
    """The technical report of ``scan`` as one self-contained HTML document."""
    template = _ENGINE.get_template(TEMPLATE_NAME)
    return template.render(Context(build_context(scan)))


def not_applicable_rows(items) -> List[Dict[str, Any]]:
    """Findings the user marked "not applicable": one row per code, library title only.

    Never the user's note, a location or evidence.
    """
    rows: Dict[str, Dict[str, Any]] = {}
    for item in items:
        code = item.get("code") or ""
        severity = item.get("severity") if item.get("severity") in SEVERITY_ORDER else "info"
        row = rows.get(code)
        if row is None:
            rows[code] = {"code": code, "title": get_explanation(code)["title"],
                          "severity": severity, "count": 1}
            continue
        row["count"] += 1
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(row["severity"]):
            row["severity"] = severity
    for row in rows.values():
        row["severity_label"] = scale.level(row["severity"]).both
    return sorted(rows.values(), key=lambda r: (SEVERITY_ORDER.index(r["severity"]), r["code"]))


def build_context(scan) -> Dict[str, Any]:
    from apps.scans.feedback import codes_for_scan

    from .business import NOT_APPLICABLE_HEADING, split_not_applicable

    data = serialize_scan(scan)
    active, marked = split_not_applicable(data["findings"], codes_for_scan(scan))
    findings = [finding_context(item) for item in active]
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        if finding["severity"] in counts:
            counts[finding["severity"]] += 1
    coverage = data.get("coverage") or {}
    return {
        "scan_id": data["id"],
        # Masked copy: the target is shown in <title>, on the cover and (via
        # string-set) in the PDF footer, so a URL like
        # https://user:pw@host/ must not reach the report unmasked.
        "target": _target(data["target"]),
        "scanner": _scanner_info(data["scanner"]),
        "started_at": _when(scan.started_at or scan.created_at),
        "finished_at": _when(scan.finished_at),
        "duration": _duration(data["duration_seconds"]),
        "generated_at": _when(datetime.now(dt_timezone.utc)),
        "summary": summary_rows(counts),
        "severity_css": scale.severity_css(),
        "total_findings": len(findings),
        "findings": findings,
        "not_applicable": not_applicable_rows(marked),
        "not_applicable_heading": NOT_APPLICABLE_HEADING,
        "checks_run": [redact_text(str(check)) for check in coverage.get("checks_run") or []],
        "checks_skipped": [skipped_context(item) for item in coverage.get("checks_skipped") or []],
        "coverage_reported": bool(coverage.get("checks_run") or coverage.get("checks_skipped")),
        "skipped_counts": _skip_counts(coverage.get("checks_skipped") or []),
        "notes": scan_notes(scan),
        "disclaimer": DISCLAIMER,
        # S3-04 rule-based summary ("summary" above is the severity table).
        "overview": _summary(scan),
    }


#: Most notes one scan may add to the technical report, and their longest length.
MAX_NOTES = 10
MAX_NOTE_CHARS = 1000


def _skip_counts(checks_skipped) -> Dict[str, int]:
    """Known limits and checks that could not run (:func:`reports.business.skip_counts`)."""
    from .business import skip_counts  # business imports this module

    return skip_counts(checks_skipped)


def scan_notes(scan) -> List[str]:
    """Information notes of a scan (``metadata["notes"]``), redacted; technical report only.

    A scanner writes a note to explain how it checked something, for example
    that an alias (CNAME) was checked on its organisational domain. Notes
    are never findings and never reach the business report.
    """
    metadata = scan.metadata if isinstance(getattr(scan, "metadata", None), dict) else {}
    notes = metadata.get("notes")
    if not isinstance(notes, list):
        return []
    return [redact_text(note.strip())[:MAX_NOTE_CHARS]
            for note in notes[:MAX_NOTES] if isinstance(note, str) and note.strip()]


def summary_rows(counts: Dict[str, int]) -> List[Dict[str, Any]]:
    """The severity table: one row per level, with its technical and plain name."""
    return [{"severity": severity, "label": scale.level(severity).label,
             "plain": scale.level(severity).plain, "count": counts.get(severity, 0)}
            for severity in SEVERITY_ORDER]


def _summary(scan) -> Dict[str, Any]:
    """The S3-04 summary; changes show library codes and titles, never locations."""
    from .summary import build_summary, explanation_title

    summary = build_summary(scan)
    changes = summary["changes_since_last"]
    if changes is not None:
        def rows(items):
            return [{"code": i["code"] or "(unknown code)",
                     "title": explanation_title(i["code"]), "count": i["count"]}
                    for i in items]

        changes = {**changes, "new": rows(changes["new"]), "resolved": rows(changes["resolved"])}
    return {"headline": summary["headline"], "text": summary["text"],
            "coverage_note": summary["coverage_note"], "changes": changes}


def _target(target: Dict[str, Any]) -> Dict[str, Any]:
    masked = dict(target)
    for key in ("value", "name"):
        if masked.get(key) is not None:
            masked[key] = redact_text(str(masked[key]))
    return masked


def finding_context(item: Dict[str, Any]) -> Dict[str, Any]:
    """Template row for one finding of the technical report.

    ``item`` is one element of ``serialize_scan(scan)["findings"]``. Title,
    location, description and evidence are passed through ``scanners.redact``;
    the explanation texts come from ``explanations/findings.yaml``. Ownership
    is not checked here: the caller only passes findings of a scan the user
    may see.
    """
    explanation = get_explanation(item["code"])
    severity = item["severity"] if item["severity"] in SEVERITY_ORDER else "info"
    return {
        "code": item["code"] or "(no code)",
        "severity": severity,
        # Technical and plain name together, e.g. "Medium · Good to fix".
        "severity_label": scale.level(severity).both,
        "title": redact_text(item["title"] or explanation["title"]),
        "location": redact_text(item["location"] or ""),
        "description": redact_text(item["description"] or ""),
        "evidence": _evidence(redact_value(item["evidence"])),
        "technical": explanation["technical"],
        "why_it_matters": explanation["why_it_matters"],
        "fix": explanation["fix"],
        "references": [str(ref) for ref in explanation.get("references") or []],
        # Same one-sentence "what we checked" line as the business report.
        "checked": evidence_line(item),
    }


def _evidence(evidence: Any) -> List[Dict[str, str]]:
    """Evidence as ``[{"key", "value"}]`` rows; nested values as indented JSON."""
    if evidence in (None, "", {}, []):
        return []
    if not isinstance(evidence, dict):
        return [{"key": "value", "value": _text(evidence)}]
    return [{"key": str(key), "value": _text(value)} for key, value in evidence.items()]


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str)


def skipped_context(item: Any) -> Dict[str, str]:
    """``{"check", "reason"}`` row for one ``coverage["checks_skipped"]`` entry, redacted."""
    if isinstance(item, dict):
        check = item.get("check") or "(unnamed check)"
        reason = item.get("reason") or "No reason recorded."
    else:
        check, reason = item, "No reason recorded."
    return {"check": redact_text(str(check)), "reason": redact_text(str(reason))}


# Deprecated: use finding_context / skipped_context. Kept for open branches.
_finding = finding_context
_skipped = skipped_context


def _scanner_info(slug: str) -> Dict[str, Any]:
    if scanners.has(slug):
        cls = scanners.get(slug)
        return {"slug": slug, "name": cls.name, "is_active": bool(cls.is_active)}
    return {"slug": slug, "name": slug, "is_active": False}


def _when(value) -> str:
    if value is None:
        return "—"
    return value.astimezone(dt_timezone.utc).strftime("%d %B %Y, %H:%M UTC")


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(int(round(seconds)), 60)
    return f"{minutes} min {rest} s"
