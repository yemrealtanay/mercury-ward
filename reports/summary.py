"""Rule-based report summary (S3-04). No AI.

``build_summary(scan, audience="general")`` returns a short, deterministic
summary of one scan for the reports, the CLI JSON and (later) e-mail and the
web UI::

    {
      "light": "red" | "amber" | "green",
      "headline": str,                # one sentence, matches the traffic light
      "counts": {"critical": n, "high": n, "medium": n, "low": n, "info": n, "total": n},
      "top_actions": [{"title", "what_to_do", "severity", "priority_label",
                       "who_fixes"}],  # max 3; label from reports.severity
      "coverage_note": str,
      "changes_since_last": None | {
          "previous_scan_date": str,
          "new": [{"code", "title", "count"}],
          "resolved": [{"code", "title", "count"}],
          "unchanged_count": int,
      },
      "text": str,                    # 2-4 plain sentences
    }

Why there is no AI (RoE): findings of Iceberg and of customers may not be sent
to any AI tool or outside service. The summary is therefore built from fixed
rules and the sentence templates in ``explanations/summary.yaml``: the same
scan always gives the same text, nothing leaves the process, no model is
called and no dependency was added.

Rules this module keeps:

* **Templates are filled only with safe fields** (:data:`TEMPLATE_FIELDS`):
  counts, dates, the masked target and texts from ``summary.yaml`` and
  ``findings.yaml``. Scanner text (titles, descriptions, locations, evidence)
  never goes into a sentence or into the returned dict.
* **Locations are compared, never shown.** "What changed" matches findings by
  ``(code, location)`` but only codes, library titles and counts are returned.
* **Only the same user's scans are compared**: same user, same target (the
  ``Target`` row, whose value is normalised and unique), same scanner, an
  earlier *succeeded* scan. A scan without a user is never compared.
* **Codes** are returned only if they are in the explanation library, so a
  stray code string from the database cannot reach a report through here.
* **Findings the scan's user marked "not applicable"** for this target
  (:mod:`apps.scans.feedback`) are left out of the light, the counts, the
  top actions and the changes.
"""

from __future__ import annotations

import string
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from apps.scans.models import Scan
from explanations.loader import get_explanation, has_explanation
from scanners.redact import redact_text

from .business import (
    AUDIENCES,
    DEFAULT_AUDIENCE,
    LIGHTS,
    _date,
    finding_context as _business_finding,
    skip_counts,
    _todo,
    sort_findings,
    traffic_light,
)
from .technical import SEVERITY_ORDER

YAML_PATH = Path(__file__).resolve().parent.parent / "explanations" / "summary.yaml"

#: At most this many items in ``top_actions``.
MAX_TOP_ACTIONS = 3

#: Every template in summary.yaml and the exact fields it must use. A
#: template may use no other field, and it must use all of these.
TEMPLATE_FIELDS: Dict[str, frozenset] = {
    "headline.red": frozenset({"status"}),
    "headline.amber": frozenset({"status"}),
    "headline.green": frozenset({"status"}),
    "headline.none": frozenset({"status"}),
    "intro": frozenset({"target", "date"}),
    "findings.none": frozenset(),
    "findings.some.one": frozenset({"count"}),
    "findings.some.other": frozenset({"count"}),
    "first_action": frozenset({"title"}),
    "changes.unchanged": frozenset({"date"}),
    "changes.new_only": frozenset({"date", "new"}),
    "changes.resolved_only": frozenset({"date", "resolved"}),
    "changes.new_and_resolved": frozenset({"date", "new", "resolved"}),
    "items.one": frozenset({"count"}),
    "items.other": frozenset({"count"}),
    "checks.one": frozenset({"count"}),
    "checks.other": frozenset({"count"}),
    "coverage.unknown": frozenset(),
    "coverage.ran": frozenset({"run"}),
    "coverage.outside.one": frozenset({"count"}),
    "coverage.outside.other": frozenset({"count"}),
    "coverage.could_not_run.one": frozenset({"count"}),
    "coverage.could_not_run.other": frozenset({"count"}),
    "coverage.limited_data": frozenset(),
}

#: Skipped checks that mean "this scanner worked with incomplete data"
#: (S3-03: only the seed set of known-vulnerability data is installed).
LIMITED_DATA_CHECKS = frozenset({"known-vulnerabilities:complete-data"})


class SummaryTemplateError(ValueError):
    """summary.yaml is missing a template or a template uses the wrong fields."""


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #

@lru_cache(maxsize=1)
def templates() -> Dict[str, str]:
    """``dotted.key -> template`` from summary.yaml, read once and checked.

    A missing template, an unknown extra one, or a template whose fields differ
    from :data:`TEMPLATE_FIELDS` raises: that is a packaging bug and must fail
    loudly (and in the tests).
    """
    with YAML_PATH.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    flat = _flatten(data)
    missing = sorted(set(TEMPLATE_FIELDS) - set(flat))
    extra = sorted(set(flat) - set(TEMPLATE_FIELDS))
    if missing or extra:
        raise SummaryTemplateError(f"summary.yaml: missing {missing}, unexpected {extra}")
    for key, text in flat.items():
        fields = template_fields(text)
        if fields != TEMPLATE_FIELDS[key]:
            raise SummaryTemplateError(
                f"summary.yaml: {key} uses {sorted(fields)}, "
                f"expected {sorted(TEMPLATE_FIELDS[key])}"
            )
    return flat


def clear_cache() -> None:
    """Drop the cached YAML (tests only)."""
    templates.cache_clear()


def template_fields(text: str) -> frozenset:
    """The ``{field}`` names in ``text``. Only plain names are allowed: no
    attribute or index access, conversion or format spec."""
    names = set()
    for _, name, spec, conversion in string.Formatter().parse(text):
        if name is None:
            continue
        if not name.isidentifier() or spec or conversion:
            raise SummaryTemplateError(f"summary.yaml: bad placeholder {{{name}}} in {text!r}")
        names.add(name)
    return frozenset(names)


def fill(key: str, **values: Any) -> str:
    """Template ``key`` filled with exactly its declared fields."""
    expected = TEMPLATE_FIELDS[key]
    if set(values) != expected:
        raise SummaryTemplateError(f"{key} needs {sorted(expected)}, got {sorted(values)}")
    return templates()[key].format_map({name: str(value) for name, value in values.items()})


def _flatten(data: Any, prefix: str = "") -> Dict[str, str]:
    if not isinstance(data, dict):
        raise SummaryTemplateError("summary.yaml must contain mappings of templates")
    flat: Dict[str, str] = {}
    for key, value in data.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, dotted + "."))
        elif isinstance(value, str):
            flat[dotted] = " ".join(value.split())
        else:
            raise SummaryTemplateError(f"summary.yaml: {dotted} must be a string")
    return flat


def _plural(key: str, count: int) -> str:
    return fill(f"{key}.{'one' if count == 1 else 'other'}", count=count)


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

def build_summary(scan, audience: str = DEFAULT_AUDIENCE) -> Dict[str, Any]:
    """The rule-based summary of ``scan`` (see the module docstring)."""
    if audience not in AUDIENCES:
        raise ValueError(f"Unknown audience {audience!r}; expected one of {AUDIENCES}.")
    from apps.scans.feedback import codes_for_scan

    not_applicable = codes_for_scan(scan)
    findings = [f for f in scan.findings.all() if f.code not in not_applicable]
    business = sort_findings(_business_finding(_row(f)) for f in findings)
    light = traffic_light(f["severity"] for f in business)
    counts = _counts(f["severity"] for f in business)
    top_actions = _todo(business)[:MAX_TOP_ACTIONS]
    changes = changes_since_last(scan)

    status = LIGHTS[light]["headline"]
    headline = fill(f"headline.{light if counts['total'] else 'none'}", status=status)

    sentences = [fill("intro", target=redact_text(str(scan.target.value or "")),
                      date=_date(scan.started_at or scan.created_at))]
    if counts["total"]:
        sentences.append(_plural("findings.some", counts["total"]))
        sentences.append(fill("first_action", title=top_actions[0]["title"]))
    else:
        sentences.append(fill("findings.none"))
    if changes is not None:
        sentences.append(_changes_sentence(changes))

    return {
        "audience": audience,
        "light": light,
        "headline": headline,
        "counts": counts,
        "top_actions": top_actions,
        "coverage_note": coverage_note(scan),
        "changes_since_last": changes,
        "text": " ".join(sentences),
    }


def coverage_sentences(run: List[Any], skipped: List[Any]) -> str:
    """How many checks ran, are known limits and could not run (technical report).

    Skipped checks are split as in the business report
    (:func:`reports.business.skip_kind`): a known limit of the check is
    "outside what this check covers", a check that really could not run
    (no answer, time-out, error) is counted on its own.
    """
    if not run and not skipped:
        return fill("coverage.unknown")
    kinds = skip_counts(skipped)
    sentences = [fill("coverage.ran", run=_plural("checks", len(run)))]
    if kinds["limit"]:
        sentences.append(_plural("coverage.outside", kinds["limit"]))
    if kinds["failed"]:
        sentences.append(_plural("coverage.could_not_run", kinds["failed"]))
    return " ".join(sentences)


def coverage_note(scan) -> str:
    coverage = scan.coverage if isinstance(scan.coverage, dict) else {}
    run = list(coverage.get("checks_run") or [])
    skipped = list(coverage.get("checks_skipped") or [])
    if not run and not skipped:
        return fill("coverage.unknown")
    note = coverage_sentences(run, skipped)
    if _uses_limited_data(scan, skipped):
        note += " " + fill("coverage.limited_data")
    return note


def previous_scan(scan) -> Optional[Scan]:
    """The latest earlier succeeded scan of the same user, target and scanner."""
    if scan.user_id is None:
        return None  # anonymous scans may belong to anyone: never compare
    return (
        Scan.objects
        .filter(user_id=scan.user_id, target_id=scan.target_id, scanner=scan.scanner,
                status=Scan.Status.SUCCEEDED, created_at__lt=scan.created_at)
        .exclude(pk=scan.pk)
        .order_by("-created_at", "-pk")
        .first()
    )


def changes_since_last(scan) -> Optional[Dict[str, Any]]:
    previous = previous_scan(scan)
    if previous is None:
        return None
    from apps.scans.feedback import codes_for_scan

    # Marked "not applicable" codes are left out on both sides.
    not_applicable = codes_for_scan(scan)
    current_keys = _keys(f for f in scan.findings.all() if f.code not in not_applicable)
    previous_keys = _keys(f for f in previous.findings.all() if f.code not in not_applicable)
    return {
        "previous_scan_date": _date(previous.started_at or previous.created_at),
        "new": _items(current_keys, set(current_keys) - set(previous_keys)),
        "resolved": _items(previous_keys, set(previous_keys) - set(current_keys)),
        "unchanged_count": len(set(current_keys) & set(previous_keys)),
    }


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _row(finding) -> Dict[str, Any]:
    """The two fields the business helpers read; nothing else is passed on."""
    return {"code": finding.code, "severity": finding.severity}


def _counts(severities: Iterable[str]) -> Dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for severity in severities:
        counts[severity] += 1
    counts["total"] = sum(counts.values())
    return counts


Key = Tuple[str, str]


def _keys(findings) -> Dict[Key, str]:
    """``(code, location) -> most severe severity`` for one scan's findings."""
    keys: Dict[Key, str] = {}
    for f in findings:
        key = (f.code or "", f.location or "")
        severity = f.severity if f.severity in SEVERITY_ORDER else "info"
        if key not in keys or SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(keys[key]):
            keys[key] = severity
    return keys


def _items(severities: Dict[Key, str], keys: Iterable[Key]) -> List[Dict[str, Any]]:
    """One item per code (locations dropped), most urgent first."""
    grouped: Dict[str, Dict[str, Any]] = {}
    for code, location in keys:
        severity = severities[(code, location)]
        item = grouped.get(code)
        if item is None:
            business = _business_finding({"code": code, "severity": severity})
            grouped[code] = {
                "code": code if has_explanation(code) else None,
                "title": business["title"],
                "count": 1,
                "_severity": severity,
            }
            continue
        item["count"] += 1
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(item["_severity"]):
            item["_severity"] = severity
    ordered = sorted(
        grouped.values(),
        key=lambda i: (SEVERITY_ORDER.index(i["_severity"]), i["title"], i["code"] or ""),
    )
    return [{"code": i["code"], "title": i["title"], "count": i["count"]} for i in ordered]


def _changes_sentence(changes: Dict[str, Any]) -> str:
    date = changes["previous_scan_date"]
    new = sum(item["count"] for item in changes["new"])
    resolved = sum(item["count"] for item in changes["resolved"])
    if new and resolved:
        return fill("changes.new_and_resolved", date=date, new=_plural("items", new),
                    resolved=_plural("items", resolved))
    if new:
        return fill("changes.new_only", date=date, new=_plural("items", new))
    if resolved:
        return fill("changes.resolved_only", date=date, resolved=_plural("items", resolved))
    return fill("changes.unchanged", date=date)


def _uses_limited_data(scan, skipped: List[Any]) -> bool:
    for item in skipped:
        if isinstance(item, dict) and item.get("check") in LIMITED_DATA_CHECKS:
            return True
    metadata = scan.metadata if isinstance(scan.metadata, dict) else {}
    cve_data = metadata.get("cve_data")
    return isinstance(cve_data, dict) and cve_data.get("seed_data") is True


def explanation_title(code: Optional[str]) -> str:
    """Technical library title for a code returned by the summary."""
    return str(get_explanation(code or "")["title"])
