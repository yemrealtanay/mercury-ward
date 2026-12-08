"""Scan reports (contract fixed in the parallel work plan, section 3).

Public interface used by the web UI (download page) and the CLI::

    REPORT_KINDS = ("technical", "business")
    REPORT_FORMATS = ("html", "pdf")
    render_report(scan, kind, fmt) -> bytes      # raises ReportNotReady
    available_reports(scan) -> list[tuple[str, str]]
    report_summary(scan) -> dict                 # S3-04, raises ReportNotReady

Row helpers for the web UI (W-03/W-04), one finding or skipped check at a
time; ``item`` is one element of ``serialize_scan(scan)["findings"]`` (or of
``coverage["checks_skipped"]``)::

    reports.business.finding_context(item) -> dict   # masked; library texts only
    reports.technical.finding_context(item) -> dict  # redacted title/location/evidence
    reports.technical.skipped_context(item) -> dict  # {"check", "reason"}, redacted

The business row has no evidence, location or description. The old names
``_finding`` / ``_skipped`` are deprecated aliases.

Combined reports (public check): one report for a group of scans of the same
target, see :mod:`reports.combined`. The single-scan functions above are
unchanged::

    render_combined_report(scans, kind, fmt, free_check=None) -> bytes
                                                        # ValueError, ReportNotReady
    combined_summary(scans, free_check=None) -> dict    # same keys as report_summary

``report_summary`` is the rule-based summary (no AI) described in
:mod:`reports.summary`: headline, counts, top actions, coverage note, what
changed since the same user's previous scan, and a short plain text.

Ownership is NOT checked here: callers (UI, CLI) only call these functions for
the scan's owner or a staff user.

Report generation never makes a network request: the HTML is one
self-contained file (embedded CSS, no external resources) and the PDF renderer
refuses every URL fetch.
"""

from __future__ import annotations

from typing import List, Tuple

REPORT_KINDS = ("technical", "business")
REPORT_FORMATS = ("html", "pdf")

#: Kinds that can be rendered today ("business" since S3-01).
_READY_KINDS = ("technical", "business")


class ReportNotReady(Exception):
    """The requested report cannot be produced (yet) for this scan."""


def available_reports(scan) -> List[Tuple[str, str]]:
    """``(kind, fmt)`` pairs that :func:`render_report` can produce for ``scan``.

    Empty while the scan has not finished successfully.
    """
    if not _scan_is_reportable(scan):
        return []
    return [(kind, fmt) for kind in _READY_KINDS for fmt in REPORT_FORMATS]


def render_report(scan, kind: str, fmt: str) -> bytes:
    """Render the ``kind`` report of ``scan`` as ``fmt`` (``html`` or ``pdf``).

    Raises ``ValueError`` for an unknown kind or format and
    :class:`ReportNotReady` when the report cannot be produced yet (a kind
    that is not implemented, or a scan that has not succeeded).
    """
    if kind not in REPORT_KINDS:
        raise ValueError(f"Unknown report kind {kind!r}; expected one of {REPORT_KINDS}.")
    if fmt not in REPORT_FORMATS:
        raise ValueError(f"Unknown report format {fmt!r}; expected one of {REPORT_FORMATS}.")
    if kind not in _READY_KINDS:
        raise ReportNotReady(f"The {kind} report is not available yet.")
    if not _scan_is_reportable(scan):
        raise ReportNotReady(
            f"Scan {scan.pk} has status {scan.status!r}; only a succeeded scan has a report."
        )

    if kind == "business":
        from .business import render_business_html

        html = render_business_html(scan)
    else:
        from .technical import render_technical_html

        html = render_technical_html(scan)
    if fmt == "html":
        return html.encode("utf-8")
    from .pdf import html_to_pdf

    return html_to_pdf(html)


def report_summary(scan) -> dict:
    """The rule-based summary of ``scan`` (see :func:`reports.summary.build_summary`).

    Raises :class:`ReportNotReady` while the scan has not finished
    successfully (queued, running or failed).
    """
    if not _scan_is_reportable(scan):
        raise ReportNotReady(
            f"Scan {scan.pk} has status {scan.status!r}; only a succeeded scan has a summary."
        )
    from .summary import build_summary

    return build_summary(scan)


def render_combined_report(scans, kind: str, fmt: str, free_check=None) -> bytes:
    """One ``kind`` report (``html`` or ``pdf``) for a group of scans of one target.

    ``free_check`` is the scope text of a free public check
    (:func:`apps.public.scope.free_check_context`), ``None`` for every other check.

    Raises ``ValueError`` for an unknown kind or format, no scans or scans of
    different targets, and :class:`ReportNotReady` when no scan succeeded.
    """
    if kind not in REPORT_KINDS:
        raise ValueError(f"Unknown report kind {kind!r}; expected one of {REPORT_KINDS}.")
    if fmt not in REPORT_FORMATS:
        raise ValueError(f"Unknown report format {fmt!r}; expected one of {REPORT_FORMATS}.")
    from . import combined

    scans = list(scans)
    if kind == "business":
        html = combined.render_business_html(scans, free_check=free_check)
    else:
        html = combined.render_technical_html(scans, free_check=free_check)
    if fmt == "html":
        return html.encode("utf-8")
    from .pdf import html_to_pdf

    return html_to_pdf(html)


def combined_summary(scans, free_check=None) -> dict:
    """Rule-based summary of a group of scans (see :func:`reports.combined.build_summary`)."""
    from .combined import build_summary

    return build_summary(scans, free_check)


def _scan_is_reportable(scan) -> bool:
    from apps.scans.models import Scan

    return scan.status == Scan.Status.SUCCEEDED
