"""W-04: report page and downloads, through ``reports.available_reports`` /
``reports.render_report`` (the contract of the parallel work plan).

* Only the scan's owner gets a report (404 for anyone else); ``reports``
  itself does not check ownership.
* HTML reports are rendered on request and served with their own strict
  policy: the report is one self-contained file with an inline ``<style>``
  and no script, so it gets ``style-src 'unsafe-inline'`` and nothing else
  (``default-src 'none'``, ``sandbox``, no framing). The site-wide CSP stays
  as it is for every other page.
* PDFs can take many seconds, so they are made in the worker
  (:mod:`apps.web.tasks`) and kept in :class:`ReportFile`; the page shows
  "Preparing" and refreshes until the file is ready.
* A kind that ``available_reports`` does not offer yet shows "Coming soon".
"""

from __future__ import annotations

import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.core import ratelimit
from apps.scans.models import Scan
from reports import REPORT_KINDS, ReportNotReady, available_reports, render_report
from scanners.registry import scanners

from .models import ReportFile
from .tasks import enqueue_report_pdf

REPORT_CSP = "; ".join([
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    "img-src data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "sandbox",
])
KIND_LABELS = {
    "technical": ("Technical report", "For your web developer: every finding with evidence and fixes."),
    "business": ("Business report", "For owners and managers: plain language and what to do first."),
}
MAX_LISTED = 30
REFRESH_SECONDS = 5


def _owned_scan(request, scan_id) -> Scan:
    return get_object_or_404(Scan.objects.select_related("target"), pk=scan_id,
                             user=request.user)


def _check_kind(kind: str) -> None:
    if kind not in REPORT_KINDS:
        raise Http404("Unknown report.")


def _filename(scan: Scan, kind: str, ext: str) -> str:
    host = re.sub(r"[^a-z0-9.-]+", "-", str(scan.target.value).lower()).strip("-.")[:80] or "site"
    day = (scan.started_at or scan.created_at).strftime("%Y%m%d")
    return f"mercuryward-{host}-{kind}-{day}.{ext}"


def report_rows(scan: Scan, files):
    """One row per report kind: HTML/PDF availability and PDF state."""
    offered = set(available_reports(scan))
    rows = []
    for kind in REPORT_KINDS:
        label, blurb = KIND_LABELS.get(kind, (kind.capitalize() + " report", ""))
        pdf = files.get((scan.pk, kind))
        rows.append({
            "kind": kind, "label": label, "blurb": blurb,
            "html": (kind, "html") in offered,
            "pdf": (kind, "pdf") in offered,
            "pdf_status": pdf.status if pdf else "",
        })
    return rows


@never_cache
@login_required
def report_list(request):
    scans = list(Scan.objects.filter(user=request.user, status=Scan.Status.SUCCEEDED)
                 .select_related("target").order_by("-created_at")[:MAX_LISTED])
    files = {(f.scan_id, f.kind): f for f in ReportFile.objects.filter(
        scan__in=scans, fmt="pdf").only("scan_id", "kind", "status")}
    names = {cls.slug: cls.name for cls in scanners.all()}
    items = [{"scan": s, "name": names.get(s.scanner, s.scanner), "rows": report_rows(s, files)}
             for s in scans]
    preparing = any(r["pdf_status"] == ReportFile.Status.PENDING
                    for item in items for r in item["rows"])
    return render(request, "web/reports.html", {
        "active": "reports", "items": items, "max_listed": MAX_LISTED,
        "refresh_seconds": REFRESH_SECONDS if preparing else None,
    })


@never_cache
@login_required
def report_html(request, scan_id, kind):
    _check_kind(kind)
    scan = _owned_scan(request, scan_id)
    try:
        content = render_report(scan, kind, "html")
    except ReportNotReady:
        raise Http404("This report is not available.") from None
    response = HttpResponse(content, content_type="text/html; charset=utf-8")
    response["Content-Security-Policy"] = REPORT_CSP
    response["Content-Disposition"] = f'inline; filename="{_filename(scan, kind, "html")}"'
    return response


@require_POST
@login_required
def report_pdf_prepare(request, scan_id, kind):
    _check_kind(kind)
    scan = _owned_scan(request, scan_id)
    back = reverse("web:reports") + f"#scan-{scan.pk}"
    if (kind, "pdf") not in set(available_reports(scan)):
        messages.error(request, "This report is not available yet.")
        return redirect(back)
    row = ReportFile.objects.filter(scan=scan, kind=kind, fmt="pdf").first()
    if row is not None and row.status in (ReportFile.Status.PENDING, ReportFile.Status.READY):
        return redirect(back)
    if not ratelimit.hit("pdf", request.user.pk, limit=20, window=3600):
        messages.error(request, "Too many PDFs requested. Please try again later.")
        return redirect(back)
    if row is None:
        try:
            row = ReportFile.objects.create(scan=scan, kind=kind, fmt="pdf")
        except IntegrityError:  # a second click won the race
            return redirect(back)
    else:  # failed before: try again
        ReportFile.objects.filter(pk=row.pk).update(status=ReportFile.Status.PENDING,
                                                    requested_at=timezone.now(),
                                                    finished_at=None)
    enqueue_report_pdf(row)
    messages.info(request, "Preparing your PDF. This page updates by itself when it is ready.")
    return redirect(back)


@never_cache
@login_required
def report_pdf_download(request, scan_id, kind):
    _check_kind(kind)
    scan = _owned_scan(request, scan_id)
    row = ReportFile.objects.filter(scan=scan, kind=kind, fmt="pdf",
                                    status=ReportFile.Status.READY).first()
    if row is None or not row.content:
        raise Http404("This PDF is not ready.")
    response = HttpResponse(bytes(row.content), content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{_filename(scan, kind, "pdf")}"'
    return response
