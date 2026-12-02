"""W-08: website checks as one result (results list, result page, combined reports).

* Only the owner sees a check (404 for anyone else, also for staff: staff use
  the single-scan pages and the admin).
* The result page shows progress while the scans run and updates by itself
  (``live.js``); when they have finished it shows the plain result: traffic
  light, what to do first, and the findings in plain language. Technical
  details stay in the report for the web developer.
* Reports are the combined reports of :mod:`reports.combined`: HTML on
  request (with the strict report policy), PDF made in the worker and kept in
  :class:`~apps.web.models.CheckReportFile`.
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
from apps.scans import feedback
from apps.scans.models import FindingFeedback
from reports import REPORT_KINDS, ReportNotReady, render_combined_report

from . import checks as website_checks
from .models import CheckReportFile, Domain, WebsiteCheck
from .tasks import enqueue_check_pdf
from .views_reports import REPORT_CSP

REFRESH_SECONDS = 5
MAX_LISTED = 30


def _owned_check(request, check_id) -> WebsiteCheck:
    return get_object_or_404(WebsiteCheck, pk=check_id, user=request.user)


def _check_kind(kind: str) -> None:
    if kind not in REPORT_KINDS:
        raise Http404("Unknown report.")


def _filename(check: WebsiteCheck, kind: str, ext: str) -> str:
    host = re.sub(r"[^a-z0-9.-]+", "-", check.hostname.lower()).strip("-.")[:80] or "site"
    who = "for-you" if kind == "business" else "for-developer"
    return f"mercury-ward-{host}-{who}-{check.started_at:%Y%m%d}.{ext}"


def list_items(user, *, limit: int = MAX_LISTED, reportable_only: bool = False):
    """Checks of ``user``, newest first, each with its result (no findings)."""
    items = []
    for check in WebsiteCheck.objects.filter(user=user).order_by("-started_at")[:limit]:
        res = website_checks.result(check, with_findings=False)
        if reportable_only and not res.reportable:
            continue
        items.append({"check": check, "result": res,
                      "reports": website_checks.report_rows(check, res)})
    return items


def _any_live(items) -> bool:
    for item in items:
        if not item["result"].progress.finished:
            return True
        if any(r["pdf_status"] == CheckReportFile.Status.PENDING for r in item["reports"]):
            return True
    return False


@never_cache
@login_required
def check_list(request):
    items = list_items(request.user)
    return render(request, "web/checks.html", {
        "active": "results", "items": items, "max_listed": MAX_LISTED,
        "has_domains": Domain.objects.filter(user=request.user).exists(),
        "refresh_seconds": REFRESH_SECONDS if _any_live(items) else None,
    })


@never_cache
@login_required
def check_detail(request, check_id):
    check = _owned_check(request, check_id)
    res = website_checks.result(check)
    _add_own_notes(request.user, check, res.not_applicable)
    reports = website_checks.report_rows(check, res)
    pdf_pending = any(r["pdf_status"] == CheckReportFile.Status.PENDING for r in reports)
    has_domain_page = Domain.objects.filter(user=request.user, hostname=check.hostname).exists()
    return render(request, "web/check_detail.html", {
        "active": "results",
        "check": check,
        "result": res,
        "reports": reports,
        "domain_url": (reverse("web:domain-detail", args=[check.hostname])
                       if has_domain_page else ""),
        "refresh_seconds": (REFRESH_SECONDS if (not res.progress.finished or pdf_pending)
                            else None),
    })


def _add_own_notes(user, check: WebsiteCheck, rows) -> None:
    """Put the user's own note on each not-applicable row (only the owner sees this page)."""
    target = website_checks.check_target(check)
    if target is None or not rows:
        return
    notes = dict(FindingFeedback.objects.filter(user=user, target=target)
                 .exclude(note="").values_list("code", "note"))
    for row in rows:
        row["note"] = next((notes[c] for c in row["codes"] if c in notes), "")


def _feedback_scope(request, check_id):
    """``(check, target, codes)`` for a mark/undo POST, or 404.

    The form posts ``finding`` = the id of one finding of the row. Only the
    owner of the check may change marks, only for a finding of the check's
    own succeeded scans, and the check's scans must all be the user's and of
    one target. The mark covers every code of the check whose plain title is
    the same as that finding's (the row on the page).
    """
    check = _owned_check(request, check_id)
    target = website_checks.check_target(check)
    if target is None or check.scans.exclude(user=request.user).exists():
        raise Http404("This result cannot be changed.")
    try:
        finding_id = int(request.POST.get("finding", ""))
    except ValueError:
        raise Http404("Unknown finding.") from None
    codes = website_checks.row_codes(check, finding_id)
    if not codes:
        raise Http404("Unknown finding.")
    return check, target, codes


@require_POST
@login_required
def check_mark_not_applicable(request, check_id):
    """Mark a finding (all its codes in the row) as not applicable, with an optional note."""
    check, target, codes = _feedback_scope(request, check_id)
    back = reverse("web:check-detail", args=[check.id]) + "#not-applicable"
    try:
        note = feedback.clean_note(request.POST.get("note", ""))
    except ValueError:
        messages.error(request, f"The note can be at most {feedback.FEEDBACK_NOTE_MAX_CHARS} "
                                "characters.")
        return redirect(reverse("web:check-detail", args=[check.id]))
    for code in codes:
        feedback.mark(request.user, target, code, note)
    messages.success(request, "Marked as not applicable. It no longer counts in the overall "
                              "status. You can undo this below.")
    return redirect(back)


@require_POST
@login_required
def check_unmark_not_applicable(request, check_id):
    """Undo the mark: the finding counts again."""
    check, target, codes = _feedback_scope(request, check_id)
    for code in codes:
        feedback.unmark(request.user, target, code)
    messages.success(request, "The finding counts again.")
    return redirect(reverse("web:check-detail", args=[check.id]))


@never_cache
@login_required
def check_report_html(request, check_id, kind):
    _check_kind(kind)
    check = _owned_check(request, check_id)
    res = website_checks.result(check, with_findings=False)
    if not res.reportable:
        raise Http404("This report is not available yet.")
    try:
        content = render_combined_report(res.scans, kind, "html")
    except (ReportNotReady, ValueError):
        raise Http404("This report is not available.") from None
    response = HttpResponse(content, content_type="text/html; charset=utf-8")
    response["Content-Security-Policy"] = REPORT_CSP
    response["Content-Disposition"] = f'inline; filename="{_filename(check, kind, "html")}"'
    return response


@require_POST
@login_required
def check_pdf_prepare(request, check_id, kind):
    _check_kind(kind)
    check = _owned_check(request, check_id)
    back = request.POST.get("back") or ""
    if back not in ("results", "reports"):
        back = "result"
    back_url = {"results": reverse("web:checks"), "reports": reverse("web:reports"),
                "result": reverse("web:check-detail", args=[check.id])}[back]
    res = website_checks.result(check, with_findings=False)
    if not res.reportable:
        messages.error(request, "This report is not available yet.")
        return redirect(back_url)
    row = CheckReportFile.objects.filter(website_check=check, kind=kind).first()
    if row is not None and row.status in (CheckReportFile.Status.PENDING,
                                          CheckReportFile.Status.READY):
        return redirect(back_url)
    if not ratelimit.hit("pdf", request.user.pk, limit=20, window=3600):
        messages.error(request, "Too many PDFs requested. Please try again later.")
        return redirect(back_url)
    if row is None:
        try:
            row = CheckReportFile.objects.create(website_check=check, kind=kind)
        except IntegrityError:  # a second click won the race
            return redirect(back_url)
    else:  # failed before: try again
        CheckReportFile.objects.filter(pk=row.pk).update(
            status=CheckReportFile.Status.PENDING, requested_at=timezone.now(),
            finished_at=None)
    enqueue_check_pdf(row)
    return redirect(back_url)


@never_cache
@login_required
def check_pdf_download(request, check_id, kind):
    _check_kind(kind)
    check = _owned_check(request, check_id)
    row = CheckReportFile.objects.filter(website_check=check, kind=kind,
                                         status=CheckReportFile.Status.READY).first()
    if row is None or not row.content:
        raise Http404("This PDF is not ready.")
    response = HttpResponse(bytes(row.content), content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{_filename(check, kind, "pdf")}"'
    return response
