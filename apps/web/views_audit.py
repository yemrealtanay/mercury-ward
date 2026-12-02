"""W-05: the audit log page.

Shows the logged-in user's own audit entries, newest first: every scan they
requested (accepted or refused), its start and result, and their ownership
verification steps. An entry is the user's when its scan belongs to them, or
when they were the operator (web login name, ``cli:<name>`` for the
command line, ``monitor:<name>`` for scheduled monitoring, W-06,
``auto:<name>`` for automatic verification checks, W-07). Entries outlive the scan results: after a scan is deleted
(``SCAN_RETENTION_DAYS``) its entries stay, with target, check and outcome.

Staff see everything in the admin; this page is per user only, also for
staff. With ``SCAN_API_REQUIRE_AUTH=False`` (local development only) an
anonymous API caller can choose the operator name of its refused requests;
that switch is never off in production.
"""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import render

from apps.scans.models import AuditLog
from scanners.registry import scanners

PAGE_SIZE = 50
MAX_DETAIL_CHARS = 300

#: Events that went wrong, shown with a red chip.
PROBLEM_EVENTS = {
    AuditLog.Event.SCAN_REJECTED,
    AuditLog.Event.SCAN_FAILED,
    AuditLog.Event.DOMAIN_VERIFICATION_FAILED,
    AuditLog.Event.DOMAIN_VERIFICATION_REVOKED,
}
GOOD_EVENTS = {AuditLog.Event.SCAN_SUCCEEDED, AuditLog.Event.DOMAIN_VERIFIED}


def entries_for(user):
    name = user.get_username()
    return (AuditLog.objects
            .filter(Q(scan__user=user)
                    | Q(operator__in=[name, f"cli:{name}", f"monitor:{name}", f"auto:{name}"]))
            .select_related("scan")
            .order_by("-created_at", "-id"))


@login_required
def audit(request):
    paginator = Paginator(entries_for(request.user), PAGE_SIZE)
    page = paginator.get_page(request.GET.get("page"))
    names = {cls.slug: cls.name for cls in scanners.all()}
    rows = []
    for entry in page.object_list:
        detail = entry.detail or ""
        if len(detail) > MAX_DETAIL_CHARS:
            detail = detail[:MAX_DETAIL_CHARS - 1] + "…"
        if entry.event in PROBLEM_EVENTS:
            tone = "failed"
        elif entry.event in GOOD_EVENTS:
            tone = "succeeded"
        else:
            tone = "queued"
        owned = entry.scan is not None and entry.scan.user_id == request.user.pk
        rows.append({
            "entry": entry,
            "label": entry.get_event_display(),
            "tone": tone,
            "check": names.get(entry.scanner, entry.scanner),
            "detail": detail,
            "scan": entry.scan if owned else None,
            "via": ("command line" if entry.operator.startswith("cli:")
                    else "scheduled" if entry.operator.startswith("monitor:")
                    else "automatic" if entry.operator.startswith("auto:") else ""),
        })
    return render(request, "web/audit.html", {
        "active": "audit", "page": page, "rows": rows,
        "retention_days": int(getattr(settings, "SCAN_RETENTION_DAYS", 90)),
    })
