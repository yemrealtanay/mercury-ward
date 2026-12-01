"""W-03: starting checks and the scan pages.

* Every check of the registry that takes a domain is listed on the website's
  page. Active checks show why they cannot run (ownership not verified, or
  active checks switched off on this server); the policy gate still decides
  on every start, with a fresh TXT check for active ones.
* The scan page groups findings by severity and shows, for each, the plain
  explanation (owners) and the technical one (developers), both from the
  explanation library through the report code, so the page and the reports
  never disagree.
* Nothing is shown as clean unless it was checked: the page says how many
  checks ran, lists the skipped ones with their reasons, and never says "no
  issues" for a scan that ran no checks or did not finish.
"""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.core import ratelimit
from apps.core.clientip import client_ip
from apps.scans.api import serialize_scan
from apps.scans.models import DomainVerification, Scan, Target
from apps.scans.policy import BROWSER_SCANS_OFF_REASON, scanner_available
from reports import ReportNotReady, report_summary
from reports import business as business_report
from reports import technical as technical_report
from scanners.redact import redact_text
from scanners.registry import scanners

from . import domains as dom
from .models import Domain

SEVERITY_ORDER = technical_report.SEVERITY_ORDER
SEVERITY_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
                   "info": "Information"}
REFRESH_SECONDS = 5
MAX_LISTED_SCANS = 50

DISCLAIMER = (
    "This is an automated check, not a penetration test. It reports only what the checks "
    "listed under \"What was checked\" saw at the time. Checks that could not run were not "
    "performed, and nothing here says that anything outside the checks that ran is secure."
)

REASON_ACTIVE_OFF = "Deeper checks are switched off on this server."
REASON_NOT_VERIFIED = "Needs verified ownership of {host}."
REASON_NO_BROWSER = BROWSER_SCANS_OFF_REASON


def scanner_options(user, hostname: str):
    """Every domain check, with whether it can be started now and why not.

    This is only for display; :func:`apps.web.domains.start_scan` (the policy
    gate) decides on every start.
    """
    verified = DomainVerification.objects.filter(
        user=user, hostname=hostname, verified_at__isnull=False).exists()
    active_on = bool(getattr(settings, "ACTIVE_SCANS_ENABLED", False))
    options = []
    for cls in sorted(scanners.all(), key=lambda c: (bool(c.is_active), c.name)):
        if "domain" not in getattr(cls, "target_kinds", ()):
            continue
        reason = ""
        if not scanner_available(cls):
            reason = REASON_NO_BROWSER
        elif cls.is_active and not active_on:
            reason = REASON_ACTIVE_OFF
        elif cls.is_active and not verified:
            reason = REASON_NOT_VERIFIED.format(host=hostname)
        options.append({"slug": cls.slug, "name": cls.name, "is_active": bool(cls.is_active),
                        "available": not reason, "reason": reason})
    return options


@require_POST
@login_required
def start(request, hostname, slug):
    domain = get_object_or_404(Domain, user=request.user, hostname=hostname)
    back = reverse("web:domain-detail", args=[domain.hostname]) + "#checks"
    if not (ratelimit.hit("start", request.user.pk, domain.hostname, slug, limit=1, window=300)
            and ratelimit.hit("start-user", request.user.pk, limit=30, window=3600)):
        messages.error(request, "This check was started recently. Please wait a few minutes.")
        return redirect(back)
    if slug in dom._busy_scanners(request.user, domain.hostname):
        messages.info(request, "This check is already running for this website.")
        return redirect(back)
    refused = ratelimit.allow_scans(user_id=request.user.pk, hostname=domain.hostname,
                                    ip=client_ip(request))
    if refused:
        messages.error(request, ratelimit.SCAN_LIMIT_MESSAGES[refused])
        return redirect(back)
    try:
        scan = dom.start_scan(request.user, domain.hostname, slug)
    except dom.StartRefused as exc:
        messages.error(request, str(exc))
        return redirect(back)
    return redirect("web:scan-detail", scan_id=scan.id)


@login_required
def scan_list(request):
    scans = list(Scan.objects.filter(user=request.user).select_related("target")
                 .order_by("-created_at")[:MAX_LISTED_SCANS])
    names = {cls.slug: cls.name for cls in scanners.all()}
    for scan in scans:
        scan.display_name = names.get(scan.scanner, scan.scanner)
    return render(request, "web/scans.html", {
        "active": "scans", "scans": scans, "max_listed": MAX_LISTED_SCANS,
        "refresh_seconds": (REFRESH_SECONDS if any(
            s.status in (Scan.Status.QUEUED, Scan.Status.RUNNING) for s in scans) else None),
        "has_domains": Domain.objects.filter(user=request.user).exists(),
    })


def _finding_rows(data):
    """Pair each finding's technical and plain texts, grouped by severity."""
    groups = {severity: [] for severity in SEVERITY_ORDER}
    for item in data["findings"]:
        tech = technical_report.finding_context(item)
        plain = business_report.finding_context(item)
        groups[tech["severity"]].append({"tech": tech, "plain": plain})
    return [{"severity": s, "label": SEVERITY_LABELS[s], "items": groups[s]}
            for s in SEVERITY_ORDER if groups[s]]


def _report_rows(scan):
    from .models import ReportFile
    from .views_reports import report_rows

    files = {(f.scan_id, f.kind): f for f in ReportFile.objects.filter(scan=scan, fmt="pdf")
             .only("scan_id", "kind", "status")}
    return report_rows(scan, files)


@never_cache
@login_required
def scan_detail(request, scan_id):
    scan = get_object_or_404(Scan.objects.select_related("target"), pk=scan_id, user=request.user)
    data = serialize_scan(scan)
    cls = scanners.get(scan.scanner) if scanners.has(scan.scanner) else None
    coverage = data.get("coverage") or {}
    checks_run = [redact_text(str(c)) for c in coverage.get("checks_run") or []]
    skipped_raw = coverage.get("checks_skipped") or []
    skipped = [technical_report.skipped_context(item) for item in skipped_raw]
    finished = scan.status in (Scan.Status.SUCCEEDED, Scan.Status.FAILED)
    succeeded = scan.status == Scan.Status.SUCCEEDED
    groups = _finding_rows(data) if succeeded else []
    summary = None
    if succeeded:
        try:
            summary = report_summary(scan)
        except ReportNotReady:  # pragma: no cover - status checked above
            summary = None
    finding_count = sum(len(g["items"]) for g in groups)
    # "Nothing found" only for a finished scan that reported checks that ran.
    if not succeeded:
        verdict = ""
    elif finding_count:
        verdict = "findings"
    elif checks_run:
        verdict = "none-found"
    else:
        verdict = "no-checks"
    is_domain = scan.target.kind == Target.Kind.DOMAIN
    has_domain_page = is_domain and Domain.objects.filter(
        user=request.user, hostname=scan.target.value).exists()
    context = {
        "active": "scans",
        "scan": scan,
        "target": redact_text(scan.target.value),
        "scanner_name": cls.name if cls else scan.scanner,
        "scanner_is_active": bool(cls and cls.is_active),
        "finished": finished,
        "succeeded": succeeded,
        "refresh_seconds": None,
        "error": redact_text(scan.error or "") if scan.status == Scan.Status.FAILED else "",
        "groups": groups,
        "finding_count": finding_count,
        "verdict": verdict,
        "summary": summary,
        "checks_run": checks_run,
        "checks_skipped": skipped,
        "skip_reasons": business_report.skip_reasons(skipped_raw),
        "disclaimer": DISCLAIMER,
        "domain_url": (reverse("web:domain-detail", args=[scan.target.value])
                       if has_domain_page else ""),
        "report_rows": _report_rows(scan) if succeeded else [],
    }
    pdf_pending = any(r["pdf_status"] == "pending" for r in context["report_rows"])
    # Live updates (live.js, <noscript> refresh) while the scan or a PDF is not done.
    context["refresh_seconds"] = REFRESH_SECONDS if (not finished or pdf_pending) else None
    return render(request, "web/scan_detail.html", context)
