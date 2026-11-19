"""Plain-Django JSON API for scans (no DRF on purpose).

Endpoints
---------
POST /api/scans/        create a target (get-or-create) + scan, enqueue it
GET  /api/scans/<uuid>/ read one scan with its findings

Both endpoints require a logged-in user unless ``SCAN_API_REQUIRE_AUTH`` is
False (local development only). The POST view is CSRF-exempt because it only
accepts JSON; the operator is taken from the session, not from the body, when
a user is logged in. Every request, accepted or rejected, is audit-logged.
"""

from __future__ import annotations

import json
from typing import Any, Dict

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from scanners import ScannerValidationError
from scanners.registry import scanners

from .models import AuditLog, Finding, Scan, Target
from .policy import ScanNotAllowed, assert_scan_allowed
from .tasks import enqueue_scan

MAX_BODY_BYTES = 64 * 1024


def _error(message: str, *, status: int = 400, details: Any = None) -> JsonResponse:
    payload: Dict[str, Any] = {"error": message}
    if details is not None:
        payload["details"] = details
    return JsonResponse(payload, status=status)


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def _serialize_scan(scan: Scan, *, include_findings: bool = True) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "id": str(scan.id),
        "status": scan.status,
        "scanner": scan.scanner,
        "requested_by": scan.requested_by,
        "target": {
            "id": scan.target_id,
            "kind": scan.target.kind,
            "value": scan.target.value,
            "name": scan.target.name,
        },
        "created_at": _iso(scan.created_at),
        "started_at": _iso(scan.started_at),
        "finished_at": _iso(scan.finished_at),
        "duration_seconds": scan.duration_seconds,
        "error": scan.error,
        "coverage": scan.coverage,
        "disclaimer": (
            "This is an automated scan, not a full penetration test. "
            "Only the checks listed in 'coverage' were performed."
        ),
    }
    if include_findings:
        payload["findings"] = [
            {
                "id": finding.pk,
                "severity": finding.severity,
                "code": finding.code,
                "title": finding.title,
                "description": finding.description,
                "location": finding.location,
                "evidence": finding.evidence,
            }
            for finding in finding_list(scan)
        ]
        payload["assets"] = [
            {
                "hostname": asset.hostname,
                "ip_addresses": list(asset.ip_addresses or []),
                "is_public": asset.is_public,
                "source": asset.source,
            }
            for asset in scan.assets.all()
        ]
    return payload


def finding_list(scan: Scan):
    """Findings for ``scan`` ordered most severe first (then oldest first)."""
    return Finding.sorted_findings(scan.findings.all())


def _auth_required(request: HttpRequest):
    if getattr(settings, "SCAN_API_REQUIRE_AUTH", True) and not request.user.is_authenticated:
        return _error("Authentication required.", status=401)
    return None


@csrf_exempt  # JSON API; protected by SCAN_API_REQUIRE_AUTH (session auth for now)
@require_POST
def create_scan(request: HttpRequest) -> JsonResponse:
    denied = _auth_required(request)
    if denied is not None:
        return denied
    if len(request.body) > MAX_BODY_BYTES:
        return _error("Request body too large.", status=413)
    try:
        data = json.loads(request.body or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _error("Request body must be valid JSON.")
    if not isinstance(data, dict):
        return _error("Request body must be a JSON object.")

    scanner_slug = data.get("scanner")
    if not isinstance(scanner_slug, str) or not scanner_slug.strip():
        return _error("Field 'scanner' is required (e.g. \"http-headers\").")
    scanner_slug = scanner_slug.strip()

    target_data = data.get("target")
    if not isinstance(target_data, dict):
        return _error("Field 'target' must be an object with kind/value/name.")

    kind = target_data.get("kind") or Target.Kind.DOMAIN
    if not isinstance(kind, str):
        return _error("Field 'target.kind' must be a string.")
    kind = kind.strip()
    value = target_data.get("value")
    name = target_data.get("name") or ""

    if kind not in dict(Target.Kind.choices):
        return _error(
            f"Unknown target kind {kind!r}. "
            f"Valid kinds: {', '.join(Target.Kind.values)}."
        )
    if not isinstance(value, str) or not value.strip():
        return _error("Field 'target.value' is required.")
    if not isinstance(name, str):
        return _error("Field 'target.name' must be a string.")
    value = value.strip()
    name = name.strip() or value

    requested_by = data.get("requested_by") or ""
    if not isinstance(requested_by, str):
        return _error("Field 'requested_by' must be a string.")
    if request.user.is_authenticated:
        # Never trust a client-supplied operator name when we know the user.
        requested_by = request.user.get_username()

    if not scanners.has(scanner_slug):
        return _error(
            f"Unknown scanner {scanner_slug!r}. "
            f"Available scanners: {', '.join(scanners.slugs()) or 'none'}.",
            status=400,
        )
    scanner = scanners.get(scanner_slug)()
    if not scanner.supports(kind):
        return _error(
            f"Scanner {scanner_slug!r} does not support target kind {kind!r}. "
            f"Supported kinds: {', '.join(scanner.target_kinds)}.",
            status=400,
        )

    target = Target(kind=kind, value=value, name=name)
    try:
        scanner.validate(target)
    except ScannerValidationError as exc:
        AuditLog.record(
            AuditLog.Event.SCAN_REJECTED, target_value=value, scanner=scanner_slug,
            operator=requested_by, detail=str(exc),
        )
        return _error(str(exc), details={"target": value})

    target, _created = Target.objects.get_or_create(
        kind=kind,
        value=value,
        defaults={"name": name},
    )

    try:
        assert_scan_allowed(scanner, target, request.user, recheck_dns=True)
    except ScanNotAllowed as exc:
        AuditLog.record(
            AuditLog.Event.SCAN_REJECTED, target_value=value, scanner=scanner_slug,
            operator=requested_by, detail=str(exc),
        )
        return _error(str(exc), status=403)

    scan = Scan.objects.create(
        target=target,
        scanner=scanner_slug,
        requested_by=requested_by[:255],
    )
    AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=scan)
    try:
        enqueue_scan(scan)
    except Exception as exc:  # broker down: keep the row, report the failure
        scan.status = Scan.Status.FAILED
        scan.error = f"Could not enqueue scan: {type(exc).__name__}: {exc}"
        scan.finished_at = timezone.now()
        scan.save(update_fields=["status", "error", "finished_at"])
        return _error(
            "Scan was saved but could not be queued: worker/broker unavailable.",
            status=503,
            details={"scan_id": str(scan.id)},
        )

    return JsonResponse(
        {"id": str(scan.id), "status": scan.status, "scanner": scan.scanner},
        status=202,
    )


@require_GET
def scan_detail(request: HttpRequest, scan_id) -> JsonResponse:
    denied = _auth_required(request)
    if denied is not None:
        return denied
    scan = (
        Scan.objects.select_related("target")
        .prefetch_related("findings", "assets")
        .filter(pk=scan_id)
        .first()
    )
    if scan is None:
        return _error("Scan not found.", status=404)
    return JsonResponse(_serialize_scan(scan))
