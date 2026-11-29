"""Plain-Django JSON API for scans (no DRF on purpose).

Endpoints
---------
POST /api/scans/        create a target (get-or-create) + scan, enqueue it
GET  /api/scans/<uuid>/ read one scan with its findings (owner or staff only;
                        anyone else gets 404)

Both endpoints require a logged-in user unless ``SCAN_API_REQUIRE_AUTH`` is
False (local development only). The POST view is CSRF-exempt because it only
accepts ``Content-Type: application/json`` (anything else is a 415), which a
plain HTML form cannot send cross-origin without a preflight; the scan belongs to the logged-in user (``Scan.user``) and the
operator name comes from the session, not from the body. Every POST, accepted
or rejected (including 401 and malformed bodies), is audit-logged. A POST over
the per-account, per-target or per-IP scan limit (``apps.core.ratelimit``)
gets a 429.
"""

from __future__ import annotations

import json
from typing import Any, Dict

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from apps.core import ratelimit
from apps.core.clientip import client_ip
from scanners import ScannerValidationError
from scanners.registry import scanners

from .models import (
    AuditLog,
    Finding,
    Scan,
    Target,
    bare_https_hostname,
    normalize_hostname,
    normalize_target_value,
)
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


def serialize_scan(scan: Scan, *, include_findings: bool = True) -> Dict[str, Any]:
    """JSON shape of ``GET /api/scans/<id>/`` (also used by the CLI commands)."""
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


def _username(request: HttpRequest) -> str:
    return request.user.get_username() if request.user.is_authenticated else ""


def _can_read(request: HttpRequest, scan: Scan) -> bool:
    """Only the scan's owner and staff may read it.

    An anonymous request (possible only with SCAN_API_REQUIRE_AUTH=False, local
    development) owns exactly the scans that have no user.
    """
    user = request.user
    if user.is_authenticated and user.is_staff:
        return True
    owner_id = user.pk if user.is_authenticated else None
    return scan.user_id == owner_id


@csrf_exempt  # JSON API; protected by SCAN_API_REQUIRE_AUTH (session auth for now)
@require_POST
def create_scan(request: HttpRequest) -> JsonResponse:
    # Every rejection below is audit-logged as scan_rejected; ``audit`` holds
    # what is known about the request so far. The body itself is never stored.
    audit: Dict[str, str] = {"target_value": "", "scanner": "", "operator": _username(request)}

    def reject(message: str, *, status: int = 400, details: Any = None) -> JsonResponse:
        AuditLog.record(AuditLog.Event.SCAN_REJECTED, detail=f"HTTP {status}: {message}",
                        **audit)
        return _error(message, status=status, details=details)

    if getattr(settings, "SCAN_API_REQUIRE_AUTH", True) and not request.user.is_authenticated:
        return reject("Authentication required.", status=401)
    # The view is CSRF-exempt, so insist on a JSON content type: an HTML form
    # (urlencoded, multipart or text/plain) cannot send it without a CORS
    # preflight, which closes form-based CSRF even from a same-site page.
    if request.content_type != "application/json":
        return reject("Content-Type must be application/json.", status=415)
    if len(request.body) > MAX_BODY_BYTES:
        return reject("Request body too large.", status=413)
    try:
        data = json.loads(request.body or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return reject("Request body must be valid JSON.")
    if not isinstance(data, dict):
        return reject("Request body must be a JSON object.")

    scanner_slug = data.get("scanner")
    if isinstance(scanner_slug, str):
        audit["scanner"] = scanner_slug.strip()
    target_data = data.get("target")
    if isinstance(target_data, dict) and isinstance(target_data.get("value"), str):
        audit["target_value"] = target_data["value"].strip()
    requested_by = data.get("requested_by") or ""
    if request.user.is_authenticated:
        # Never trust a client-supplied operator name when we know the user.
        requested_by = request.user.get_username()
    elif isinstance(requested_by, str):
        audit["operator"] = requested_by.strip()

    if not isinstance(scanner_slug, str) or not scanner_slug.strip():
        return reject("Field 'scanner' is required (e.g. \"http-headers\").")
    scanner_slug = scanner_slug.strip()

    if not isinstance(target_data, dict):
        return reject("Field 'target' must be an object with kind/value/name.")

    kind = target_data.get("kind") or Target.Kind.DOMAIN
    if not isinstance(kind, str):
        return reject("Field 'target.kind' must be a string.")
    kind = kind.strip()
    value = target_data.get("value")
    name = target_data.get("name") or ""

    if kind not in dict(Target.Kind.choices):
        return reject(
            f"Unknown target kind {kind!r}. "
            f"Valid kinds: {', '.join(Target.Kind.values)}."
        )
    if not isinstance(value, str) or not value.strip():
        return reject("Field 'target.value' is required.")
    if not isinstance(name, str):
        return reject("Field 'target.name' must be a string.")
    if not isinstance(requested_by, str):
        return reject("Field 'requested_by' must be a string.")

    if not scanners.has(scanner_slug):
        return reject(
            f"Unknown scanner {scanner_slug!r}. "
            f"Available scanners: {', '.join(scanners.slugs()) or 'none'}.",
        )
    scanner = scanners.get(scanner_slug)()
    if not scanner.supports(kind):
        return reject(
            f"Scanner {scanner_slug!r} does not support target kind {kind!r}. "
            f"Supported kinds: {', '.join(scanner.target_kinds)}.",
        )

    # One spelling per target: case, trailing dots/whitespace, default ports
    # and a bare "/" do not create new rows; https://<host>/ is the domain.
    value = normalize_target_value(kind, value)
    bare_host = bare_https_hostname(kind, value)
    if bare_host and scanner.supports(Target.Kind.DOMAIN):
        kind, value = Target.Kind.DOMAIN, bare_host
    audit["target_value"] = value
    name = name.strip() or value

    target = Target(kind=kind, value=value, name=name)
    try:
        scanner.validate(target)
    except ScannerValidationError as exc:
        return reject(str(exc), details={"target": value})

    target, _created = Target.objects.get_or_create(
        kind=kind,
        value=value,
        defaults={"name": name},
    )

    try:
        assert_scan_allowed(scanner, target, request.user, recheck_dns=True)
    except ScanNotAllowed as exc:
        return reject(str(exc), status=403)

    # W-05: per-account, per-target and per-IP limits, shared with the web
    # interface (one quota, whichever way a scan is started).
    refused = ratelimit.allow_scans(
        user_id=request.user.pk if request.user.is_authenticated else None,
        hostname=normalize_hostname(target.value) or target.value,
        ip=client_ip(request),
    )
    if refused:
        status = 503 if refused == ratelimit.UNAVAILABLE else 429
        return reject(ratelimit.SCAN_LIMIT_MESSAGES[refused], status=status)

    scan = Scan.objects.create(
        target=target,
        scanner=scanner_slug,
        user=request.user if request.user.is_authenticated else None,
        requested_by=requested_by[:255],
    )
    AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=scan)
    try:
        enqueue_scan(scan)  # sent once the scan row is committed
    except Exception:  # broker down: enqueue_scan marked the scan failed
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
    # Someone else's scan looks exactly like a missing one (404, not 403), so
    # scan IDs cannot be probed for existence.
    if scan is None or not _can_read(request, scan):
        return _error("Scan not found.", status=404)
    return JsonResponse(serialize_scan(scan))
