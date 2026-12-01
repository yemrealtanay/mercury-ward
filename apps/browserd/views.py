"""The browser service's one endpoint: ``POST /v1/scan`` (signed).

Runs exactly one browser scanner (``uses_browser = True``) on one domain or
URL target and answers with its result. Unsigned, stale, replayed, oversized
or otherwise unexpected requests get a bare error status and run nothing.
The page is loaded by the scanner itself, through its sandboxed browser and
the SSRF guard, exactly as in a local worker. Nothing is stored; only the
outcome is logged (scanner, host, status, seconds), never findings.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from urllib.parse import urlsplit

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from apps.scans.models import Target
from apps.scans.policy import uses_browser
from scanners.base import ScannerRunError, ScannerValidationError
from scanners.registry import scanners

from . import protocol

logger = logging.getLogger(__name__)

_NONCES: dict = {}
_NONCES_LOCK = threading.Lock()


def _nonce_is_new(nonce: str, now: float) -> bool:
    """Remember ``nonce`` for the signature window; False if seen already."""
    with _NONCES_LOCK:
        for old, seen in list(_NONCES.items()):
            if now - seen > 2 * protocol.MAX_SKEW_SECONDS:
                del _NONCES[old]
        if nonce in _NONCES:
            return False
        _NONCES[nonce] = now
        return True


def _answer(payload: dict, status: int = 200) -> HttpResponse:
    body = json.dumps(payload, separators=(",", ":")).encode()
    response = HttpResponse(body, status=status, content_type="application/json")
    for name, value in protocol.sign(settings.BROWSER_REMOTE_TOKEN, "response", body).items():
        response[name] = value
    return response


def _refuse(status: int) -> JsonResponse:
    # Unsigned: says nothing to a caller that could not sign its request.
    return JsonResponse({"status": "refused"}, status=status)


def _host(kind: str, value: str) -> str:
    return (urlsplit(value).hostname or "") if kind == Target.Kind.URL else value


@csrf_exempt
@never_cache
@require_POST
def scan(request):
    body = request.body
    if len(body) > protocol.MAX_REQUEST_BYTES:
        return _refuse(413)
    now = time.time()
    if not protocol.verify(settings.BROWSER_REMOTE_TOKEN, "request", body, request.headers, now=now):
        logger.warning("browserd: refused a request with a missing or wrong signature")
        return _refuse(401)
    try:
        data = json.loads(body)
        slug = str(data["scanner"])
        kind = str(data["target"]["kind"])
        value = str(data["target"]["value"])
        nonce = str(data["nonce"])
        version = int(data.get("version", 0))
    except (ValueError, KeyError, TypeError):
        return _refuse(400)
    if version != protocol.PROTOCOL_VERSION or not (16 <= len(nonce) <= 128):
        return _refuse(400)
    if not _nonce_is_new(nonce, now):
        logger.warning("browserd: refused a replayed request")
        return _refuse(409)
    if not scanners.has(slug) or not uses_browser(scanners.get(slug)):
        return _refuse(400)
    if kind not in (Target.Kind.DOMAIN, Target.Kind.URL) or not value or len(value) > 1024:
        return _refuse(400)

    scanner = scanners.get(slug)()
    target = Target(kind=kind, value=value, name=value[:255])  # never saved
    started = time.monotonic()
    try:
        scanner.validate(target)
        result = scanner.run(target)
    except ScannerValidationError as exc:
        payload = {"status": protocol.STATUS_REJECTED, "error": str(exc)}
    except ScannerRunError as exc:
        payload = {"status": protocol.STATUS_FAILED, "error": str(exc),
                   "checks_skipped": exc.checks_skipped}
    except Exception:  # noqa: BLE001 - the worker records it as a failed scan
        logger.exception("browserd: %s crashed on %s", slug, _host(kind, value))
        return _answer({"status": "error"}, status=500)
    else:
        payload = {"status": protocol.STATUS_OK, "result": protocol.result_to_dict(result)}
    logger.info("browserd: %s on %s: %s in %.1f s", slug, _host(kind, value),
                payload["status"], time.monotonic() - started)
    return _answer(payload)


def healthz(request):
    return JsonResponse({"status": "ok"})
