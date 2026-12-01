"""Worker side of the browser service (``BROWSER_SCANS="remote"``).

:func:`run_remote` sends one browser scan to ``BROWSER_REMOTE_URL`` and turns
the signed answer back into what ``scanner.run()`` would have returned or
raised, so ``apps.scans.tasks.run_scan`` treats a remote scan like a local
one (policy gate before, redaction and saving after, both in the worker).
Every transport problem becomes a :class:`ScannerRunError` with a plain reason.
"""

from __future__ import annotations

import json
import secrets

import requests
from django.conf import settings

from scanners.base import ScannerRunError, ScannerValidationError, ScanResult

from . import protocol

NOT_CONFIGURED = ("The browser service is not configured on this server "
                  "(BROWSER_REMOTE_URL / BROWSER_REMOTE_TOKEN).")
UNREACHABLE = "The browser service could not be reached."
NO_ANSWER = "The browser service did not answer within {seconds} seconds."
BAD_ANSWER = "The browser service gave an answer that could not be used ({why})."


def _bad(why: str) -> ScannerRunError:
    return ScannerRunError(BAD_ANSWER.format(why=why))


def run_remote(slug: str, target) -> ScanResult:
    url = getattr(settings, "BROWSER_REMOTE_URL", "")
    token = getattr(settings, "BROWSER_REMOTE_TOKEN", "")
    timeout = int(getattr(settings, "BROWSER_REMOTE_TIMEOUT", 240))
    if not url or len(token) < 32:
        raise ScannerRunError(NOT_CONFIGURED)

    body = json.dumps({
        "version": protocol.PROTOCOL_VERSION,
        "scanner": slug,
        "target": {"kind": str(target.kind), "value": str(target.value)},
        "nonce": secrets.token_urlsafe(24),
    }, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               **protocol.sign(token, "request", body)}
    response = None
    try:
        response = requests.post(f"{url}/v1/scan", data=body, headers=headers,
                                 timeout=(10, timeout), allow_redirects=False, stream=True)
        content = response.raw.read(protocol.MAX_RESPONSE_BYTES + 1, decode_content=True)
    except requests.Timeout:
        raise ScannerRunError(NO_ANSWER.format(seconds=timeout)) from None
    except (requests.RequestException, OSError):
        raise ScannerRunError(UNREACHABLE) from None
    finally:
        if response is not None:
            response.close()

    if len(content) > protocol.MAX_RESPONSE_BYTES:
        raise _bad("too large")
    if not protocol.verify(token, "response", content, response.headers):
        raise _bad(f"HTTP {response.status_code}, missing or wrong signature")
    try:
        payload = json.loads(content)
        status = payload["status"]
    except (ValueError, KeyError, TypeError):
        raise _bad("not JSON") from None

    if response.status_code == 200 and status == protocol.STATUS_OK:
        try:
            return protocol.result_from_dict(payload.get("result"))
        except (ValueError, TypeError) as exc:
            raise _bad(str(exc)) from None
    if response.status_code == 200 and status == protocol.STATUS_REJECTED:
        raise ScannerValidationError(str(payload.get("error") or "target refused"))
    if response.status_code == 200 and status == protocol.STATUS_FAILED:
        skipped = payload.get("checks_skipped") or []
        if not isinstance(skipped, list) or not all(isinstance(i, dict) for i in skipped):
            skipped = []
        raise ScannerRunError(str(payload.get("error") or "the scan failed"),
                              checks_skipped=[{str(k): str(v) for k, v in i.items()}
                                              for i in skipped])
    raise _bad(f"HTTP {response.status_code}, status {status!r}")
