"""Signing and the JSON shapes shared by the browser service and its client.

Every request and every answer carries two headers:

* ``X-MW-Timestamp``: Unix time in seconds when it was signed;
* ``X-MW-Signature``: hex HMAC-SHA256 with ``BROWSER_REMOTE_TOKEN`` over
  ``<direction>\\n<timestamp>\\n<body bytes>``.

``direction`` ("request" / "response") stops an answer being replayed as a
request. A signature older or newer than :data:`MAX_SKEW_SECONDS` is refused;
the request body also carries a random ``nonce`` the service refuses twice.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict, Mapping, Optional

from scanners.base import FindingData, ScanResult

TIMESTAMP_HEADER = "X-MW-Timestamp"
SIGNATURE_HEADER = "X-MW-Signature"
MAX_SKEW_SECONDS = 300
#: A scan request is a slug, a target and a nonce; anything bigger is refused.
MAX_REQUEST_BYTES = 16 * 1024
#: Findings and coverage of one browser scan; anything bigger is refused.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
PROTOCOL_VERSION = 1

STATUS_OK = "ok"              # the scanner ran: "result"
STATUS_FAILED = "failed"      # ScannerRunError: "error" + "checks_skipped"
STATUS_REJECTED = "rejected"  # ScannerValidationError: "error"


def signature(token: str, direction: str, timestamp: str, body: bytes) -> str:
    message = direction.encode() + b"\n" + timestamp.encode() + b"\n" + body
    return hmac.new(token.encode(), message, hashlib.sha256).hexdigest()


def sign(token: str, direction: str, body: bytes, *, now: Optional[float] = None) -> Dict[str, str]:
    """The two headers for ``body``."""
    timestamp = str(int(time.time() if now is None else now))
    return {TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: signature(token, direction, timestamp, body)}


def verify(token: str, direction: str, body: bytes, headers: Mapping[str, str], *,
           now: Optional[float] = None) -> bool:
    """True when the headers sign ``body`` with ``token`` within the allowed time."""
    if not token:
        return False
    timestamp = (headers.get(TIMESTAMP_HEADER) or "").strip()
    given = (headers.get(SIGNATURE_HEADER) or "").strip()
    if not timestamp.isdigit() or not given:
        return False
    current = time.time() if now is None else now
    if abs(current - int(timestamp)) > MAX_SKEW_SECONDS:
        return False
    return hmac.compare_digest(signature(token, direction, timestamp, body), given)


def result_to_dict(result: ScanResult) -> Dict[str, Any]:
    return {
        "findings": [
            {"severity": f.severity, "title": f.title, "description": f.description,
             "location": f.location, "evidence": f.evidence, "code": f.code}
            for f in result.findings
        ],
        "metadata": dict(result.metadata),
        "checks_run": list(result.checks_run),
        "checks_skipped": [dict(item) for item in result.checks_skipped],
        "assets": [dict(item) for item in result.assets],
    }


def _str_dict(item: Any) -> Dict[str, str]:
    if not isinstance(item, Mapping):
        raise ValueError("checks_skipped entries must be objects")
    return {str(k): str(v) for k, v in item.items()}


def result_from_dict(data: Any) -> ScanResult:
    """Rebuild a :class:`ScanResult`; ``FindingData`` validates every finding."""
    if not isinstance(data, Mapping):
        raise ValueError("result must be an object")
    findings = []
    for raw in data.get("findings") or []:
        if not isinstance(raw, Mapping):
            raise ValueError("findings must be objects")
        evidence = raw.get("evidence") or {}
        if not isinstance(evidence, Mapping):
            raise ValueError("evidence must be an object")
        findings.append(FindingData(
            severity=str(raw.get("severity", "")), title=str(raw.get("title", "")),
            description=str(raw.get("description", "")), location=str(raw.get("location", "")),
            evidence=dict(evidence), code=str(raw.get("code", "")),
        ))
    metadata = data.get("metadata") or {}
    assets = data.get("assets") or []
    if not isinstance(metadata, Mapping) or not isinstance(assets, list):
        raise ValueError("metadata must be an object and assets a list")
    return ScanResult(
        findings=findings,
        metadata=dict(metadata),
        checks_run=[str(c) for c in data.get("checks_run") or []],
        checks_skipped=[_str_dict(item) for item in data.get("checks_skipped") or []],
        assets=[dict(a) for a in assets if isinstance(a, Mapping)],
    )
