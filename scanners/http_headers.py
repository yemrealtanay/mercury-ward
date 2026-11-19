"""HTTP security-headers scanner.

The header analysis itself is a pure function (:func:`check_headers`) so it can
be unit-tested without touching the network. :class:`HttpHeadersScanner` only
adds the HTTP request around it.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Mapping
from urllib.parse import urlsplit

from .base import (
    BaseScanner,
    FindingData,
    ScanResult,
    ScannerValidationError,
    coerce_headers,
)
from .netguard import assert_public_url, safe_get
from .registry import scanners

#: Checks performed by check_headers(), reported in the coverage section.
CHECKS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "clickjacking-protection",
    "referrer-policy",
    "server-version-disclosure",
]

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = [
    "http-headers.hsts-missing",
    "http-headers.hsts-max-age-zero",
    "http-headers.csp-missing",
    "http-headers.csp-report-only",
    "http-headers.x-content-type-options-missing",
    "http-headers.clickjacking-protection-missing",
    "http-headers.x-frame-options-weak",
    "http-headers.referrer-policy-missing",
    "http-headers.server-version-disclosure",
]

#: Matches a product token carrying a version, e.g. ``nginx/1.25.3`` or
#: ``Apache/2.4.58 (Ubuntu)``. A bare ``nginx`` does not match.
_SERVER_VERSION_RE = re.compile(r"[A-Za-z][\w.+-]*/\d+(?:\.\d+)*")

_HSTS = "strict-transport-security"
_CSP = "content-security-policy"
_CSP_REPORT_ONLY = "content-security-policy-report-only"
_XCTO = "x-content-type-options"
_XFO = "x-frame-options"
_REFERRER = "referrer-policy"


def _header(headers: Mapping[str, str], name: str) -> str:
    return (headers.get(name) or "").strip()


def _missing(name: str, observed: str = "") -> Dict[str, Any]:
    return {"header": name, "observed": observed or None, "present": False}


def check_headers(
    headers: Mapping[str, str],
    *,
    url: str = "",
) -> List[FindingData]:
    """Inspect response ``headers`` and return findings for weak settings.

    ``headers`` may use any casing. ``url`` is only used for ``location`` and
    evidence so results point at the page that was checked.
    """
    normalised = coerce_headers(headers)
    findings: List[FindingData] = []

    def add(
        code: str, severity: str, title: str, description: str, header: str, observed: str
    ) -> None:
        findings.append(
            FindingData(
                code=f"http-headers.{code}",
                severity=severity,
                title=title,
                description=description,
                location=url,
                evidence={
                    "header": header,
                    "observed": observed or None,
                    "url": url or None,
                },
            )
        )

    # --- Strict-Transport-Security ---------------------------------------
    hsts = _header(normalised, _HSTS)
    if not hsts:
        add(
            "hsts-missing",
            "medium",
            "Missing Strict-Transport-Security header",
            "Without HSTS, browsers may still reach the site over plain HTTP, "
            "which exposes visitors to downgrade and cookie-theft attacks.",
            _HSTS,
            "",
        )
    elif "max-age=0" in hsts.replace(" ", "").lower():
        add(
            "hsts-max-age-zero",
            "low",
            "Strict-Transport-Security has max-age=0",
            "An HSTS policy with max-age=0 effectively disables HTTPS "
            "enforcement for returning visitors.",
            _HSTS,
            hsts,
        )

    # --- Content-Security-Policy -----------------------------------------
    csp = _header(normalised, _CSP)
    csp_report_only = _header(normalised, _CSP_REPORT_ONLY)
    if not csp:
        observed = csp_report_only
        code = "csp-missing"
        description = (
            "No Content-Security-Policy is enforced, so injected scripts can "
            "run with the page's full privileges."
        )
        if csp_report_only:
            code = "csp-report-only"
            description = (
                "Only a report-only Content-Security-Policy is present, so the "
                "browser reports violations but does not block injected scripts."
            )
        add(code, "medium", "Missing Content-Security-Policy header", description, _CSP, observed)

    # --- X-Content-Type-Options ------------------------------------------
    xcto = _header(normalised, _XCTO)
    if xcto.lower() != "nosniff":
        add(
            "x-content-type-options-missing",
            "low",
            "Missing or invalid X-Content-Type-Options header",
            "Without `X-Content-Type-Options: nosniff`, browsers may "
            "MIME-sniff responses and execute content as the wrong type.",
            _XCTO,
            xcto,
        )

    # --- Clickjacking protection -----------------------------------------
    xfo = _header(normalised, _XFO)
    csp_lower = csp.lower()
    csp_has_frame_ancestors = "frame-ancestors" in csp_lower
    if not xfo and not csp_has_frame_ancestors:
        add(
            "clickjacking-protection-missing",
            "low",
            "Missing clickjacking protection",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is "
            "set, so the page can be framed by another site for clickjacking.",
            _XFO,
            "",
        )
    elif xfo and xfo.lower() not in {"deny", "sameorigin"} and not csp_has_frame_ancestors:
        add(
            "x-frame-options-weak",
            "low",
            "Weak X-Frame-Options value",
            "An X-Frame-Options value other than DENY or SAMEORIGIN allows "
            "other sites to frame this page.",
            _XFO,
            xfo,
        )

    # --- Referrer-Policy --------------------------------------------------
    referrer = _header(normalised, _REFERRER)
    if not referrer:
        add(
            "referrer-policy-missing",
            "low",
            "Missing Referrer-Policy header",
            "Without a Referrer-Policy, full URLs (which may contain tokens or "
            "internal paths) can leak to third parties in the Referer header.",
            _REFERRER,
            "",
        )

    # --- Server banner ---------------------------------------------------
    server = _header(normalised, "server")
    if server and _SERVER_VERSION_RE.search(server):
        add(
            "server-version-disclosure",
            "low",
            "Server header discloses software version",
            "The Server header advertises an exact product version, which "
            "helps attackers pick exploits for known vulnerabilities.",
            "server",
            server,
        )

    return findings


class HttpHeadersScanner(BaseScanner):
    """Fetches a URL once and audits its HTTP response headers."""

    slug = "http-headers"
    name = "HTTP security headers"
    target_kinds = ("url", "domain")

    def validate(self, target) -> None:
        value = (getattr(target, "value", "") or "").strip()
        if not value:
            raise ScannerValidationError("Target value is empty.")
        if any(ch.isspace() for ch in value):
            raise ScannerValidationError(
                "Target value must not contain whitespace."
            )
        candidate = value if "://" in value else f"https://{value}"
        parts = urlsplit(candidate)
        if parts.scheme not in {"http", "https"}:
            raise ScannerValidationError(
                "Only http:// and https:// targets are supported."
            )
        if not parts.hostname:
            raise ScannerValidationError("Target value has no host to scan.")
        # SSRF guard: default port only; refuse private / loopback /
        # link-local / metadata hosts.
        assert_public_url(candidate)

    @staticmethod
    def build_url(value: str) -> str:
        value = value.strip()
        if "://" not in value:
            return f"https://{value}"
        return value

    def run(self, target, *, scan=None) -> ScanResult:
        url = self.build_url(target.value)
        started = time.perf_counter()
        # safe_get pins the resolved IP, re-checks every redirect hop and, with
        # max_bytes=0, never downloads the body: only headers are needed.
        response = safe_get(url, max_bytes=0)

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        findings = check_headers(response.headers, url=response.url or url)

        return ScanResult(
            findings=findings,
            checks_run=list(CHECKS),
            checks_skipped=[],
            metadata={
                "requested_url": url,
                "final_url": response.url,
                "status_code": response.status_code,
                "elapsed_ms": elapsed_ms,
                "finding_count": len(findings),
            },
        )


scanners.register(HttpHeadersScanner)
