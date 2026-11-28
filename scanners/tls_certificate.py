"""TLS certificate scanner (passive: one normal TLS handshake on port 443).

The analysis is a pure function (:func:`check_tls_certificate`) that receives
already-extracted certificate data, so it can be tested without the network.
Full protocol/cipher enumeration is out of scope for now and always reported
as skipped.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from .base import BaseScanner, FindingData, ScannerRunError, ScannerValidationError, ScanResult
from . import netguard
from .netguard import assert_public_host
from .registry import scanners

PORT = 443
CONNECT_TIMEOUT_SECONDS = 10
EXPIRY_HIGH_DAYS = 14
EXPIRY_MEDIUM_DAYS = 30
MODERN_PROTOCOLS = {"TLSv1.2", "TLSv1.3"}

# The handshake uses Python's defaults (TLS 1.2+), so old protocol versions are
# not probed here: that needs testssl.sh (active, skipped below). The check only
# reports which version was negotiated.
CHECKS = ["certificate-expiry", "hostname-match", "certificate-chain", "negotiated-protocol"]

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = [
    "tls-certificate.expired",
    "tls-certificate.expires-within-14-days",
    "tls-certificate.expires-within-30-days",
    "tls-certificate.not-yet-valid",
    "tls-certificate.hostname-mismatch",
    "tls-certificate.self-signed",
    "tls-certificate.untrusted-chain",
    "tls-certificate.old-protocol",
]

#: OpenSSL X509_V_FLAG_NO_CHECK_TIME: verify the chain while ignoring dates.
_NO_CHECK_TIME = 0x200000
#: X509_V_ERR_CERT_NOT_YET_VALID, X509_V_ERR_CERT_HAS_EXPIRED
_DATE_ERRORS = {9, 10}
#: Trust store override for tests (None = system / certifi defaults).
CA_FILE = None


class _Unreachable(Exception):
    """The TCP connection to one address failed; the next address is tried."""
WEAK_SKIPPED = {
    "check": "weak-protocols-and-ciphers",
    "reason": "needs many TLS connections: done by the active tls-check scanner "
              "(testssl.sh) on verified hosts only",
}


def _hostname_matches(hostname: str, names: Sequence[str]) -> bool:
    hostname = hostname.lower().rstrip(".")
    for name in names:
        name = (name or "").lower().rstrip(".")
        if not name:
            continue
        if name == hostname:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # ".example.com"
            head, dot, rest = hostname.partition(".")
            if dot and head and f".{rest}" == suffix:
                return True
    return False


def check_tls_certificate(
    *,
    not_before: datetime,
    not_after: datetime,
    subject_cn: str = "",
    san: Optional[Sequence[str]] = None,
    issuer_cn: str = "",
    is_self_signed: bool = False,
    chain_trusted: bool = True,
    protocol: str = "",
    hostname: str = "",
    now: Optional[datetime] = None,
) -> List[FindingData]:
    """Return findings for the given certificate data."""
    now = now or datetime.now(timezone.utc)
    location = f"{hostname}:{PORT}" if hostname else ""
    findings: List[FindingData] = []

    def add(code, severity, title, description, **evidence):
        evidence.setdefault("host", hostname or None)
        findings.append(FindingData(
            code=f"tls-certificate.{code}", severity=severity, title=title, description=description,
            location=location, evidence=evidence,
        ))

    expires = not_after.isoformat() if not_after else None
    remaining = (not_after - now).days if not_after else None
    if not_after and not_after <= now:
        add("expired", "high", "TLS certificate has expired",
            "Browsers show a full-page security warning and most visitors will leave.",
            not_after=expires)
    elif remaining is not None and remaining < EXPIRY_HIGH_DAYS:
        add("expires-within-14-days", "high", f"TLS certificate expires within {EXPIRY_HIGH_DAYS} days",
            f"The certificate expires in {remaining} day(s). Renew it now to avoid an outage.",
            not_after=expires, days_remaining=remaining)
    elif remaining is not None and remaining < EXPIRY_MEDIUM_DAYS:
        add("expires-within-30-days", "medium", f"TLS certificate expires within {EXPIRY_MEDIUM_DAYS} days",
            f"The certificate expires in {remaining} day(s). Check that automatic renewal works.",
            not_after=expires, days_remaining=remaining)
    if not_before and not_before > now:
        add("not-yet-valid", "medium", "TLS certificate is not yet valid",
            "The certificate's start date is in the future, so browsers reject it.",
            not_before=not_before.isoformat())

    names = list(san or []) or ([subject_cn] if subject_cn else [])
    if hostname and not _hostname_matches(hostname, names):
        add("hostname-mismatch", "high", "TLS certificate hostname mismatch",
            "The certificate is not issued for this hostname, so browsers show a warning "
            "and visitors cannot trust they reached the real site.",
            certificate_names=names[:20])

    if is_self_signed:
        add("self-signed", "high", "Self-signed TLS certificate",
            "The certificate is signed by itself rather than a trusted authority, so "
            "browsers reject it.", issuer=issuer_cn or None)
    elif not chain_trusted:
        add("untrusted-chain", "high", "Untrusted TLS certificate chain",
            "The certificate chain could not be verified against trusted authorities "
            "(missing intermediate or unknown issuer).", issuer=issuer_cn or None)

    if protocol and protocol not in MODERN_PROTOCOLS:
        add("old-protocol", "medium", "Negotiated TLS version is older than TLS 1.2",
            "The server negotiated an outdated protocol version with known weaknesses. "
            "Enable TLS 1.2 and 1.3 and disable older versions.", protocol=protocol)
    return findings


def _host_from_target(value: str) -> str:
    value = (value or "").strip()
    if not value or any(ch.isspace() for ch in value):
        raise ScannerValidationError("Target value must be a hostname or https:// URL.")
    candidate = value if "://" in value else f"https://{value}"
    parts = urlsplit(candidate)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        raise ScannerValidationError("Target value must be a hostname or https:// URL.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScannerValidationError("Invalid port in target URL.") from exc
    if port not in (None, 443) and not (parts.scheme == "http" and port == 80):
        raise ScannerValidationError(f"Only port {PORT} is checked; got {port}.")
    return parts.hostname.lower().rstrip(".")


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else ""


def parse_certificate(der: bytes) -> Dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    return {
        "not_before": cert.not_valid_before_utc,
        "not_after": cert.not_valid_after_utc,
        "subject_cn": _cn(cert.subject),
        "san": list(san),
        "issuer_cn": _cn(cert.issuer),
        "is_self_signed": cert.issuer == cert.subject,
    }


class TlsCertificateScanner(BaseScanner):
    """Performs one TLS handshake and audits the server certificate."""

    slug = "tls-certificate"
    name = "TLS certificate"
    target_kinds = ("domain", "url")
    is_active = False

    def validate(self, target) -> None:
        assert_public_host(_host_from_target(getattr(target, "value", "")))

    def _addresses(self, host: str) -> List[str]:
        # Resolve once; every address must be public. We connect to these IPs
        # (IPv4 first), so a second (rebinding) DNS answer is never used.
        return netguard.connect_order(netguard.public_addresses(host))

    def _handshake(self, host: str, ip: str, verify: bool,
                   ignore_dates: bool = False) -> Tuple[bytes, str]:
        context = ssl.create_default_context(cafile=CA_FILE)
        context.check_hostname = False  # we check the hostname ourselves
        if not verify:
            context.verify_mode = ssl.CERT_NONE
        elif ignore_dates:
            context.verify_flags = context.verify_flags | _NO_CHECK_TIME
        try:
            sock = socket.create_connection((ip, PORT), timeout=CONNECT_TIMEOUT_SECONDS)
        except OSError as exc:
            raise _Unreachable(f"{ip}: {exc}") from exc
        with sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True), tls.version() or ""

    def _connect(self, host: str, ip: str) -> Tuple[Dict[str, Any], str]:
        """Return (certificate data, negotiated protocol).

        An expired or not-yet-valid certificate fails normal verification too.
        In that case the chain is verified again with dates ignored, so a date
        problem is reported once (expiry) and not also as an untrusted chain.
        """
        try:
            try:
                der, protocol = self._handshake(host, ip, verify=True)
                chain_trusted = True
            except ssl.SSLCertVerificationError as exc:
                chain_trusted = False
                if getattr(exc, "verify_code", None) in _DATE_ERRORS:
                    try:
                        self._handshake(host, ip, verify=True, ignore_dates=True)
                        chain_trusted = True
                    except ssl.SSLCertVerificationError:
                        chain_trusted = False
                der, protocol = self._handshake(host, ip, verify=False)
        except _Unreachable:
            raise
        except (OSError, ssl.SSLError) as exc:
            raise ScannerRunError(f"TLS connection to {host}:{PORT} failed: {exc}") from exc
        data = parse_certificate(der)
        data["chain_trusted"] = chain_trusted
        return data, protocol

    def run(self, target, *, scan=None) -> ScanResult:
        host = _host_from_target(target.value)
        errors = []
        for ip in self._addresses(host):
            try:
                cert, protocol = self._connect(host, ip)
                break
            except _Unreachable as exc:
                errors.append(str(exc))
        else:
            raise ScannerRunError(
                f"TLS connection to {host}:{PORT} failed: no address could be reached ("
                + "; ".join(errors) + ")"
            )
        findings = check_tls_certificate(**cert, protocol=protocol, hostname=host)
        return ScanResult(
            findings=findings,
            checks_run=list(CHECKS),
            checks_skipped=[dict(WEAK_SKIPPED)],
            metadata={
                "host": host,
                "ip": ip,
                "port": PORT,
                "protocol": protocol,
                "issuer": cert.get("issuer_cn"),
                "not_after": cert["not_after"].isoformat() if cert.get("not_after") else None,
                "finding_count": len(findings),
            },
        )


scanners.register(TlsCertificateScanner)
