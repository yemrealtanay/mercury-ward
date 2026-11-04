"""Email-security scanner: SPF, DMARC and MTA-STS (passive DNS checks).

The analysis is a pure function (:func:`check_email_security`) that receives
the parsed results from ``checkdmarc``, so it can be tested without DNS.
DKIM cannot be checked without knowing the selector, so it is always reported
as skipped and never as OK.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
from checkdmarc.dmarc import check_dmarc
from checkdmarc.mta_sts import check_mta_sts
from checkdmarc.spf import check_spf

from .base import BaseScanner, FindingData, ScannerValidationError, ScanResult
from .netguard import assert_public_host
from .registry import scanners

DNS_TIMEOUT_SECONDS = 5.0
MAX_SPF_LOOKUPS = 10

CHECKS = ["spf", "dmarc", "mta-sts"]
DKIM_SKIPPED = {
    "check": "dkim",
    "reason": "selector unknown; DKIM cannot be verified without it",
}


def _finding(severity, title, description, *, domain, record_type, observed=None):
    return FindingData(
        severity=severity,
        title=title,
        description=description,
        location=domain,
        evidence={"record_type": record_type, "observed": observed, "domain": domain or None},
    )


def _missing(result: Optional[Dict[str, Any]]) -> bool:
    return not result or (not result.get("valid") and not result.get("record"))


def _spf_findings(spf: Optional[Dict[str, Any]], domain: str) -> List[FindingData]:
    if _missing(spf):
        return [_finding(
            "medium", "Missing SPF record",
            "No SPF record was found, so anyone can send email that appears to come "
            "from this domain.",
            domain=domain, record_type="SPF",
        )]
    record = spf.get("record")
    error = str(spf.get("error") or "")
    if not spf.get("valid"):
        if "multiple" in error.lower():
            return [_finding(
                "medium", "Multiple SPF records",
                "More than one SPF record is published. Receivers treat this as an "
                "error and SPF fails for every message.",
                domain=domain, record_type="SPF", observed=record,
            )]
        return [_finding(
            "medium", "Invalid SPF record",
            f"The SPF record could not be evaluated: {error or 'unknown error'}.",
            domain=domain, record_type="SPF", observed=record,
        )]

    findings: List[FindingData] = []
    all_mechanism = ((spf.get("parsed") or {}).get("all") or "").lower()
    if all_mechanism == "pass":
        findings.append(_finding(
            "high", "SPF record allows any sender (+all)",
            "The SPF record ends with +all, which authorises every server on the "
            "internet to send email for this domain.",
            domain=domain, record_type="SPF", observed=record,
        ))
    elif all_mechanism == "neutral":
        findings.append(_finding(
            "low", "SPF record is neutral for unlisted senders (?all)",
            "?all tells receivers to make no judgement about unlisted servers, so "
            "spoofed mail is not rejected. Use ~all or -all.",
            domain=domain, record_type="SPF", observed=record,
        ))
    lookups = spf.get("dns_lookups")
    if isinstance(lookups, int) and lookups > MAX_SPF_LOOKUPS:
        findings.append(_finding(
            "medium", f"SPF record exceeds {MAX_SPF_LOOKUPS} DNS lookups",
            f"The record needs {lookups} DNS lookups; above {MAX_SPF_LOOKUPS} "
            "receivers return a permanent error and SPF fails.",
            domain=domain, record_type="SPF", observed=record,
        ))
    return findings


def _dmarc_findings(dmarc: Optional[Dict[str, Any]], domain: str) -> List[FindingData]:
    if _missing(dmarc):
        return [_finding(
            "medium", "Missing DMARC record",
            "No DMARC record was found, so receivers have no instruction for mail "
            "that fails SPF/DKIM and spoofing goes unreported.",
            domain=domain, record_type="DMARC",
        )]
    record = dmarc.get("record")
    if not dmarc.get("valid"):
        return [_finding(
            "medium", "Invalid DMARC record",
            f"The DMARC record could not be parsed: {dmarc.get('error') or 'unknown error'}.",
            domain=domain, record_type="DMARC", observed=record,
        )]
    findings: List[FindingData] = []
    tags = dmarc.get("tags") or {}
    policy = str((tags.get("p") or {}).get("value") or "").lower()
    if policy == "none":
        findings.append(_finding(
            "medium", "DMARC policy is p=none",
            "p=none only monitors: spoofed mail is still delivered. Move to "
            "p=quarantine or p=reject once reports look clean.",
            domain=domain, record_type="DMARC", observed=record,
        ))
    if not (tags.get("rua") or {}).get("value"):
        findings.append(_finding(
            "low", "DMARC record has no rua reporting address",
            "Without a rua address you receive no aggregate reports, so abuse of "
            "the domain goes unnoticed.",
            domain=domain, record_type="DMARC", observed=record,
        ))
    return findings


def _mta_sts_findings(mta_sts: Optional[Dict[str, Any]], domain: str) -> List[FindingData]:
    if not mta_sts or not mta_sts.get("valid"):
        return [_finding(
            "low", "Missing MTA-STS policy",
            "Without MTA-STS, mail sent to this domain can be downgraded to an "
            "unencrypted connection by an attacker on the network path.",
            domain=domain, record_type="MTA-STS",
        )]
    mode = str((mta_sts.get("policy") or {}).get("mode") or "").lower()
    if mode == "testing":
        return [_finding(
            "info", "MTA-STS policy is in testing mode",
            "The policy only reports failures; switch to mode: enforce when ready.",
            domain=domain, record_type="MTA-STS", observed=mode,
        )]
    return []


def check_email_security(
    *,
    spf: Optional[Dict[str, Any]] = None,
    dmarc: Optional[Dict[str, Any]] = None,
    mta_sts: Optional[Dict[str, Any]] = None,
    domain: str = "",
) -> List[FindingData]:
    """Return findings for the given checkdmarc results (``None`` = not found)."""
    return (
        _spf_findings(spf, domain)
        + _dmarc_findings(dmarc, domain)
        + _mta_sts_findings(mta_sts, domain)
    )


def has_mx_records(domain: str) -> bool | None:
    """True/False if the domain does/doesn't publish MX records, None if unknown."""
    try:
        answer = dns.resolver.resolve(domain, "MX", lifetime=DNS_TIMEOUT_SECONDS)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except dns.exception.DNSException:
        return None
    # A "null MX" (RFC 7505: "0 .") explicitly means the domain accepts no mail.
    return any(str(r.exchange).rstrip(".") for r in answer)


def _normalise_domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if "://" in value or "/" in value or any(ch.isspace() for ch in value):
        raise ScannerValidationError("Target must be a bare domain such as example.com.")
    return value


class EmailSecurityScanner(BaseScanner):
    """Checks a domain's SPF, DMARC and MTA-STS records."""

    slug = "email-security"
    name = "Email security (SPF, DMARC, MTA-STS)"
    target_kinds = ("domain",)
    is_active = False

    def validate(self, target) -> None:
        domain = _normalise_domain(getattr(target, "value", ""))
        if not domain or "." not in domain:
            raise ScannerValidationError("Target must be a domain such as example.com.")
        assert_public_host(domain)

    def run(self, target, *, scan=None) -> ScanResult:
        domain = _normalise_domain(target.value)
        checks_run = list(CHECKS)
        skipped = [dict(DKIM_SKIPPED)]

        spf = check_spf(domain, timeout=DNS_TIMEOUT_SECONDS)
        dmarc = check_dmarc(domain, timeout=DNS_TIMEOUT_SECONDS)

        # checkdmarc downloads the MTA-STS policy from https://mta-sts.<domain>
        # itself, outside safe_get. Make sure that host is not internal first.
        mta_sts = None
        has_mx = has_mx_records(domain)
        if has_mx is False:
            # MTA-STS only protects inbound mail; without MX the domain receives
            # no email, so reporting it as missing would be a false positive.
            checks_run.remove("mta-sts")
            skipped.append({"check": "mta-sts", "reason": "domain has no MX records (does not receive email)"})
            mta_sts = "skipped"
        if mta_sts is None:
            try:
                assert_public_host(f"mta-sts.{domain}")
            except ScannerValidationError as exc:
                if "could not be resolved" not in str(exc):
                    checks_run.remove("mta-sts")
                    skipped.append({"check": "mta-sts", "reason": f"policy host not public: {exc}"})
                    mta_sts = "skipped"
        if mta_sts is None:
            mta_sts = check_mta_sts(domain, timeout=DNS_TIMEOUT_SECONDS)

        findings = check_email_security(
            spf=spf, dmarc=dmarc, mta_sts=None if mta_sts == "skipped" else mta_sts,
            domain=domain,
        )
        if mta_sts == "skipped":
            findings = [f for f in findings if f.evidence.get("record_type") != "MTA-STS"]

        return ScanResult(
            findings=findings,
            checks_run=checks_run,
            checks_skipped=skipped,
            metadata={
                "domain": domain,
                "spf_record": (spf or {}).get("record"),
                "dmarc_record": (dmarc or {}).get("record"),
                "has_mx": has_mx,
                "finding_count": len(findings),
            },
        )


scanners.register(EmailSecurityScanner)
