"""Email-security scanner: SPF, DMARC and MTA-STS (passive DNS checks).

The analysis is a pure function (:func:`check_email_security`) that receives
the parsed results from ``checkdmarc``, so it can be tested without DNS.
DKIM cannot be checked without knowing the selector, so it is always reported
as skipped and never as OK.

Aliases (CNAME): a hostname that is a CNAME cannot have TXT records of its
own (a CNAME cannot sit next to other records), so asking for its SPF record
only finds whatever the alias target publishes, and "SPF missing" would be a
false alarm about something its owner cannot add. For such a hostname the
checks run on its organisational domain (``app.example.co.uk`` ->
``example.co.uk``, from the bundled public suffix list, no network):

* every SPF, DMARC and MTA-STS finding is about the organisational domain,
  its ``location`` is that domain and its description says so;
* the scan's ``metadata["notes"]`` explains this for the technical report,
  including whether the organisational domain's DMARC policy covers
  subdomains (``sp=``, or ``p=`` without ``sp=``, is quarantine or reject),
  in which case no SPF record is needed on the alias.

SPF missing while DMARC is enforced: when the checked domain has no SPF record
but its DMARC policy is quarantine or reject (for an alias: both the
organisational domain's own policy and its policy for subdomains), mail that
fakes the domain is already sent to spam or rejected. The remaining risk is
that the domain's real mail lands in spam, so the finding is the low
``email-security.spf-missing-dmarc-enforced`` instead of ``spf-missing``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
from checkdmarc.dmarc import check_dmarc
from checkdmarc.spf import check_spf
from checkdmarc.utils import get_base_domain

from .base import BaseScanner, FindingData, ScannerRunError, ScannerValidationError, ScanResult
from .netguard import assert_public_host, safe_get
from .registry import scanners

DNS_TIMEOUT_SECONDS = 5.0
MAX_SPF_LOOKUPS = 10

CHECKS = ["spf", "dmarc", "mta-sts"]
#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = [
    "email-security.spf-missing",
    "email-security.spf-missing-dmarc-enforced",
    "email-security.spf-multiple-records",
    "email-security.spf-invalid",
    "email-security.spf-allows-all",
    "email-security.spf-neutral-all",
    "email-security.spf-too-many-lookups",
    "email-security.dmarc-missing",
    "email-security.dmarc-invalid",
    "email-security.dmarc-policy-none",
    "email-security.dmarc-no-rua",
    "email-security.mta-sts-missing",
    "email-security.mta-sts-mode-none",
    "email-security.mta-sts-testing",
]

DKIM_SKIPPED = {
    "check": "dkim",
    "reason": "selector unknown; DKIM cannot be verified without it",
}


def _finding(code, severity, title, description, *, domain, record_type, observed=None):
    return FindingData(
        code=f"email-security.{code}",
        severity=severity,
        title=title,
        description=description,
        location=domain,
        evidence={"record_type": record_type, "observed": observed, "domain": domain or None},
    )


def _for_organisational_domain(finding: FindingData, alias: str, domain: str) -> FindingData:
    """Say in the finding that it is about the organisational domain of ``alias``."""
    finding.title = f"{finding.title} on {domain}"
    finding.description = (
        f"{finding.description} This is about {domain}, the organisational domain of "
        f"{alias}: {alias} is an alias (CNAME) and cannot have its own email records, "
        f"so {domain} was checked instead."
    )
    finding.evidence = {**(finding.evidence or {}), "checked_for": alias}
    return finding


def _missing(result: Optional[Dict[str, Any]]) -> bool:
    return not result or (not result.get("valid") and not result.get("record"))


def _spf_findings(spf: Optional[Dict[str, Any]], domain: str,
                  dmarc_enforced: bool = False) -> List[FindingData]:
    if _missing(spf) and dmarc_enforced:
        return [_finding(
            "spf-missing-dmarc-enforced", "low", "Missing SPF record (DMARC is enforced)",
            "No SPF record was found. The DMARC policy is quarantine or reject, so mail "
            "that fakes this domain is already sent to spam or rejected; without SPF, "
            "the domain's real mail is more likely to land in spam.",
            domain=domain, record_type="SPF",
        )]
    if _missing(spf):
        return [_finding(
            "spf-missing", "medium", "Missing SPF record",
            "No SPF record was found, so anyone can send email that appears to come "
            "from this domain.",
            domain=domain, record_type="SPF",
        )]
    record = spf.get("record")
    error = str(spf.get("error") or "")
    if not spf.get("valid"):
        if "multiple" in error.lower():
            return [_finding(
                "spf-multiple-records", "medium", "Multiple SPF records",
                "More than one SPF record is published. Receivers treat this as an "
                "error and SPF fails for every message.",
                domain=domain, record_type="SPF", observed=record,
            )]
        return [_finding(
            "spf-invalid", "medium", "Invalid SPF record",
            f"The SPF record could not be evaluated: {error or 'unknown error'}.",
            domain=domain, record_type="SPF", observed=record,
        )]

    findings: List[FindingData] = []
    all_mechanism = ((spf.get("parsed") or {}).get("all") or "").lower()
    if all_mechanism == "pass":
        findings.append(_finding(
            "spf-allows-all", "high", "SPF record allows any sender (+all)",
            "The SPF record ends with +all, which authorises every server on the "
            "internet to send email for this domain.",
            domain=domain, record_type="SPF", observed=record,
        ))
    elif all_mechanism == "neutral":
        findings.append(_finding(
            "spf-neutral-all", "low", "SPF record is neutral for unlisted senders (?all)",
            "?all tells receivers to make no judgement about unlisted servers, so "
            "spoofed mail is not rejected. Use ~all or -all.",
            domain=domain, record_type="SPF", observed=record,
        ))
    lookups = spf.get("dns_lookups")
    if isinstance(lookups, int) and lookups > MAX_SPF_LOOKUPS:
        findings.append(_finding(
            "spf-too-many-lookups", "medium", f"SPF record exceeds {MAX_SPF_LOOKUPS} DNS lookups",
            f"The record needs {lookups} DNS lookups; above {MAX_SPF_LOOKUPS} "
            "receivers return a permanent error and SPF fails.",
            domain=domain, record_type="SPF", observed=record,
        ))
    return findings


def _dmarc_findings(dmarc: Optional[Dict[str, Any]], domain: str) -> List[FindingData]:
    if _missing(dmarc):
        return [_finding(
            "dmarc-missing", "medium", "Missing DMARC record",
            "No DMARC record was found, so receivers have no instruction for mail "
            "that fails SPF/DKIM and spoofing goes unreported.",
            domain=domain, record_type="DMARC",
        )]
    record = dmarc.get("record")
    if not dmarc.get("valid"):
        return [_finding(
            "dmarc-invalid", "medium", "Invalid DMARC record",
            f"The DMARC record could not be parsed: {dmarc.get('error') or 'unknown error'}.",
            domain=domain, record_type="DMARC", observed=record,
        )]
    findings: List[FindingData] = []
    tags = dmarc.get("tags") or {}
    policy = str((tags.get("p") or {}).get("value") or "").lower()
    if policy == "none":
        findings.append(_finding(
            "dmarc-policy-none", "medium", "DMARC policy is p=none",
            "p=none only monitors: spoofed mail is still delivered. Move to "
            "p=quarantine or p=reject once reports look clean.",
            domain=domain, record_type="DMARC", observed=record,
        ))
    if not (tags.get("rua") or {}).get("value"):
        findings.append(_finding(
            "dmarc-no-rua", "low", "DMARC record has no rua reporting address",
            "Without a rua address you receive no aggregate reports, so abuse of "
            "the domain goes unnoticed.",
            domain=domain, record_type="DMARC", observed=record,
        ))
    return findings


class MtaStsUnavailable(Exception):
    """MTA-STS could not be checked safely; reported as skipped, never as OK."""


MTA_STS_MAX_BYTES = 64 * 1024


def parse_mta_sts_policy(text: str) -> Dict[str, Any]:
    """Parse an RFC 8461 policy file (``key: value`` lines, ``mx`` repeats)."""
    policy: Dict[str, Any] = {"mx": []}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            policy["mx"].append(value)
        else:
            policy[key] = value
    return policy


def check_mta_sts(domain: str, timeout: float = DNS_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Check MTA-STS ourselves instead of via checkdmarc.

    1. ``_mta-sts.<domain>`` TXT record (DNS only). None -> not deployed.
    2. Policy from ``https://mta-sts.<domain>/.well-known/mta-sts.txt`` through
       ``safe_get``: DNS-pinned, public addresses only, no redirects (RFC 8461),
       64 KB cap. checkdmarc fetched it with its own resolver, which re-resolved
       the name after our check (DNS rebinding).

    Raises MtaStsUnavailable when the check cannot be completed safely.
    """
    try:
        answers = dns.resolver.resolve(f"_mta-sts.{domain}", "TXT", lifetime=timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"valid": False, "error": "no _mta-sts TXT record"}
    except dns.exception.DNSException as exc:
        raise MtaStsUnavailable(f"DNS lookup for _mta-sts failed: {exc}") from exc
    records = [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
    sts = [r for r in records if r.replace(" ", "").lower().startswith("v=stsv1")]
    if not sts:
        return {"valid": False, "error": "no v=STSv1 TXT record"}
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        resp = safe_get(url, max_bytes=MTA_STS_MAX_BYTES, follow_redirects=False)
    except ScannerValidationError as exc:
        raise MtaStsUnavailable(f"policy host not public or not resolvable: {exc}") from exc
    except ScannerRunError as exc:
        raise MtaStsUnavailable(f"policy download failed: {exc}") from exc
    if resp.status_code != 200:
        return {"valid": False, "record": sts[0],
                "error": f"policy returned HTTP {resp.status_code} (redirects are not allowed)"}
    policy = parse_mta_sts_policy(resp.content.decode("utf-8", "replace"))
    valid = (policy.get("version") == "STSv1"
             and policy.get("mode") in {"enforce", "testing", "none"}
             and bool(policy.get("max_age")))
    return {"valid": valid, "record": sts[0], "policy": policy,
            "error": None if valid else "policy file is invalid"}


def _mta_sts_findings(mta_sts: Optional[Dict[str, Any]], domain: str) -> List[FindingData]:
    if not mta_sts or not mta_sts.get("valid"):
        return [_finding(
            "mta-sts-missing", "low", "Missing MTA-STS policy",
            "Without MTA-STS, mail sent to this domain can be downgraded to an "
            "unencrypted connection by an attacker on the network path.",
            domain=domain, record_type="MTA-STS",
        )]
    mode = str((mta_sts.get("policy") or {}).get("mode") or "").lower()
    if mode == "none":
        return [_finding(
            "mta-sts-mode-none", "low", "MTA-STS policy is disabled (mode: none)",
            "The policy exists but tells senders not to enforce TLS, so it gives no "
            "protection.",
            domain=domain, record_type="MTA-STS", observed=mode,
        )]
    if mode == "testing":
        return [_finding(
            "mta-sts-testing", "info", "MTA-STS policy is in testing mode",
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
    mta_sts_checked: bool = True,
    alias: str = "",
) -> List[FindingData]:
    """Return findings for the given results (``None`` = not found).

    ``mta_sts_checked=False`` means MTA-STS was skipped: no finding either way.
    ``alias``: the scanned hostname when it is a CNAME and ``domain`` is its
    organisational domain; every finding then says it is about ``domain``.
    """
    findings = (_spf_findings(spf, domain, dmarc_enforced(dmarc, alias=bool(alias)
                                                           and alias != domain))
                + _dmarc_findings(dmarc, domain))
    if mta_sts_checked:
        findings += _mta_sts_findings(mta_sts, domain)
    if alias and alias != domain:
        findings = [_for_organisational_domain(f, alias, domain) for f in findings]
    return findings


#: DMARC policies that make receivers act on mail that fails the check.
ENFORCING_POLICIES = frozenset({"quarantine", "reject"})


def domain_policy(dmarc: Optional[Dict[str, Any]]) -> str:
    """The DMARC policy of the domain itself (``p=``), ``""`` if no valid record."""
    if not dmarc or not dmarc.get("valid"):
        return ""
    return str(((dmarc.get("tags") or {}).get("p") or {}).get("value") or "").lower()


def dmarc_enforced(dmarc: Optional[Dict[str, Any]], *, alias: bool = False) -> bool:
    """True if DMARC already stops mail that fakes the checked domain.

    The domain's own policy (``p=``) must be quarantine or reject. For an
    alias, checked on its organisational domain, the policy for subdomains
    must be too: the finding is about the organisational domain and the
    scanned hostname is one of its subdomains.
    """
    if domain_policy(dmarc) not in ENFORCING_POLICIES:
        return False
    return not alias or subdomain_policy(dmarc) in ENFORCING_POLICIES


def subdomain_policy(dmarc: Optional[Dict[str, Any]]) -> str:
    """The DMARC policy for subdomains (``sp=``, else ``p=``), ``""`` if no valid record."""
    if not dmarc or not dmarc.get("valid"):
        return ""
    tags = dmarc.get("tags") or {}
    for name in ("sp", "p"):
        value = str((tags.get(name) or {}).get("value") or "").lower()
        if value:
            return value
    return ""


def alias_note(alias: str, target: str, domain: str, dmarc: Optional[Dict[str, Any]],
               spf: Optional[Dict[str, Any]] = None) -> str:
    """The technical report's note for a CNAME hostname checked on ``domain``.

    ``spf``: the SPF result of ``domain``. When it is missing the note says
    that the SPF finding below is about ``domain`` itself, not the alias.
    """
    note = (f"{alias} is an alias (CNAME) of {target}, so it cannot have its own TXT "
            f"records (SPF, DMARC). Its e-mail records were checked on its "
            f"organisational domain {domain} instead.")
    policy = subdomain_policy(dmarc)
    if policy in ENFORCING_POLICIES:
        return (f"{note} The DMARC record of {domain} covers its subdomains (policy for "
                f"subdomains: {policy}), so mail claiming to come from {alias} that fails "
                f"the check is {'rejected' if policy == 'reject' else 'sent to spam'}; "
                + (f"no SPF record is needed on the alias {alias}; the SPF finding below "
                   f"is about {domain} itself."
                   if spf is not None and _missing(spf) else
                   f"no SPF record is needed on {alias}, and none is reported as missing."))
    if policy:
        return (f"{note} The DMARC record of {domain} applies to its subdomains, but its "
                f"policy for subdomains is {policy}, so it does not stop mail claiming to "
                f"come from {alias}. Any finding below is about {domain}.")
    return f"{note} Any finding below is about {domain}."


def cname_target(hostname: str) -> str:
    """The CNAME target of ``hostname`` (no trailing dot), ``""`` if it is not an alias.

    A failed lookup counts as "not an alias": the hostname is then checked
    itself, as before.
    """
    try:
        answer = dns.resolver.resolve(hostname, "CNAME", lifetime=DNS_TIMEOUT_SECONDS)
    except dns.exception.DNSException:
        return ""
    for record in answer:
        target = str(getattr(record, "target", "")).rstrip(".").lower()
        if target:
            return target
    return ""


def organisational_domain(hostname: str) -> str:
    """``app.example.co.uk`` -> ``example.co.uk`` (bundled public suffix list, no network)."""
    return (get_base_domain(hostname) or hostname).lower().rstrip(".")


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
        hostname = _normalise_domain(target.value)
        checks_run = list(CHECKS)
        skipped = [dict(DKIM_SKIPPED)]
        notes: List[str] = []

        # An alias cannot have records of its own: check its organisational domain.
        alias_of = cname_target(hostname)
        domain = hostname
        if alias_of:
            org = organisational_domain(hostname)
            if org and org != hostname:
                domain = org

        spf = check_spf(domain, timeout=DNS_TIMEOUT_SECONDS)
        dmarc = check_dmarc(domain, timeout=DNS_TIMEOUT_SECONDS)

        mta_sts: Optional[Dict[str, Any]] = None
        mta_skip_reason: Optional[str] = None
        has_mx = has_mx_records(domain)
        if has_mx is False:
            # MTA-STS only protects inbound mail; without MX the domain receives
            # no email, so reporting it as missing would be a false positive.
            mta_skip_reason = "domain has no MX records (does not receive email)"
        else:
            try:
                mta_sts = check_mta_sts(domain, timeout=DNS_TIMEOUT_SECONDS)
            except MtaStsUnavailable as exc:
                mta_skip_reason = str(exc)
        if mta_skip_reason:
            checks_run.remove("mta-sts")
            skipped.append({"check": "mta-sts", "reason": mta_skip_reason})

        findings = check_email_security(
            spf=spf, dmarc=dmarc, mta_sts=mta_sts, domain=domain,
            mta_sts_checked=mta_skip_reason is None,
            alias=hostname if domain != hostname else "",
        )
        if domain != hostname:
            notes.append(alias_note(hostname, alias_of, domain, dmarc, spf))

        return ScanResult(
            findings=findings,
            checks_run=checks_run,
            checks_skipped=skipped,
            metadata={
                "domain": hostname,
                "alias_of": alias_of or None,
                "checked_domain": domain,
                "notes": notes,
                "spf_record": (spf or {}).get("record"),
                "dmarc_record": (dmarc or {}).get("record"),
                "has_mx": has_mx,
                "finding_count": len(findings),
            },
        )


scanners.register(EmailSecurityScanner)
