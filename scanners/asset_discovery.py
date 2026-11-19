"""Passive asset discovery via certificate transparency (crt.sh + Cert Spotter).

Two independent CT sources are queried and merged: crt.sh is free but often
slow, returns gateway errors, and under load can even answer 200 with an empty
list; Cert Spotter (SSLMate) is used alongside it. A failed source is reported
in the coverage section; only if every source fails is the scan marked failed.

The parsing of CT entries is a pure function so it can be tested without
network access. The scanner only fetches via ``netguard.safe_get`` and resolves
names via ``netguard.resolve_host``; it never opens a connection to the
discovered hosts.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .base import (
    BaseScanner,
    FindingData,
    ScanResult,
    ScannerRunError,
    ScannerValidationError,
)
from .netguard import assert_public_host, is_public_ip, resolve_host, safe_get
from .registry import scanners

#: Maximum hostnames retained from a single discovery run.
MAX_HOSTNAMES = 500

#: CT sources are free public services that often return transient errors.
RETRY_STATUSES = {502, 503, 504, 429}
RETRY_DELAYS_SECONDS = (3, 8)
#: CT answers for big domains can be several MB; a truncated JSON list would
#: silently look like "fewer hostnames", so an oversized answer fails the source.
CT_MAX_BYTES = 25_000_000

#: Cert Spotter returns results in pages (cursor = id of the last issuance).
CERTSPOTTER_MAX_PAGES = 10
CT_SOURCES = ("crt.sh", "certspotter")

#: Checks reported in the coverage section.
CHECKS = ["certificate-transparency", "dns-resolution"]

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = [
    "asset-discovery.hosts-discovered",
    "asset-discovery.non-prod-host-exposed",
]

#: Always skipped – this is passive discovery only.
BRUTEFORCE_SKIPPED = {
    "check": "subdomain-bruteforce",
    "reason": "not performed (passive discovery only)",
}

#: Keywords that suggest a non-production host.
NON_PROD_KEYWORDS = (
    "dev",
    "test",
    "staging",
    "stage",
    "uat",
    "beta",
    "old",
    "backup",
    "admin",
)

_HOSTNAME_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def parse_ct_entries(entries: Any, root_domain: str) -> List[str]:
    """Return sorted unique hostnames that belong to ``root_domain``.

    ``entries`` is the list of dicts returned by the crt.sh JSON API.
    ``name_value`` may contain multiple names separated by newlines.
    Wildcards are stripped (``*.`` prefix removed). Names outside the root
    domain and invalid hostnames are dropped.
    """
    root = (root_domain or "").strip().lower().rstrip(".")
    if not root:
        return []
    seen: set[str] = set()
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        raw = entry.get("name_value") or ""
        if not isinstance(raw, str):
            continue
        for part in raw.splitlines():
            name = part.strip().lower()
            if name.startswith("*."):
                name = name[2:]
            name = name.rstrip(".")
            if not name or not _HOSTNAME_RE.match(name):
                continue
            if name == root or name.endswith("." + root):
                seen.add(name)
    return sorted(seen)


_TOKEN_SPLIT_RE = re.compile(r"[-_]")
_TRAILING_DIGITS_RE = re.compile(r"\d+$")


def _is_non_prod(hostname: str) -> bool:
    """True if a label token is a non-production keyword.

    Matches whole tokens only (labels split on "-" and "_", trailing digits
    ignored), so ``dev``, ``dev2``, ``api-dev`` and ``test-api`` match but
    ``device``, ``latest``, ``gold`` and ``backstage`` do not.
    """
    for label in hostname.lower().split("."):
        for token in _TOKEN_SPLIT_RE.split(label):
            token = _TRAILING_DIGITS_RE.sub("", token)
            if token in NON_PROD_KEYWORDS:
                return True
    return False


def _get_with_retry(url: str, source: str):
    """GET ``url`` via safe_get, retrying transient errors. Returns (data, attempts)."""
    response = None
    attempts = 0
    for delay in (*RETRY_DELAYS_SECONDS, None):
        attempts += 1
        try:
            response = safe_get(url, timeout=20, max_bytes=CT_MAX_BYTES, total_seconds=60)
        except Exception as exc:  # noqa: BLE001 – surface any fetch failure
            if delay is None:
                raise ScannerRunError(
                    f"{source} request failed after {attempts} attempt(s): {exc}"
                ) from exc
            time.sleep(delay)
            continue
        if response.status_code in RETRY_STATUSES and delay is not None:
            response.close()
            time.sleep(delay)
            continue
        break
    if response.status_code != 200:
        response.close()
        raise ScannerRunError(
            f"{source} returned HTTP {response.status_code} after {attempts} attempt(s)."
        )
    if getattr(response, "truncated", False) is True:
        raise ScannerRunError(
            f"{source} response is larger than {CT_MAX_BYTES} bytes; not parsed partially."
        )
    try:
        data = response.json()
    except (json.JSONDecodeError, ValueError) as exc:
        raise ScannerRunError(f"{source} response was not valid JSON: {exc}") from exc
    finally:
        response.close()
    if not isinstance(data, list):
        raise ScannerRunError(f"{source} response was not a JSON list.")
    return data, attempts


def fetch_crtsh(domain: str) -> List[str]:
    url = f"https://crt.sh/?q={quote('%.' + domain)}&output=json"
    entries, _attempts = _get_with_retry(url, "crt.sh")
    return parse_ct_entries(entries, domain)


def fetch_certspotter(domain: str) -> List[str]:
    """Hostnames from SSLMate Cert Spotter (unauthenticated API, paginated)."""
    names: set[str] = set()
    after = None
    for _page in range(CERTSPOTTER_MAX_PAGES):
        url = (
            "https://api.certspotter.com/v1/issuances?domain="
            f"{quote(domain)}&include_subdomains=true&expand=dns_names"
        )
        if after:
            url += f"&after={quote(str(after))}"
        issuances, _attempts = _get_with_retry(url, "certspotter")
        if not issuances:
            break
        entries = [
            {"name_value": "\n".join(i.get("dns_names") or [])}
            for i in issuances
            if isinstance(i, dict)
        ]
        names.update(parse_ct_entries(entries, domain))
        last = issuances[-1]
        after = last.get("id") if isinstance(last, dict) else None
        if not after:
            break
    return sorted(names)


FETCHERS = {"crt.sh": "fetch_crtsh", "certspotter": "fetch_certspotter"}


class AssetDiscoveryScanner(BaseScanner):
    """Discovers hostnames for a domain from certificate transparency logs."""

    slug = "asset-discovery"
    name = "Passive asset discovery (certificate transparency)"
    target_kinds = ("domain",)
    is_active = False

    def validate(self, target) -> None:
        value = (getattr(target, "value", "") or "").strip()
        if not value:
            raise ScannerValidationError("Target value is empty.")
        if any(ch.isspace() for ch in value):
            raise ScannerValidationError("Target value must not contain whitespace.")
        if "://" in value:
            raise ScannerValidationError("Asset discovery expects a bare domain.")
        assert_public_host(value)

    def run(self, target, *, scan=None) -> ScanResult:
        domain = target.value.strip().lower().rstrip(".")
        module = globals()

        sources_by_host: Dict[str, List[str]] = {}
        source_status: Dict[str, str] = {}
        checks_skipped: List[Dict[str, str]] = [dict(BRUTEFORCE_SKIPPED)]
        for source in CT_SOURCES:
            try:
                found = module[FETCHERS[source]](domain)
            except ScannerRunError as exc:
                source_status[source] = f"failed: {exc}"
                checks_skipped.append(
                    {"check": f"certificate-transparency:{source}", "reason": f"source unavailable: {exc}"}
                )
                continue
            source_status[source] = f"ok ({len(found)} names)"
            for hostname in found:
                sources_by_host.setdefault(hostname, []).append(source)

        if not any(status.startswith("ok") for status in source_status.values()):
            raise ScannerRunError(
                "All certificate transparency sources failed: "
                + "; ".join(f"{k}: {v}" for k, v in source_status.items())
            )

        hostnames = sorted(sources_by_host)
        capped = False
        if len(hostnames) > MAX_HOSTNAMES:
            hostnames = hostnames[:MAX_HOSTNAMES]
            capped = True

        assets: List[Dict[str, Any]] = []
        non_prod_findings: List[FindingData] = []

        for hostname in hostnames:
            ips: List[str] = []
            try:
                ips = list(resolve_host(hostname))
            except Exception:  # noqa: BLE001 – unresolvable names are kept
                ips = []
            public = bool(ips) and all(is_public_ip(ip) for ip in ips)
            source_label = ",".join(sources_by_host[hostname])
            assets.append(
                {
                    "hostname": hostname,
                    "ip_addresses": ips,
                    "is_public": public,
                    "source": source_label,
                }
            )
            if public and _is_non_prod(hostname):
                non_prod_findings.append(
                    FindingData(
                        code="asset-discovery.non-prod-host-exposed",
                        severity="low",
                        title=f"Possible non-production host exposed: {hostname}",
                        description=(
                            "This hostname contains a keyword commonly used for "
                            "non-production systems and resolves to a public IP. "
                            "Test and staging systems are often less protected than "
                            "the live site; confirm it is meant to be public."
                        ),
                        location=hostname,
                        evidence={"hostname": hostname, "ip_addresses": ips, "source": source_label},
                    )
                )

        findings: List[FindingData] = [
            FindingData(
                code="asset-discovery.hosts-discovered",
                severity="info",
                title=f"Discovered {len(assets)} hostname(s) via certificate transparency",
                description=(
                    "Hostnames were extracted from public certificate transparency "
                    "logs and resolved (DNS only). Only names that have appeared in a "
                    "public TLS certificate are found; hosts without certificates are "
                    "not listed here."
                ),
                location=domain,
                evidence={
                    "hostname_count": len(assets),
                    "capped": capped,
                    "sources": source_status,
                },
            )
        ]
        findings.extend(non_prod_findings)

        if capped:
            checks_skipped.append(
                {"check": "asset-discovery-complete", "reason": "result capped at 500 hostnames"}
            )

        return ScanResult(
            findings=findings,
            checks_run=list(CHECKS),
            checks_skipped=checks_skipped,
            metadata={
                "domain": domain,
                "hostname_count": len(assets),
                "capped": capped,
                "sources": source_status,
            },
            assets=assets,
        )


scanners.register(AssetDiscoveryScanner)
