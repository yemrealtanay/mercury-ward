"""``manage.py update_cve_data [--output FILE] [--product ID ...]``

Maintainer-only: rebuilds the local known-vulnerability data
(``scanners/data/cve/cve-data.json``) for the passive ``software-versions``
scanner from two public sources:

* NVD API 2.0 (``services.nvd.nist.gov/rest/json/cves/2.0``), one query per
  CPE in ``scanners.software_versions.PRODUCTS`` (``virtualMatchString``),
  paged with ``resultsPerPage``/``startIndex``;
* the CISA Known Exploited Vulnerabilities catalogue (``kev`` flags).

Only product names (fixed CPE strings) are sent; never a scan target or
anything a scan found. The scanner and the worker never call this command;
they only read the file it writes.

Why not ``netguard.safe_get``: that function is the gate for scanner traffic
to user-supplied targets. This command talks only to the two fixed official
hosts in :data:`ALLOWED_HOSTS` over HTTPS with certificate checks, and NVD
needs an ``apiKey`` request header, which ``safe_get`` does not send.

Rate limits (NVD): without a key 5 requests per 30 s, with ``NVD_API_KEY``
50 per 30 s; the command waits :data:`DELAY_NO_KEY` / :data:`DELAY_WITH_KEY`
seconds between requests and backs off on 403/429/503. Each request has a
timeout and a size cap.

The new file is validated with the scanner's own loader before it replaces
the old one (written to a temporary file, then renamed). Hand-maintained
``unsupported_branches`` are copied over from the current file.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from django.core.management.base import BaseCommand, CommandError

from scanners import cve_data
from scanners.software_versions import PRODUCTS
from scanners.versions import InvalidVersion, Version

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
ALLOWED_HOSTS = {"services.nvd.nist.gov", "www.cisa.gov"}

RESULTS_PER_PAGE = 2000
DELAY_NO_KEY = 6.5
DELAY_WITH_KEY = 0.7
TIMEOUT_SECONDS = 60
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_PAGES_PER_CPE = 50
RETRIES = 4
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
USER_AGENT = "Mercuryward-update_cve_data/1.0"

#: CVEs NVD files under a product CPE that the passive scanner must not match
#: (hand-maintained, with the reason). IIS: flaws in the FTP and SMTP services
#: that ship with IIS, not in the web server the ``Server`` header names.
EXCLUDED_CVES: Dict[str, Dict[str, str]] = {
    "microsoft-iis": {
        "CVE-2002-0073": "IIS FTP service",
        "CVE-2002-1790": "IIS SMTP service",
        "CVE-2009-2521": "IIS FTP service",
        "CVE-2010-3972": "IIS FTP service (ftpsvc.dll)",
    },
}

#: CVSS metric keys in NVD 2.0, best first.
_CVSS_KEYS = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
              ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0"))
_BOUND_KEYS = {
    "versionStartIncluding": "start_including",
    "versionStartExcluding": "start_excluding",
    "versionEndIncluding": "end_including",
    "versionEndExcluding": "end_excluding",
}


class FetchError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Parsing (pure, tested without network)
# ---------------------------------------------------------------------------

def parse_kev(data: Any) -> Set[str]:
    """CVE ids from the CISA KEV JSON feed."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FetchError("KEV feed has no 'vulnerabilities' list")
    ids = set()
    for item in data["vulnerabilities"]:
        cve = item.get("cveID") if isinstance(item, dict) else None
        if isinstance(cve, str) and cve_data.CVE_ID_RE.match(cve):
            ids.add(cve)
    return ids


def _cvss(metrics: Any) -> Tuple[Optional[float], Optional[str]]:
    if not isinstance(metrics, dict):
        return None, None
    for key, version in _CVSS_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        primary = [e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"]
        for entry in primary or entries:
            score = (entry.get("cvssData") or {}).get("baseScore") if isinstance(entry, dict) else None
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                return float(score), version
    return None, None


def _criteria_version(criteria: str, prefix: str) -> Optional[str]:
    """Version (+ update) from ``cpe:2.3:a:vendor:product:<version>:<update>:...``.

    Returns ``""`` for ``*``/``-`` (range given by bounds) and ``None`` if the
    criteria is for another product or cannot be read.
    """
    if not criteria.startswith(prefix + ":"):
        return None
    fields = criteria[len(prefix) + 1:].split(":")
    version = fields[0] if fields else ""
    update = fields[1] if len(fields) > 1 else "*"
    if version in ("*", "-", ""):
        return ""
    version = version.replace("\\", "")
    if update not in ("*", "-", ""):
        version = f"{version}-{update.replace(chr(92), '')}"
    return version


def _range_from_match(match: Dict[str, Any], prefix: str) -> Optional[Dict[str, str]]:
    if not isinstance(match, dict) or match.get("vulnerable") is not True:
        return None
    criteria = match.get("criteria")
    if not isinstance(criteria, str):
        return None
    exact = _criteria_version(criteria, prefix)
    if exact is None:
        return None
    if exact:
        affected = {"exact": exact}
    else:
        affected = {new: match[old] for old, new in _BOUND_KEYS.items()
                    if isinstance(match.get(old), str) and match.get(old)}
        if not affected:
            return None  # "every version": too broad to be useful
    try:
        for value in affected.values():
            Version(value)
    except InvalidVersion:
        return None
    return affected


def _iter_cpe_matches(configurations: Any) -> Iterable[Dict[str, Any]]:
    if not isinstance(configurations, list):
        return
    for config in configurations:
        for node in (config or {}).get("nodes", []) if isinstance(config, dict) else []:
            for match in (node or {}).get("cpeMatch", []) if isinstance(node, dict) else []:
                yield match


def parse_nvd_page(data: Any, prefix: str, kev_ids: Set[str]) -> Tuple[List[Dict[str, Any]], int]:
    """Vulnerabilities for one CPE prefix from an NVD 2.0 page.

    Returns ``(entries, skipped)`` where ``skipped`` counts CVEs without any
    usable affected range (rejected, every-version or unreadable versions).
    """
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FetchError("NVD answer has no 'vulnerabilities' list")
    entries, skipped = [], 0
    for wrapper in data["vulnerabilities"]:
        cve = wrapper.get("cve") if isinstance(wrapper, dict) else None
        if not isinstance(cve, dict):
            skipped += 1
            continue
        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not cve_data.CVE_ID_RE.match(cve_id):
            skipped += 1
            continue
        if str(cve.get("vulnStatus", "")).lower() == "rejected":
            skipped += 1
            continue
        ranges: List[Dict[str, str]] = []
        for match in _iter_cpe_matches(cve.get("configurations")):
            affected = _range_from_match(match, prefix)
            if affected and affected not in ranges:
                ranges.append(affected)
        if not ranges:
            skipped += 1
            continue
        _check_range_count(cve_id, ranges)
        score, version = _cvss(cve.get("metrics"))
        entries.append({"cve": cve_id, "cvss": score, "cvss_version": version,
                        "kev": cve_id in kev_ids, "affected": ranges})
    return entries, skipped


def _check_range_count(cve_id: str, ranges: List[Dict[str, str]]) -> None:
    """Fail instead of cutting ranges: a dropped range would hide affected versions."""
    if len(ranges) > cve_data.MAX_RANGES_PER_VULN:
        raise FetchError(f"{cve_id} has {len(ranges)} affected ranges, more than the "
                         f"loader allows ({cve_data.MAX_RANGES_PER_VULN})")


def merge_entries(entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per CVE (ranges from several CPEs joined), sorted by id."""
    merged: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        current = merged.get(entry["cve"])
        if current is None:
            merged[entry["cve"]] = {**entry, "affected": list(entry["affected"])}
            continue
        for affected in entry["affected"]:
            if affected not in current["affected"]:
                current["affected"].append(affected)
        _check_range_count(entry["cve"], current["affected"])
    return [merged[key] for key in sorted(merged)]


# ---------------------------------------------------------------------------
# Network (maintainer only)
# ---------------------------------------------------------------------------

def make_session():  # pragma: no cover - replaced in tests
    import requests

    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session


class Fetcher:
    """GET JSON from the allowed hosts with timeout, size cap and backoff."""

    def __init__(self, session, *, api_key: str = "",
                 sleep: Optional[Callable[[float], None]] = None,
                 log: Callable[[str], None] = lambda _m: None) -> None:
        self.session = session
        self.api_key = api_key
        self.sleep = sleep or (lambda seconds: time.sleep(seconds))
        self.log = log
        self.delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
        self._last = 0.0

    def get_json(self, url: str, params: Optional[Dict[str, Any]] = None, *, nvd: bool) -> Any:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
            raise FetchError(f"refusing to fetch {url}: not an allowed host")
        headers = {"Accept": "application/json"}
        if nvd and self.api_key:
            headers["apiKey"] = self.api_key
        for attempt in range(RETRIES + 1):
            if nvd:
                wait = self._last + self.delay - time.monotonic()
                if wait > 0:
                    self.sleep(wait)
                self._last = time.monotonic()
            try:
                response = self.session.get(url, params=params, headers=headers,
                                            timeout=TIMEOUT_SECONDS, stream=True,
                                            allow_redirects=False)
            except Exception as exc:  # requests exceptions, without importing requests here
                if attempt < RETRIES:
                    self.log(f"  request failed ({type(exc).__name__}), retrying")
                    self.sleep(self.delay * (attempt + 2))
                    continue
                raise FetchError(f"request to {parts.hostname} failed: {type(exc).__name__}") from exc
            status = response.status_code
            if status in RETRY_STATUSES and attempt < RETRIES:
                response.close()
                self.log(f"  HTTP {status}, waiting before retry")
                self.sleep(30 if status in (403, 429) else self.delay * (attempt + 2))
                continue
            if status != 200:
                response.close()
                raise FetchError(f"{parts.hostname} answered HTTP {status}")
            body = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    response.close()
                    raise FetchError(f"answer from {parts.hostname} is larger than "
                                     f"{MAX_RESPONSE_BYTES} bytes")
            try:
                return json.loads(bytes(body).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FetchError(f"answer from {parts.hostname} is not JSON") from exc
        raise FetchError(f"{parts.hostname}: too many retries")  # pragma: no cover


def fetch_product(fetcher: Fetcher, prefix: str, kev_ids: Set[str],
                  log: Callable[[str], None]) -> Tuple[List[Dict[str, Any]], int]:
    entries: List[Dict[str, Any]] = []
    skipped = 0
    start = 0
    for _page in range(MAX_PAGES_PER_CPE):
        data = fetcher.get_json(NVD_URL, {"virtualMatchString": prefix,
                                          "resultsPerPage": RESULTS_PER_PAGE,
                                          "startIndex": start}, nvd=True)
        page, page_skipped = parse_nvd_page(data, prefix, kev_ids)
        entries += page
        skipped += page_skipped
        total = data.get("totalResults")
        if total == 0:
            log(f"  {prefix}: 0/0")
            return entries, skipped
        per_page = data.get("resultsPerPage") or len(data["vulnerabilities"])
        if not isinstance(total, int) or not isinstance(per_page, int) or per_page <= 0:
            raise FetchError("NVD answer has no usable totalResults/resultsPerPage")
        start += per_page
        log(f"  {prefix}: {min(start, total)}/{total}")
        if start >= total:
            return entries, skipped
    raise FetchError(f"{prefix}: more than {MAX_PAGES_PER_CPE} pages")


def build_document(products: Dict[str, List[Dict[str, Any]]], *,
                   previous: Optional[Dict[str, Any]], today: str) -> Dict[str, Any]:
    old_products = (previous or {}).get("products", {}) if isinstance(previous, dict) else {}
    document: Dict[str, Any] = {
        "schema_version": cve_data.SCHEMA_VERSION,
        "generated_at": today,
        # Seed entries kept for products that were not refreshed keep the flag.
        "seed_data": bool(set(products) != set(PRODUCTS)
                          and isinstance(previous, dict) and previous.get("seed_data")),
        "sources": [
            {"name": "NVD (National Vulnerability Database), NIST", "url": "https://nvd.nist.gov/vuln",
             "note": "NVD API 2.0, virtualMatchString per product CPE. This product uses data "
                     "from the NVD API but is not endorsed or certified by the NVD."},
            {"name": "CISA Known Exploited Vulnerabilities Catalog",
             "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
             "note": "kev flags. Published under CC0 1.0."},
            {"name": "Vendor end-of-life pages", "url": "https://endoflife.date/",
             "note": "unsupported_branches are hand-maintained and kept by update_cve_data; "
                     "the source field of every branch is the vendor's own end-of-life "
                     "announcement."},
        ],
        "products": {},
    }
    for product_id in PRODUCTS:
        old = old_products.get(product_id) if isinstance(old_products, dict) else None
        branches = old.get("unsupported_branches", []) if isinstance(old, dict) else []
        if product_id in products:
            vulns = products[product_id]
        else:
            vulns = old.get("vulnerabilities", []) if isinstance(old, dict) else []
        document["products"][product_id] = {"vulnerabilities": vulns,
                                             "unsupported_branches": branches}
    return document


def write_document(document: Dict[str, Any], output: Path) -> None:
    cve_data.parse_cve_data(document)  # same validation as the scanner
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cve-data-", suffix=".json", dir=str(output.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(document, fh, indent=1, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, output)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    cve_data.clear_cache()


class Command(BaseCommand):
    help = ("Maintainer only (needs internet): rebuild the local CVE data for the "
            "software-versions scanner from NVD API 2.0 and CISA KEV.")

    def add_arguments(self, parser):
        parser.add_argument("--output", default=str(cve_data.DEFAULT_PATH),
                            help="Data file to write (default: the scanner's data file)")
        parser.add_argument("--product", action="append", choices=sorted(PRODUCTS),
                            help="Only refresh this product (repeatable); others are kept")

    def handle(self, *args, **options):
        output = Path(options["output"])
        selected = options.get("product") or list(PRODUCTS)
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        log = lambda message: self.stdout.write(message)  # noqa: E731
        previous = None
        if output.exists():
            try:
                previous = json.loads(output.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise CommandError(f"Current data file cannot be read: {exc}") from exc

        fetcher = Fetcher(make_session(), api_key=api_key, log=log)
        log("NVD API key: " + ("set" if api_key else "not set (slower rate limit)"))
        try:
            kev_ids = parse_kev(fetcher.get_json(KEV_URL, nvd=False))
            log(f"CISA KEV: {len(kev_ids)} CVE ids")
            products: Dict[str, List[Dict[str, Any]]] = {}
            for product_id in selected:
                collected: List[Dict[str, Any]] = []
                for prefix in PRODUCTS[product_id].cpes:
                    entries, skipped = fetch_product(fetcher, prefix, kev_ids, log)
                    collected += entries
                    if skipped:
                        log(f"  {prefix}: {skipped} CVE(s) without a usable version range skipped")
                excluded = EXCLUDED_CVES.get(product_id, {})
                products[product_id] = [e for e in merge_entries(collected)
                                        if e["cve"] not in excluded]
                log(f"{product_id}: {len(products[product_id])} CVEs")
        except FetchError as exc:
            raise CommandError(f"Update failed, data file unchanged: {exc}") from exc

        document = build_document(products, previous=previous,
                                  today=_dt.date.today().isoformat())
        try:
            write_document(document, output)
        except cve_data.CveDataError as exc:
            raise CommandError(f"New data is invalid, data file unchanged: {exc}") from exc
        self.stdout.write(self.style.SUCCESS(f"Wrote {output}"))
