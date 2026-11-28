"""Software versions and known vulnerabilities (S3-03), a passive scanner.

What it does:

* **One** ``GET`` of the page the user gave, through ``netguard.safe_get``
  (DNS pinned, public addresses only, up to 5 redirects, at most
  :data:`MAX_BODY_BYTES` of the body). No other path, file or fingerprint
  request is made: this is what any visitor's browser receives.
* Reads only what that response states openly: the ``Server`` and
  ``X-Powered-By`` headers, ``<meta name="generator">`` and script / style
  file names that carry a version (``jquery-3.4.1.min.js``,
  ``bootstrap.min.css?ver=5.3.2``, ``/ajax/libs/jquery/3.4.1/jquery.min.js``).
  Nothing is guessed: a product named without a version is recorded as
  "version unknown" and is not matched against known vulnerabilities.
* Matches the versions against the **local** data file
  (``scanners/data/cve/cve-data.json``, see :mod:`scanners.cve_data`). No
  outside service is asked; neither the target nor the software found on it
  leaves the process.

Linux distributions and hosting companies often fix security flaws without
changing the version number (backports). A match therefore means "this
version may be affected by known flaws and needs checking", never "is
vulnerable", and the severity is capped at ``high``.

The analysis (:func:`extract_from_headers`, :func:`extract_from_html`,
:func:`analyse`) is pure; :meth:`SoftwareVersionsScanner.run` only fetches.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, coerce_headers
from .cve_data import CveData, CveDataError, load_cve_data
from .http_headers import HttpHeadersScanner
from .registry import scanners
from .versions import InvalidVersion, Version, in_range


@dataclass(frozen=True)
class Product:
    """One product the scanner recognises (fixed list below)."""

    name: str
    #: Product names in ``Server`` / ``X-Powered-By`` tokens (lower case).
    header_tokens: Tuple[str, ...] = ()
    #: Prefix of ``<meta name="generator" content="...">`` (lower case).
    generator: str = ""
    #: Exact file stem of the library (``jquery`` -> ``jquery.min.js``).
    asset_stem: str = ""
    #: Path segment names a CDN uses for the library (``/jquery/3.4.1/``).
    asset_aliases: Tuple[str, ...] = ()
    #: NVD CPE prefixes ``cpe:2.3:a:<vendor>:<product>`` used by update_cve_data.
    cpes: Tuple[str, ...] = ()


#: The fixed starting list of products (S3-03). update_cve_data fetches data
#: for exactly these and the data loader refuses any other product id.
PRODUCTS: Dict[str, Product] = {
    "nginx": Product("nginx", header_tokens=("nginx",),
                     cpes=("cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx")),
    "apache-httpd": Product("Apache httpd", header_tokens=("apache",),
                            cpes=("cpe:2.3:a:apache:http_server",)),
    "microsoft-iis": Product("Microsoft IIS", header_tokens=("microsoft-iis",),
                             cpes=("cpe:2.3:a:microsoft:internet_information_services",)),
    "php": Product("PHP", header_tokens=("php",), cpes=("cpe:2.3:a:php:php",)),
    "openssl": Product("OpenSSL", header_tokens=("openssl",),
                       cpes=("cpe:2.3:a:openssl:openssl",)),
    "wordpress": Product("WordPress", generator="wordpress",
                         cpes=("cpe:2.3:a:wordpress:wordpress",)),
    "drupal": Product("Drupal", generator="drupal", cpes=("cpe:2.3:a:drupal:drupal",)),
    "joomla": Product("Joomla", generator="joomla", cpes=("cpe:2.3:a:joomla:joomla\\!",)),
    "jquery": Product("jQuery", asset_stem="jquery", asset_aliases=("jquery",),
                      cpes=("cpe:2.3:a:jquery:jquery",)),
    "bootstrap": Product("Bootstrap", asset_stem="bootstrap",
                         asset_aliases=("bootstrap", "twitter-bootstrap"),
                         cpes=("cpe:2.3:a:getbootstrap:bootstrap",)),
}

FINDING_CODES = [
    "software-versions.version-disclosed",
    "software-versions.known-vulnerable",
    "software-versions.outdated-major",
]

CHECKS = [
    "server-header",
    "x-powered-by-header",
    "html-meta-generator",
    "html-script-and-link-names",
    "known-vulnerabilities",
    "unsupported-versions",
]

#: Body read from the single GET (the page itself; no sub-resources).
MAX_BODY_BYTES = 512 * 1024
#: Limits on what is read from an untrusted page.
MAX_HEADER_CHARS = 512
MAX_HEADER_TOKENS = 12
MAX_TAGS = 400
MAX_GENERATORS = 5
#: Evidence limits.
MAX_CVE_IDS = 5
MAX_LISTED_SOFTWARE = 10

#: Severity cap for a version match (backports make it uncertain).
MAX_MATCH_SEVERITY = "high"

BACKPORT_NOTE = (
    "Version-based match only: Linux distributions and hosting providers often "
    "fix flaws without changing the version number, so confirm with the "
    "installed package's security updates."
)

EOL_NOTE = (
    "Some Linux distributions and hosting providers keep patching a version line "
    "after its makers stop; confirm with your provider."
)

SOURCE_SERVER = "Server header"
SOURCE_POWERED_BY = "X-Powered-By header"
SOURCE_GENERATOR = "meta generator"
SOURCE_SCRIPT = "script src"
SOURCE_LINK = "link href"

#: Distribution names recognised in banner comments / version suffixes.
#: Only these fixed labels reach the evidence, never the raw text.
_DISTROS = (
    ("ubuntu", "Ubuntu"), ("debian", "Debian"), ("deb", "Debian"),
    ("centos", "CentOS"), ("red hat", "Red Hat"), ("rhel", "Red Hat"),
    ("almalinux", "AlmaLinux"), ("rocky", "Rocky Linux"), ("fedora", "Fedora"),
    ("suse", "SUSE"), ("amazon", "Amazon Linux"), ("alpine", "Alpine"),
)
_EL_RE = re.compile(r"\bel\d\b|\.el\d")

_HEADER_PRODUCTS = {token: pid for pid, p in PRODUCTS.items() for token in p.header_tokens}
_SUFFIX_RE = re.compile(r"^[A-Za-z0-9.+~_-]{1,40}$")
_FILE_NAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,100}$")


@dataclass
class Detection:
    """One product seen in the response."""

    product: str
    version: Optional[str]
    source: str
    detail: str = ""
    distro: str = ""
    #: The version came from a ``?ver=`` style query parameter.
    from_query: bool = False


@dataclass
class Software:
    """Detections merged by product and version."""

    product: str
    version: Optional[str]
    sources: List[str] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    distro: str = ""

    @property
    def name(self) -> str:
        return PRODUCTS[self.product].name

    @property
    def seen_in(self) -> str:
        parts = []
        for source in self.sources:
            files = [f for f in self.files if f.startswith(source + ":")]
            if files:
                names = ", ".join(f.split(":", 1)[1] for f in files[:3])
                parts.append(f"{source}: {names}")
            else:
                parts.append(source)
        return "; ".join(parts)

    def label(self) -> str:
        return f"{self.name} {self.version or 'version unknown'}"


# ---------------------------------------------------------------------------
# Version text
# ---------------------------------------------------------------------------

def _distro_hint(text: str) -> str:
    lowered = text.lower()
    for needle, label in _DISTROS:
        if re.search(rf"(?<![a-z]){re.escape(needle)}", lowered):
            return label
    if _EL_RE.search(lowered):
        return "Red Hat family"
    return ""


def split_version(text: str) -> Tuple[Optional[str], str]:
    """Return ``(version, suffix)`` from a banner version, or ``(None, "")``.

    ``7.4.3-4ubuntu2.19`` -> ``("7.4.3", "-4ubuntu2.19")``;
    ``1.0.2k-fips`` -> ``("1.0.2k", "-fips")``; ``3.0.0-beta1`` stays whole.
    Anything that does not start with a supported version gives ``None``.
    """
    text = (text or "").strip().rstrip(",;")
    if not text or len(text) > 60:
        return None, ""
    try:
        Version(text)
        return text, ""
    except InvalidVersion:
        pass
    match = re.match(r"^([^-+~]+)([-+~].*)$", text)
    if not match or not _SUFFIX_RE.match(match.group(2)):
        return None, ""
    try:
        Version(match.group(1))
    except InvalidVersion:
        return None, ""
    return match.group(1), match.group(2)


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------

def _parse_banner(value: str, source: str) -> List[Detection]:
    value = (value or "")[:MAX_HEADER_CHARS]
    comments = " ".join(re.findall(r"\(([^()]{0,100})\)", value))
    banner_distro = _distro_hint(comments)
    without_comments = re.sub(r"\([^()]*\)", " ", value)
    found: List[Detection] = []
    for token in without_comments.split()[:MAX_HEADER_TOKENS]:
        name, _, raw_version = token.partition("/")
        product = _HEADER_PRODUCTS.get(name.lower())
        if product is None:
            continue
        version, suffix = split_version(raw_version) if raw_version else (None, "")
        distro = _distro_hint(suffix) or banner_distro
        found.append(Detection(product=product, version=version, source=source, distro=distro))
    return found


def extract_from_headers(headers: Mapping[str, str]) -> List[Detection]:
    """Products named in the ``Server`` and ``X-Powered-By`` headers."""
    normalised = coerce_headers(headers)
    found = _parse_banner(normalised.get("server", ""), SOURCE_SERVER)
    found += _parse_banner(normalised.get("x-powered-by", ""), SOURCE_POWERED_BY)
    return found


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

class _TagCollector(HTMLParser):
    """Collects generator metas and script / link URLs (bounded)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.generators: List[str] = []
        self.assets: List[Tuple[str, str]] = []
        self.tags = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag not in ("meta", "script", "link"):
            return
        self.tags += 1
        if self.tags > MAX_TAGS:
            return
        values = {k.lower(): (v or "") for k, v in attrs if k}
        if tag == "meta":
            if values.get("name", "").strip().lower() == "generator":
                if len(self.generators) < MAX_GENERATORS:
                    self.generators.append(values.get("content", "")[:200])
        elif tag == "script" and values.get("src"):
            self.assets.append((SOURCE_SCRIPT, values["src"][:1000]))
        elif tag == "link" and values.get("href"):
            self.assets.append((SOURCE_LINK, values["href"][:1000]))

    handle_startendtag = handle_starttag


def _from_generator(content: str) -> Optional[Detection]:
    text = content.strip()
    lowered = text.lower()
    for pid, product in PRODUCTS.items():
        prefix = product.generator
        if not prefix or not lowered.startswith(prefix):
            continue
        rest = text[len(prefix):]
        if rest[:1] == "!":  # "Joomla!"
            rest = rest[1:]
        if rest and not rest[0].isspace():
            return None  # "WordPressX", not the product name on its own
        token = rest.split()[0] if rest.split() else ""
        version, _suffix = split_version(token) if token[:1].isdigit() else (None, "")
        return Detection(product=pid, version=version, source=SOURCE_GENERATOR)
    return None


def _asset_file_re(stem: str) -> re.Pattern:
    return re.compile(
        rf"^{re.escape(stem)}(?:\.slim)?(?:\.bundle)?(?:\.min)?\.(?:js|css)$", re.IGNORECASE)


_ASSET_FILE_RES = {pid: _asset_file_re(p.asset_stem) for pid, p in PRODUCTS.items()
                   if p.asset_stem}
_ASSET_VERSIONED_RES = {
    pid: re.compile(
        rf"^{re.escape(p.asset_stem)}[-.](?P<v>\d[0-9A-Za-z.-]{{0,30}}?)"
        r"(?:\.slim)?(?:\.bundle)?(?:\.min)?\.(?:js|css)$", re.IGNORECASE)
    for pid, p in PRODUCTS.items() if p.asset_stem
}


def _from_asset(url: str, source: str) -> Optional[Detection]:
    parts = urlsplit(url.strip())
    segments = [unquote(s) for s in parts.path.split("/") if s]
    if not segments:
        return None
    file_name = segments[-1]
    if not _FILE_NAME_RE.match(file_name):
        return None
    for pid, product in PRODUCTS.items():
        if not product.asset_stem:
            continue
        # 1) version in the file name: jquery-3.4.1.min.js
        match = _ASSET_VERSIONED_RES[pid].match(file_name)
        if match:
            version, suffix = split_version(match["v"])
            if version and not suffix:
                return Detection(pid, version, source, detail=file_name)
            return None
        if not _ASSET_FILE_RES[pid].match(file_name):
            continue
        # 2) version in a CDN path: /jquery/3.4.1/... or /bootstrap@5.3.2/...
        for i, segment in enumerate(segments[:-1]):
            name, at, after = segment.partition("@")
            if name.lower() not in product.asset_aliases:
                continue
            candidate = after if at else (segments[i + 1] if i + 1 < len(segments) - 1 else "")
            version, suffix = split_version(candidate)
            if version and not suffix:
                return Detection(pid, version, source, detail=file_name)
        # 3) version in the query string: jquery.min.js?ver=3.7.1
        query = parse_qs(parts.query, keep_blank_values=False)
        for key in ("ver", "v", "version"):
            values = query.get(key)
            if values:
                version, suffix = split_version(values[0])
                if version and not suffix:
                    return Detection(pid, version, source,
                                     detail=f"{file_name} ({key}= parameter)", from_query=True)
        return Detection(pid, None, source, detail=file_name)
    return None


def extract_from_html(html: str) -> List[Detection]:
    """Products named in generator metas and script / link file names."""
    collector = _TagCollector()
    try:
        collector.feed(html)
        collector.close()
    except Exception:  # pragma: no cover - HTMLParser is very lenient
        pass
    found: List[Detection] = []
    generator_versions = set()
    for content in collector.generators:
        detection = _from_generator(content)
        if detection:
            found.append(detection)
            if detection.version:
                generator_versions.add(detection.version)
    for source, url in collector.assets:
        detection = _from_asset(url, source)
        if detection is None:
            continue
        # WordPress appends its own version (?ver=<wp version>) to files
        # enqueued without one, so such a query version says nothing about
        # the library.
        if detection.from_query and detection.version in generator_versions:
            detection = Detection(detection.product, None, source,
                                  detail=detection.detail.split(" ", 1)[0])
        found.append(detection)
    return found


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def merge(detections: Iterable[Detection]) -> List[Software]:
    """One entry per product and version; "unknown" is dropped when a version is known."""
    merged: Dict[Tuple[str, Optional[str]], Software] = {}
    for d in detections:
        item = merged.setdefault((d.product, d.version), Software(d.product, d.version))
        if d.source not in item.sources:
            item.sources.append(d.source)
        if d.detail:
            entry = f"{d.source}:{d.detail}"
            if entry not in item.files:
                item.files.append(entry)
        item.distro = item.distro or d.distro
    known = {pid for (pid, version) in merged if version}
    return [s for (pid, version), s in merged.items() if version or pid not in known]


def severity_for_cvss(cvss: Optional[float]) -> str:
    """CVSS to severity, capped at :data:`MAX_MATCH_SEVERITY` (never critical)."""
    if cvss is None:
        return "medium"
    if cvss >= 7.0:
        return MAX_MATCH_SEVERITY
    if cvss >= 4.0:
        return "medium"
    return "low"


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def analyse(detections: Iterable[Detection], data: CveData, *, url: str = "") -> Dict[str, Any]:
    """Turn detections into findings, coverage gaps and metadata."""
    software = merge(detections)
    findings: List[FindingData] = []
    skipped: List[Dict[str, str]] = []
    detected: List[Dict[str, Any]] = []
    data_info = {"generated_at": data.generated_at, "seed_data": data.seed_data}

    disclosed = [s for s in software if s.version]
    if disclosed:
        findings.append(FindingData(
            code="software-versions.version-disclosed",
            severity="low",
            title="Software versions are visible to visitors",
            description=(
                "The page states the exact version of the software it runs, which "
                "lets anyone look up known flaws for that version."
            ),
            location=url,
            evidence={
                "software": [f"{s.label()} - {s.seen_in}" for s in disclosed[:MAX_LISTED_SOFTWARE]],
                "count": len(disclosed),
            },
        ))

    for item in software:
        entry: Dict[str, Any] = {"product": item.name, "version": item.version or "version unknown",
                                 "seen_in": item.seen_in}
        detected.append(entry)
        check = f"known-vulnerabilities:{item.product}"
        if not item.version:
            entry["cve_matching"] = "skipped: version not shown"
            skipped.append(_skip(check, f"{item.name} found, but no version is shown"))
            continue
        version = Version(item.version)
        product_data = data.product(item.product)
        if product_data is None:
            entry["cve_matching"] = "skipped: no local data for this product"
            skipped.append(_skip(check, f"no local data for {item.name}"))
            continue

        # --- unsupported (end-of-life) branch ---------------------------
        for branch in product_data.unsupported_branches:
            if version.parts >= branch.branch.parts and version.in_branch(branch.branch):
                findings.append(FindingData(
                    code="software-versions.outdated-major",
                    severity="medium",
                    title=f"{item.name} {branch.branch} no longer receives security updates",
                    description=(
                        f"{item.label()} belongs to the {item.name} {branch.branch} line, "
                        f"which its makers stopped supporting on {branch.since}."
                    ),
                    location=url,
                    evidence={
                        "product": item.name,
                        "version": item.version,
                        "seen_in": item.seen_in,
                        "unsupported_branch": str(branch.branch),
                        "unsupported_since": branch.since,
                        "source": branch.source,
                        "note": EOL_NOTE,
                    },
                ))
                break

        # --- known vulnerabilities --------------------------------------
        if version.parts < 2:
            entry["cve_matching"] = "skipped: only the major version is shown"
            skipped.append(_skip(check, f"{item.label()}: only the major version is shown, "
                                        "too vague to match"))
            continue
        matches = [v for v in product_data.vulnerabilities
                   if any(in_range(version, r) for r in v.affected)]
        entry["cve_matching"] = f"done: {len(matches)} match(es)"
        if not matches:
            continue
        matches.sort(key=lambda v: (not v.kev, -(v.cvss if v.cvss is not None else -1), v.cve))
        scores = [v.cvss for v in matches if v.cvss is not None]
        highest = max(scores) if scores else None
        kev = [v.cve for v in matches if v.kev]
        findings.append(FindingData(
            code="software-versions.known-vulnerable",
            severity=severity_for_cvss(highest),
            title=f"{item.label()} may be affected by known vulnerabilities",
            description=(
                f"{item.label()} is in the affected version range of {len(matches)} "
                "known vulnerabilities. " + BACKPORT_NOTE
            ),
            location=url,
            evidence={
                "product": item.name,
                "version": item.version,
                "seen_in": item.seen_in,
                "cve_ids": [v.cve for v in matches[:MAX_CVE_IDS]],
                "cve_count": len(matches),
                "highest_cvss": highest,
                "in_cisa_kev": bool(kev),
                "kev_cve_ids": kev[:MAX_CVE_IDS],
                "distribution_hint": item.distro or None,
                "note": BACKPORT_NOTE,
                "data_date": data.generated_at,
            },
        ))

    if data.seed_data:
        skipped.append(_skip(
            "known-vulnerabilities:complete-data",
            "only the small seed data set is installed (a few known flaws per product); "
            "a version without a match may still have known flaws"))
    return {"findings": findings, "checks_skipped": skipped,
            "detected_software": detected, "cve_data": data_info}


def _is_html(response) -> bool:
    content_type = coerce_headers(response.headers).get("content-type", "").lower()
    return not content_type or "html" in content_type


class SoftwareVersionsScanner(BaseScanner):
    """One GET of the page; versions it states, matched against local CVE data."""

    slug = "software-versions"
    name = "Software versions and known vulnerabilities"
    target_kinds = ("url", "domain")
    is_active = False

    #: Overridable in tests.
    data_path = None

    def validate(self, target) -> None:
        # Same rules as the http-headers scanner: http(s), public host, default port.
        HttpHeadersScanner().validate(target)

    def run(self, target, *, scan=None) -> ScanResult:
        # Load (and validate) the local data before any traffic: a broken
        # file fails the scan instead of reporting software as clean.
        try:
            data = load_cve_data(self.data_path)
        except CveDataError as exc:
            raise ScannerRunError(f"Known-vulnerability data cannot be used: {exc}") from exc

        url = HttpHeadersScanner.build_url(target.value)
        started = time.perf_counter()
        response = self.fetch(url, max_bytes=MAX_BODY_BYTES)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        final_url = response.url or url

        detections = extract_from_headers(response.headers)
        skipped: List[Dict[str, str]] = []
        checks = list(CHECKS)
        html_checks = ("html-meta-generator", "html-script-and-link-names")
        if not 200 <= response.status_code < 300:
            reason = f"the page answered HTTP {response.status_code}, so its HTML was not read"
        elif not _is_html(response):
            reason = "the page is not HTML"
        elif not response.content:
            reason = "the page body is empty"
        else:
            reason = ""
        if reason:
            for check in html_checks:
                checks.remove(check)
                skipped.append(_skip(check, reason))
        else:
            detections += extract_from_html(response.content.decode("utf-8", errors="replace"))
            if response.truncated:
                skipped.append(_skip("html-after-size-limit",
                                     f"only the first {MAX_BODY_BYTES // 1024} KB of the page "
                                     "were read"))

        outcome = analyse(detections, data, url=final_url)
        return ScanResult(
            findings=outcome["findings"],
            checks_run=checks,
            checks_skipped=skipped + outcome["checks_skipped"],
            metadata={
                "requested_url": url,
                "final_url": final_url,
                "status_code": response.status_code,
                "elapsed_ms": elapsed_ms,
                "body_bytes": len(response.content),
                "truncated": bool(response.truncated),
                "detected_software": outcome["detected_software"],
                "cve_data": outcome["cve_data"],
                "finding_count": len(outcome["findings"]),
            },
        )


scanners.register(SoftwareVersionsScanner)
