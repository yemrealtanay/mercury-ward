"""Selected nuclei checks (ACTIVE).

Runs a small, hand-picked list of harmless nuclei detection templates against
the verified target: exposed admin/login panels, a few well-known
misconfigurations (framework debug modes, an open WordPress installer, a
public metrics page) and technology detection. Nothing that sends attack
payloads, guesses passwords or changes data.

Rules this module keeps:

* **Only the templates in this repository.** :data:`TEMPLATES` is the list;
  the files live in ``scanners/nuclei_templates/``, copied unmodified from
  ``projectdiscovery/nuclei-templates`` at :data:`SOURCE_TAG` /
  :data:`SOURCE_COMMIT` (MIT). Before every run each file is checked against
  its SHA-256 and against :func:`template_problems` (GET/HEAD only, no
  payloads, no redirects, no forbidden tags, ...); one bad file stops the scan.
  nuclei is given every file with ``-t`` and ``-dut`` (signed templates only).
* **Only the verified host, no second DNS lookup.** ``BaseScanner`` runs
  :meth:`NucleiChecksScanner.run` inside ``netguard.active_scan_scope``. The
  host is resolved once through ``netguard.public_addresses`` and nuclei gets
  the checked IP address as its target (``-u https://<ip>``) with the hostname
  in the ``Host`` header and, for HTTPS, as TLS SNI (``-sni``). An IP target
  needs no DNS, redirects are off (``-dr``), interactsh/OAST is off (``-ni``)
  and every template path is ``{{BaseURL}}/<fixed path>``, so nuclei has no
  name to resolve and no other host to go to. Outside the lab ``-lna`` also
  blocks private/local addresses inside nuclei. A result whose address, host,
  port, scheme or path is not the expected one is ignored (counted in
  ``metadata["ignored_results"]``).
* **RoE traffic limits.** At most :data:`RATE_LIMIT_PER_SECOND` requests per
  second (``-rl``), :data:`CONCURRENCY` templates at a time with one host and
  one request each (``-c 2 -bs 1 -pc 1``), no retries, per-request timeout,
  :data:`MAX_SCAN_SECONDS` for the whole run (``-mt``), the process killed
  shortly after that (``tools.run_tool`` timeout). No template or engine
  update, no cloud upload (``scanners/tools.py``).
* **No content is taken.** nuclei is run with ``-or -ot`` (no request/response
  pairs, no template copy in its output). From each output line only
  ``template-id``, ``matched-at``, ``ip``/``host``/``port``/``scheme``,
  ``matcher-status``, ``matcher-name`` and ``error`` are read (an error is
  mapped to a fixed reason, its text is not kept). A finding's
  evidence holds only the template id, the path (one of the template's own
  fixed paths), the status code the template requires (``None`` if the
  template does not check it) and the match type taken from the template
  file. Extracted values, curl commands and response data are never read
  into findings, metadata, errors or logs.
* **Nothing unchecked is reported clean.** nuclei runs with ``-ms`` (one
  line per template, matched or not); a template without a clean line (request
  error, host skipped after errors, time limit) goes to ``checks_skipped``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

import yaml
from django.conf import settings

from . import netguard, tools
from .base import (
    BaseScanner,
    FindingData,
    ScannerRunError,
    ScannerValidationError,
    ScanResult,
    scan_target_host,
)
from .registry import scanners

SLUG = "nuclei-checks"

TEMPLATE_DIR = Path(__file__).resolve().with_name("nuclei_templates")
SOURCE_REPOSITORY = "https://github.com/projectdiscovery/nuclei-templates"
SOURCE_TAG = "v10.5.2"
SOURCE_COMMIT = "5442582a875f96887bfe403c6de562de460897e7"
SOURCE_LICENSE = "MIT"

# RoE limits (see docs/scanners.md).
RATE_LIMIT_PER_SECOND = 5
CONCURRENCY = 2
REQUEST_TIMEOUT_SECONDS = 10
MAX_HOST_ERRORS = 5
#: Whole nuclei run (``-mt``); the process is killed TOOL_GRACE_SECONDS later.
MAX_SCAN_SECONDS = 180
TOOL_GRACE_SECONDS = 30
#: Bytes nuclei reads from each response (enough for every matcher below).
RESPONSE_READ_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 2_000_000

#: Tags a selected template must never carry.
FORBIDDEN_TAGS = frozenset({
    "intrusive", "dos", "fuzz", "fuzzing", "dast", "bruteforce", "brute-force",
    "default-login", "sqli", "xss", "rce", "lfi", "rfi", "ssrf", "ssti", "xxe",
    "injection", "traversal", "redirect", "open-redirect", "oast", "takeover",
    "auth-bypass", "upload", "deserialization", "crlf", "cve", "kev",
})
ALLOWED_METHODS = frozenset({"GET", "HEAD"})
#: The only keys a template / its info block / one http request may use.
ALLOWED_TOP_KEYS = frozenset({"id", "info", "http"})
ALLOWED_REQUEST_KEYS = frozenset({
    "method", "path", "matchers", "matchers-condition", "extractors", "stop-at-first-match",
})
ALLOWED_MATCHER_TYPES = frozenset({"word", "regex", "status", "dsl", "binary", "size"})
#: ``{{BaseURL}}`` followed by a plain path: no encoding tricks (%, ;),
#: no ``..``, no other variables or hosts.
_TEMPLATE_PATH_RE = re.compile(
    r"^\{\{BaseURL\}\}(/[A-Za-z0-9_.~/-]*(?:\?[A-Za-z0-9_.=&-]*)?)?$"
)
_DIGEST_RE = re.compile(r"(?m)^# digest: [0-9a-f]+:[0-9a-f]+\s*$")


@dataclass(frozen=True)
class NucleiTemplate:
    file: str
    template_id: str
    #: Path inside nuclei-templates at SOURCE_TAG.
    upstream_path: str
    sha256: str
    category: str  # technology | panel | misconfiguration | exposure
    severity: str  # same as the template's own info.severity
    title: str
    #: Why it is on the list (docs and the finding description).
    rationale: str

    @property
    def code(self) -> str:
        return f"{SLUG}.{self.template_id}"

    @property
    def path(self) -> Path:
        return TEMPLATE_DIR / self.file


#: THE list. Every entry is one or a few GET requests to the customer's site.
#: Criteria: detection only, commonly found on small-business sites, a clear
#: fix, and template_problems() == [] (checked by tests and before each run).
TEMPLATES: Tuple[NucleiTemplate, ...] = (
    NucleiTemplate(
        "owasp-juice-shop-detected.yaml", "owasp-juice-shop-detect",
        "http/technologies/owasp-juice-shop-detected.yaml",
        "b059141176e2400c58afb9eea18df7db74c48d6cadc10dce4edceec6ffcaa3bc",
        "technology", "info", "OWASP Juice Shop detected",
        "The deliberately vulnerable training app; also proves the lab setup works."),
    NucleiTemplate(
        "apache-detect.yaml", "apache-detect",
        "http/technologies/apache/apache-detect.yaml",
        "adda3cf509684a4f9d7b7d27b0e61f99a8023b2ba3b173503be03396037fc62c",
        "technology", "info", "Apache web server detected",
        "Names the web server software, so its updates can be tracked."),
    NucleiTemplate(
        "nginx-version.yaml", "nginx-version",
        "http/technologies/nginx/nginx-version.yaml",
        "6f72c3e5f91b9ba32a05c93ed22342497350c1cba656971c5cb6f29bce1df3c9",
        "technology", "info", "nginx version is shown in responses",
        "The exact nginx version helps attackers pick known bugs."),
    NucleiTemplate(
        "wordpress-login.yaml", "wordpress-login",
        "http/exposed-panels/wordpress-login.yaml",
        "b3dccba1b0315d8ecacf961efe7f89dd2c0ada596400c5010979542dd4c986a2",
        "panel", "info", "WordPress login page is public",
        "The most common small-business CMS; its login page is a password-guessing target."),
    NucleiTemplate(
        "joomla-panel.yaml", "joomla-panel",
        "http/exposed-panels/joomla-panel.yaml",
        "09e567dc78cd542c924efa65bc19e6e12a876dfa7f8587f99c820ed7c891b905",
        "panel", "info", "Joomla administrator login is public",
        "Admin login of a common CMS reachable by anyone."),
    NucleiTemplate(
        "cpanel-login-detect.yaml", "cpanel-login-detect",
        "http/exposed-panels/cpanel-login-detect.yaml",
        "7209fa59b7457a5654ff2507bcfeeb7ba99982e7f384f767b8c1abcf79aa9dda",
        "panel", "info", "cPanel hosting login is public",
        "Hosting control panel login on the site itself; it controls the whole account."),
    NucleiTemplate(
        "grafana-detect.yaml", "grafana-detect",
        "http/exposed-panels/grafana-detect.yaml",
        "d02c61076e6816676a1a62df6098dabc8acbedb1f0fb3109f7d85e0099281e2d",
        "panel", "info", "Grafana dashboard login is public",
        "Internal monitoring dashboards are usually not meant to be on the internet."),
    NucleiTemplate(
        "jenkins-login.yaml", "jenkins-login",
        "http/exposed-panels/jenkins-login.yaml",
        "beabb87b0aeeafbc9f7aedc23be931e189ac6b0e3a0fc3a4915d7c65a8c304f7",
        "panel", "info", "Jenkins login is public",
        "A build server holds source code and deployment secrets."),
    NucleiTemplate(
        "wp-install.yaml", "wp-install",
        "http/misconfiguration/installer/wp-install.yaml",
        "abc9b6c329bd4fc74c4e69338157570baa79215d03a7f1c9514d71ca07a52aa3",
        "misconfiguration", "critical", "WordPress installer is open",
        "Anyone who finishes the installer takes over the site."),
    NucleiTemplate(
        "django-debug-config-enabled.yaml", "django-debug-config-enabled",
        "http/misconfiguration/django-debug-config-enabled.yaml",
        "733afa201bbe537a934efbea013d9fcf60165e96153280b089d64213207a6214",
        "misconfiguration", "medium", "Django debug mode is on",
        "Debug pages show internal paths, settings and the site's URL map."),
    NucleiTemplate(
        "laravel-debug-enabled.yaml", "laravel-debug-enabled",
        "http/misconfiguration/laravel-debug-enabled.yaml",
        "c2d6d6954b8729e432787d33335f986e7db7b8971ff45ee4db4e5db0ec662503",
        "misconfiguration", "medium", "Laravel debug mode is on",
        "Laravel's debug error handler is reachable; it leaks internals and has had serious bugs."),
    NucleiTemplate(
        "laravel-debugbar-exposure.yaml", "laravel-debugbar-exposure",
        "http/misconfiguration/laravel-debugbar-exposure.yaml",
        "4617a9495856fe4186708816752481d2df37e33ff0ba071df9bc60d728733205",
        "exposure", "medium", "Laravel Debugbar is public",
        "The debug toolbar records requests, queries and session data of visitors."),
    NucleiTemplate(
        "prometheus-metrics.yaml", "prometheus-metrics",
        "http/exposures/configs/prometheus-metrics.yaml",
        "f2dfdef3aeaa84641c5613067bd7b75669bc488098d51e7475e37983c22954fd",
        "exposure", "medium", "Application metrics page is public",
        "Metrics reveal software versions, internal names and usage figures."),
)

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = sorted(t.code for t in TEMPLATES)
_BY_ID: Dict[str, NucleiTemplate] = {t.template_id: t for t in TEMPLATES}


# --------------------------------------------------------------------------
# Template safety (pure; also run by the tests on every file)
# --------------------------------------------------------------------------

def _tags(info: Mapping[str, Any]) -> List[str]:
    raw = info.get("tags", "")
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, (list, tuple)):
        items = raw
    else:
        items = []
    return [str(t).strip().lower() for t in items if str(t).strip()]


def template_problems(doc: Any, text: str = "") -> List[str]:
    """Reasons ``doc`` (a parsed template) may NOT be used; ``[]`` if it may.

    ``text`` is the raw file, checked for OAST/interactsh use and a signature.
    """
    problems: List[str] = []
    if not isinstance(doc, dict):
        return ["not a mapping"]
    extra = set(doc) - ALLOWED_TOP_KEYS
    if extra:
        problems.append(f"protocols/keys other than http: {sorted(extra)}")
    info = doc.get("info")
    if not isinstance(info, dict):
        return problems + ["missing info block"]
    bad_tags = set(_tags(info)) & FORBIDDEN_TAGS
    if bad_tags:
        problems.append(f"forbidden tags: {sorted(bad_tags)}")
    requests = doc.get("http")
    if not isinstance(requests, list) or not requests:
        return problems + ["no http requests"]
    for index, req in enumerate(requests):
        if not isinstance(req, dict):
            problems.append(f"request {index}: not a mapping")
            continue
        extra = set(req) - ALLOWED_REQUEST_KEYS
        if extra:
            # raw, payloads, body, headers, fuzzing, attack, redirects,
            # host-redirects, max-redirects, cookie-reuse, ...
            problems.append(f"request {index}: keys not allowed: {sorted(extra)}")
        method = str(req.get("method", "")).upper()
        if method not in ALLOWED_METHODS:
            problems.append(f"request {index}: method {method or '(none)'} not allowed")
        paths = req.get("path")
        if not isinstance(paths, list) or not paths:
            problems.append(f"request {index}: no fixed paths")
        else:
            for path in paths:
                if (not isinstance(path, str) or not _TEMPLATE_PATH_RE.match(path)
                        or ".." in path or "//" in path):
                    problems.append(f"request {index}: path not allowed: {path!r}")
        for matcher in req.get("matchers") or []:
            mtype = matcher.get("type") if isinstance(matcher, dict) else None
            if mtype not in ALLOWED_MATCHER_TYPES:
                problems.append(f"request {index}: matcher type {mtype!r} not allowed")
        if not req.get("matchers"):
            problems.append(f"request {index}: no matchers")
    if text:
        if re.search(r"interactsh", text, re.I):
            problems.append("uses interactsh / OAST")
        if not _DIGEST_RE.search(text):
            problems.append("not signed (no digest line)")
    return problems


def template_paths(doc: Mapping[str, Any]) -> List[str]:
    """The fixed request paths of a (safe) template, ``"/"`` for the base URL."""
    out: List[str] = []
    for req in doc.get("http", []):
        for path in req.get("path", []):
            rest = path[len("{{BaseURL}}"):]
            out.append(rest or "/")
    return out


def template_match_info(doc: Mapping[str, Any]) -> Tuple[Optional[int], str, frozenset]:
    """(required status code or None, match type, declared matcher names).

    The status is known only when the template's matchers must ALL hold
    (``matchers-condition: and``) and one of them is a single-status matcher.
    """
    status: Optional[int] = None
    types: set = set()
    names: set = set()
    for req in doc.get("http", []):
        matchers = req.get("matchers") or []
        all_required = req.get("matchers-condition", "or") == "and" or len(matchers) == 1
        for matcher in matchers:
            types.add(str(matcher.get("type")))
            if matcher.get("name"):
                names.add(str(matcher["name"]))
            codes = matcher.get("status") or []
            if (matcher.get("type") == "status" and all_required
                    and not matcher.get("negative") and len(codes) == 1):
                status = int(codes[0])
    return status, "+".join(sorted(types)), frozenset(names)


@dataclass(frozen=True)
class _Loaded:
    template: NucleiTemplate
    paths: Tuple[str, ...]
    status_code: Optional[int]
    match_type: str
    matcher_names: frozenset


def load_templates() -> Tuple[_Loaded, ...]:
    """Verify every template file (hash + safety rules) and summarise it.

    Called at the start of every run (13 small files), so a file changed on
    disk after start-up is still caught before any traffic.
    """
    loaded = []
    for template in TEMPLATES:
        try:
            data = template.path.read_bytes()
        except OSError as exc:
            raise ScannerRunError(f"nuclei template {template.file} is missing.") from exc
        if hashlib.sha256(data).hexdigest() != template.sha256:
            raise ScannerRunError(
                f"nuclei template {template.file} does not match its pinned SHA-256; "
                "the scan was not started."
            )
        text = data.decode("utf-8")
        doc = yaml.safe_load(text)
        problems = template_problems(doc, text)
        if doc.get("id") != template.template_id:
            problems.append(f"id {doc.get('id')!r} != {template.template_id!r}")
        if problems:
            raise ScannerRunError(
                f"nuclei template {template.file} is not allowed: {'; '.join(problems)}"
            )
        status, match_type, names = template_match_info(doc)
        loaded.append(_Loaded(template, tuple(template_paths(doc)), status, match_type, names))
    return tuple(loaded)


# --------------------------------------------------------------------------
# nuclei invocation and output parsing
# --------------------------------------------------------------------------

def _url_host(ip: str) -> str:
    return f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip


def build_args(*, scheme: str, ip: str, host: str, template_files: Iterable[str],
               user_agent: str, block_local_network: bool) -> List[str]:
    """nuclei arguments (after the fixed ``-duc`` from ``tools.TOOLS``)."""
    args: List[str] = []
    for path in template_files:
        args += ["-t", path]
    args += [
        "-u", f"{scheme}://{_url_host(ip)}",
        "-H", f"Host: {host}",
        "-H", f"User-Agent: {user_agent}",
        # Output: JSONL on stdout, one line per template (-ms), no
        # request/response pairs (-or) and no template copy (-ot).
        "-jsonl", "-silent", "-nc", "-ms", "-or", "-ot",
        # Only the signed repo templates, no OAST, no redirects, no httpx
        # probing, no request clustering (one line per template).
        "-dut", "-ni", "-dr", "-nh", "-dc",
        # RoE limits.
        "-rl", str(RATE_LIMIT_PER_SECOND), "-rld", "1s",
        "-c", str(CONCURRENCY), "-bs", "1", "-pc", "1",
        "-timeout", str(REQUEST_TIMEOUT_SECONDS), "-retries", "0",
        "-mhe", str(MAX_HOST_ERRORS),
        "-mt", f"{MAX_SCAN_SECONDS}s",
        "-rsr", str(RESPONSE_READ_BYTES),
    ]
    if scheme == "https":
        args += ["-sni", host]
    if block_local_network:
        args.append("-lna")
    return args


#: The only output fields this scanner reads; everything else on a line
#: (extracted-results, curl-command, request, response, info, ...) is dropped.
_READ_FIELDS = ("template-id", "matched-at", "url", "host", "ip", "port", "scheme",
                "matcher-status", "matcher-name", "error")


def parse_output(stdout: bytes) -> List[Dict[str, Any]]:
    """JSONL lines reduced to :data:`_READ_FIELDS`; other lines are skipped."""
    events = []
    for line in stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict):
            events.append({k: data[k] for k in _READ_FIELDS if k in data})
    return events


def _event_url_ok(value: Any, *, scheme: str, ip: str) -> Optional[Tuple[str, str]]:
    """(path, query) of a URL on exactly ``scheme://ip`` (default port), else None."""
    if not isinstance(value, str) or not value:
        return None
    parts = urlsplit(value)
    try:
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != scheme or (parts.hostname or "") != ip:
        return None
    if port not in (None, netguard.ALLOWED_PORTS[scheme]):
        return None
    return parts.path or "/", parts.query


#: nuclei error text -> fixed reason. The error text itself is never kept:
#: Go errors can quote response bytes (e.g. "malformed HTTP response ...").
_ERROR_REASONS = (
    ("port closed or filtered", "port closed or filtered"),
    ("refused", "connection refused"),
    ("deadline", "timed out"),
    ("timeout", "timed out"),
    ("tls", "TLS handshake failed"),
    ("certificate", "TLS handshake failed"),
    ("handshake", "TLS handshake failed"),
    ("malformed", "malformed HTTP response"),
    ("eof", "connection closed by the server"),
    ("reset", "connection closed by the server"),
    ("no address", "address could not be reached"),
    ("unreachable", "address could not be reached"),
    ("skipped", "host skipped after repeated errors"),
)


def _safe_error(value: Any) -> str:
    text = str(value).lower()
    for needle, reason in _ERROR_REASONS:
        if needle in text:
            return reason
    return "request error"


def analyse(events: List[Dict[str, Any]], *, scheme: str, ip: str, host: str,
            loaded: Tuple[_Loaded, ...]) -> Dict[str, Any]:
    """Turn parsed nuclei lines into findings + coverage. Pure function.

    A line counts only if its template is on the list, it names the pinned
    address (``ip``/``host``), default port and scheme, and its ``matched-at``
    path is one of the template's own fixed paths.
    """
    by_id = {item.template.template_id: item for item in loaded}
    findings: List[FindingData] = []
    seen_findings: set = set()
    ran: set = set()
    errors: Dict[str, str] = {}
    ignored = 0
    for event in events:
        item = by_id.get(event.get("template-id"))
        if item is None:
            ignored += 1
            continue
        if event.get("ip") not in (None, ip) or event.get("host") not in (None, ip):
            ignored += 1
            continue
        if str(event.get("port", netguard.ALLOWED_PORTS[scheme])) != str(
                netguard.ALLOWED_PORTS[scheme]) or event.get("scheme", scheme) != scheme:
            ignored += 1
            continue
        if _event_url_ok(event.get("url"), scheme=scheme, ip=ip) is None and "url" in event:
            ignored += 1
            continue
        tid = item.template.template_id
        if event.get("error"):
            errors.setdefault(tid, _safe_error(event["error"]))
            continue
        if event.get("matcher-status") is not True:
            ran.add(tid)
            continue
        where = _event_url_ok(event.get("matched-at"), scheme=scheme, ip=ip)
        if where is None:
            ignored += 1
            continue
        path = where[0] + (f"?{where[1]}" if where[1] else "")
        if path not in item.paths:
            ignored += 1
            continue
        ran.add(tid)
        if (tid, path) in seen_findings:
            continue
        seen_findings.add((tid, path))
        name = event.get("matcher-name")
        match_type = item.match_type
        if isinstance(name, str) and name in item.matcher_names:
            match_type = f"{match_type} ({name})"
        template = item.template
        findings.append(FindingData(
            code=template.code,
            severity=template.severity,
            title=template.title,
            description=(f"nuclei template {tid} matched at {path}. {template.rationale}"),
            location=f"{scheme}://{host}{path}",
            evidence={
                "template_id": tid,
                "path": path,
                "status_code": item.status_code,
                "match_type": match_type,
            },
        ))
    checks_run = [item.template.template_id for item in loaded
                  if item.template.template_id in ran]
    skipped = []
    for item in loaded:
        tid = item.template.template_id
        if tid in ran:
            continue
        if tid in errors:
            reason = f"request failed: {errors[tid]}"
        else:
            reason = ("no result from nuclei (host skipped after errors, time limit "
                      "reached, or template not loaded)")
        skipped.append({"check": tid, "reason": reason})
    return {"findings": findings, "checks_run": checks_run, "checks_skipped": skipped,
            "ignored_results": ignored}


def _scheme_and_host(value: str) -> Tuple[str, str]:
    value = (value or "").strip()
    has_scheme = "://" in value
    parts = urlsplit(value if has_scheme else f"https://{value}")
    return (parts.scheme if has_scheme else ""), (parts.hostname or "")


class NucleiChecksScanner(BaseScanner):
    """Runs the selected, harmless nuclei templates against the verified host."""

    slug = SLUG
    name = "Selected nuclei checks"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target) -> None:
        value = (getattr(target, "value", "") or "").strip()
        if not value or any(ch.isspace() for ch in value):
            raise ScannerValidationError("Target value is empty or contains whitespace.")
        scheme, host = _scheme_and_host(value)
        if scheme not in ("", "http", "https"):
            raise ScannerValidationError("Only http:// and https:// targets are supported.")
        if not host:
            raise ScannerValidationError("Target value has no host to scan.")
        netguard.assert_public_url(f"{scheme or 'https'}://{host}/")
        if "://" in value:
            netguard.check_url(value)  # default port only

    def _pick_scheme(self, host: str) -> str:
        """https if the site answers on it (one normal request), else http."""
        try:
            self.fetch(f"https://{host}/", timeout=REQUEST_TIMEOUT_SECONDS,
                       total_seconds=REQUEST_TIMEOUT_SECONDS * 2, max_bytes=0,
                       follow_redirects=False)
            return "https"
        except (ScannerRunError, ScannerValidationError):
            return "http"

    def run(self, target, *, scan=None) -> ScanResult:
        value = getattr(target, "value", target)
        scheme, _ = _scheme_and_host(value)
        host = scan_target_host(target)
        loaded = load_templates()  # hash + safety check before any traffic
        # Resolve once through netguard (scope: only the verified host).
        addresses = netguard.connect_order(netguard.public_addresses(host))
        ip = addresses[0]
        scheme_probed = not scheme
        if not scheme:
            scheme = self._pick_scheme(host)
        args = build_args(
            scheme=scheme, ip=ip, host=host,
            template_files=[str(item.template.path) for item in loaded],
            user_agent=getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1"),
            block_local_network=not getattr(settings, "SCAN_ALLOW_PRIVATE_TARGETS", False),
        )
        result = tools.run_tool(
            "nuclei", args, target_host=host,
            timeout=MAX_SCAN_SECONDS + TOOL_GRACE_SECONDS,
            max_output_bytes=MAX_OUTPUT_BYTES,
        )
        events = parse_output(result.stdout)
        if not result.ok and not events:
            raise ScannerRunError(f"nuclei exited with code {result.returncode} and no results.")
        outcome = analyse(events, scheme=scheme, ip=ip, host=host, loaded=loaded)
        return ScanResult(
            findings=outcome["findings"],
            checks_run=outcome["checks_run"],
            checks_skipped=outcome["checks_skipped"],
            metadata={
                "base_url": f"{scheme}://{host}",
                "pinned_ip": ip,
                "scheme_probed": scheme_probed,
                "templates": len(loaded),
                "template_source": f"{SOURCE_REPOSITORY}@{SOURCE_TAG} ({SOURCE_COMMIT})",
                "nuclei_exit_code": result.returncode,
                "nuclei_seconds": round(result.duration, 1),
                "result_lines": len(events),
                "ignored_results": outcome["ignored_results"],
                "rate_limit_per_second": RATE_LIMIT_PER_SECOND,
                "concurrency": CONCURRENCY,
                "finding_count": len(outcome["findings"]),
            },
        )


scanners.register(NucleiChecksScanner)
