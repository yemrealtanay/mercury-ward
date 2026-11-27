"""Exposed sensitive files scanner (ACTIVE).

Requests a small, fixed list of paths that should never be public on a web
server (``/.env``, ``/.git/HEAD``, database dumps, ...) and reports the ones
that are served with the expected file format.

Active: it requests paths a normal visitor would not, so it runs only on a
target whose ownership is verified (policy gate) and ``BaseScanner`` limits
every request to that exact host (``netguard.active_scan_scope``).

Rules this module keeps:

* **Contents are never kept.** At most :data:`MAX_BODY_BYTES` of each response
  are read, inspected in memory by :func:`classify` and dropped. A finding,
  log line, error or the metadata only ever holds the path, status code, size
  and a fixed reason string chosen from :data:`PROBES` (e.g. "git HEAD
  format"), never bytes, lines or values from the response.
* **Small, bounded traffic.** One request per path, in order, with a short
  pause in between; probes do not follow redirects. Only the site root may
  follow same-host redirects (to find http vs https). At most
  :data:`MAX_REQUESTS` HTTP requests and :data:`TOTAL_BUDGET_SECONDS` per scan.
* **Few false alarms.** A 200 only counts if the body has the file's expected
  format (:func:`classify`) and does not equal the site's answer for a random
  path that cannot exist (soft-404 / catch-all pages such as single-page apps).
* **Nothing unchecked is reported clean.** A path whose request failed, was
  refused, answered 429/5xx or did not fit in the time budget goes to
  ``checks_skipped`` with a reason.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .base import (
    BaseScanner,
    FindingData,
    ScannerRunError,
    ScannerValidationError,
    ScanResult,
    coerce_headers,
)
from .netguard import MAX_REDIRECTS, assert_public_url
from .registry import scanners

SLUG = "exposed-files"

#: Bytes read from each response. Enough to recognise every format below;
#: the rest of the file is never downloaded.
MAX_BODY_BYTES = 4096
#: Per-request timeout and wall-clock limit (seconds).
REQUEST_TIMEOUT_SECONDS = 10
REQUEST_TOTAL_SECONDS = 15
#: Pause between two requests (seconds), so the scan is never a burst.
DELAY_SECONDS = 0.5
#: Wall-clock budget for the whole scan; paths that do not fit are skipped.
TOTAL_BUDGET_SECONDS = 120


# --------------------------------------------------------------------------
# Format checks. Each returns True if ``body`` looks like the named file.
# They only inspect; callers keep nothing but the probe's fixed reason text.
# --------------------------------------------------------------------------

_HTML_RE = re.compile(rb"<\s*(?:!doctype\s+html|html[\s>]|head[\s>]|body[\s>])", re.I)
_ENV_LINE_RE = re.compile(r"^(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=")
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s*refs/\S+|[0-9a-f]{40}|[0-9a-f]{64})$")
_GIT_CONFIG_RE = re.compile(r"(?m)^\s*\[core\]\s*$")
_GIT_CONFIG_KEY_RE = re.compile(r"(?m)^\s*(?:repositoryformatversion|bare|filemode)\s*=")
_SVN_RE = re.compile(r"^\s*(?:\d{1,2}\s*(?:\n|$)|<\?xml[^>]*>\s*<wc-entries)")
_SQL_RE = re.compile(
    r"(?im)^\s*(?:--\s*(?:MySQL|MariaDB)\s+dump|--\s*PostgreSQL database dump|"
    r"CREATE\s+TABLE\b|INSERT\s+INTO\b|DROP\s+TABLE\b|CREATE\s+DATABASE\b|"
    r"LOCK\s+TABLES\b|PRAGMA\s+foreign_keys|BEGIN\s+TRANSACTION\s*;)"
)
_HTPASSWD_LINE_RE = re.compile(
    r"^[^:\s]+:(?:\$apr1\$|\$2[abxy]\$|\{SHA\}|\$[156]\$|[./0-9A-Za-z]{13}$)"
)
_SERVER_STATUS_RE = re.compile(
    r"Apache Server Status for|Server uptime:.*requests currently being processed",
    re.I | re.S,
)
_LISTING_RE = re.compile(
    r"<title>\s*(?:Index of /|listing directory /|Directory listing for /)|"
    r"<h1>\s*(?:Index of /|Directory listing for /)",
    re.I,
)


def _text(body: bytes) -> str:
    return body.decode("utf-8", errors="replace").lstrip("﻿")


def _complete_lines(body: bytes, truncated: bool) -> List[str]:
    """Non-blank, non-comment lines; a possibly cut-off last line is dropped."""
    lines = _text(body).splitlines()
    if truncated and lines:
        lines = lines[:-1]
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def _mostly(lines: List[str], pattern: re.Pattern, share: float = 0.6) -> bool:
    if not lines:
        return False
    matching = sum(1 for ln in lines if pattern.match(ln))
    return matching >= 1 and matching / len(lines) >= share


def _is_env(body: bytes, truncated: bool) -> bool:
    if _HTML_RE.search(body[:1024]):
        return False
    return _mostly(_complete_lines(body, truncated), _ENV_LINE_RE)


def _is_git_head(body: bytes, truncated: bool) -> bool:
    return not truncated and bool(_GIT_HEAD_RE.match(_text(body).strip()))


def _is_git_config(body: bytes, truncated: bool) -> bool:
    text = _text(body)
    return not _HTML_RE.search(body[:1024]) and bool(
        _GIT_CONFIG_RE.search(text) and _GIT_CONFIG_KEY_RE.search(text)
    )


def _is_svn_entries(body: bytes, truncated: bool) -> bool:
    return bool(_SVN_RE.match(_text(body)))


def _is_ds_store(body: bytes, truncated: bool) -> bool:
    return body.startswith(b"\x00\x00\x00\x01Bud1")


def _is_zip(body: bytes, truncated: bool) -> bool:
    return body.startswith((b"PK\x03\x04", b"PK\x05\x06"))


def _is_sql_dump(body: bytes, truncated: bool) -> bool:
    if _HTML_RE.search(body[:1024]):
        return False
    return bool(_SQL_RE.search(_text(body)))


def _is_php_source(body: bytes, truncated: bool) -> bool:
    return _text(body).lstrip().startswith("<?php")


def _is_htpasswd(body: bytes, truncated: bool) -> bool:
    if _HTML_RE.search(body[:1024]):
        return False
    return _mostly(_complete_lines(body, truncated), _HTPASSWD_LINE_RE, share=0.8)


def _is_server_status(body: bytes, truncated: bool) -> bool:
    return bool(_SERVER_STATUS_RE.search(_text(body)))


def _is_directory_listing(body: bytes, truncated: bool) -> bool:
    return bool(_LISTING_RE.search(_text(body)))


@dataclass(frozen=True)
class Probe:
    path: str
    code: str  # short name; the finding code is "exposed-files.<code>"
    severity: str
    title: str
    check: Callable[[bytes, bool], bool]
    #: Fixed text stored as the finding's "reason": what format was recognised.
    reason: str
    #: Why the path is on the list (documentation and report description).
    rationale: str


#: THE list of paths this scanner requests, in request order. Keep it short:
#: every entry is one extra request to the customer's server. Criteria for an
#: entry: (1) commonly left public by mistake on small-business sites, (2) its
#: exposure is serious on its own, (3) its format can be recognised from the
#: first few KB, so a catch-all page is not reported.
PROBES: Tuple[Probe, ...] = (
    Probe("/.env", "env-file", "critical", "Environment file (.env) is publicly readable",
          _is_env, "KEY=VALUE lines (environment file format)",
          "Framework .env files hold database passwords, API keys and app secrets."),
    Probe("/.git/HEAD", "git-repository", "high", "Git repository metadata is publicly readable",
          _is_git_head, "git HEAD format",
          "A readable .git directory lets anyone download the full source code and its history."),
    Probe("/.git/config", "git-repository", "high", "Git repository metadata is publicly readable",
          _is_git_config, "git config format ([core] section)",
          "The git config names the remote repository and sometimes holds access tokens."),
    Probe("/.svn/entries", "svn-repository", "high", "Subversion metadata is publicly readable",
          _is_svn_entries, "Subversion entries format",
          "A readable .svn directory exposes source code like a .git directory does."),
    Probe("/.DS_Store", "ds-store", "low", "macOS folder index (.DS_Store) is publicly readable",
          _is_ds_store, ".DS_Store file signature",
          "A .DS_Store file lists the names of files in a folder, revealing hidden files."),
    Probe("/backup.zip", "backup-archive", "high", "Backup archive is publicly downloadable",
          _is_zip, "ZIP archive signature",
          "Site backups usually contain the source code and configuration with passwords."),
    Probe("/backup.sql", "database-dump", "critical", "Database dump is publicly downloadable",
          _is_sql_dump, "SQL dump statements",
          "A database dump holds all stored data: customer records, password hashes, orders."),
    Probe("/db.sql", "database-dump", "critical", "Database dump is publicly downloadable",
          _is_sql_dump, "SQL dump statements",
          "Common alternative name for a database dump."),
    Probe("/wp-config.php.bak", "config-backup", "high", "Configuration backup is publicly readable",
          _is_php_source, "PHP source served as plain text",
          "An editor or manual backup of WordPress's config file is served as text, "
          "with the database password and secret keys."),
    Probe("/config.php.bak", "config-backup", "high", "Configuration backup is publicly readable",
          _is_php_source, "PHP source served as plain text",
          "Same problem for the generic PHP config file name."),
    Probe("/.htpasswd", "htpasswd", "high", "Password file (.htpasswd) is publicly readable",
          _is_htpasswd, "user:password-hash lines (htpasswd format)",
          "Holds user names and password hashes for HTTP basic authentication."),
    Probe("/server-status", "server-status", "medium", "Apache server status page is public",
          _is_server_status, "Apache mod_status page",
          "Shows live requests (URLs, client addresses) and server internals."),
    Probe("/ftp/", "directory-listing", "medium", "Directory listing is enabled",
          _is_directory_listing, "directory index page",
          "A browsable folder lists every file in it, including ones not linked anywhere."),
)

#: The site root is also checked for a directory listing (one normal visit).
ROOT_PROBE = Probe(
    "/", "directory-listing", "medium", "Directory listing is enabled",
    _is_directory_listing, "directory index page",
    "The site root shows a file list instead of a web page.",
)

#: Hard cap on HTTP requests per scan: the root (which may follow up to
#: MAX_REDIRECTS same-host redirects), one random soft-404 path, one per probe.
MAX_REQUESTS = (MAX_REDIRECTS + 1) + 1 + len(PROBES)

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = sorted({f"{SLUG}.{p.code}" for p in PROBES + (ROOT_PROBE,)})


def _fingerprint(body: bytes, *paths: str) -> str:
    """Hash of a body with the requested path(s) removed (pages that echo the URL)."""
    for path in paths:
        if path:
            body = body.replace(path.encode(), b"")
    return hashlib.sha256(body).hexdigest()


def _size(headers: Mapping[str, str], body: bytes, truncated: bool) -> Dict[str, Any]:
    length = coerce_headers(headers).get("content-length", "").strip()
    if length.isdigit():
        return {"size_bytes": int(length), "size_source": "content-length"}
    if truncated:
        return {"size_bytes": len(body), "size_source": "at-least (read limit)"}
    return {"size_bytes": len(body), "size_source": "bytes-read"}


def classify(probe: Probe, status: int, headers: Mapping[str, str], body: bytes, *,
             truncated: bool = False, url: str = "",
             soft404: Optional[str] = None) -> Optional[FindingData]:
    """Return a finding if this response really exposes ``probe``'s file.

    Pure function. ``soft404`` is the fingerprint of the site's answer for a
    random path that cannot exist (``None`` if that answer was not a 200); a
    body equal to it is a catch-all page, not the file. The returned finding
    carries only path, status, size and the probe's fixed reason.
    """
    if status != 200 or not body:
        return None
    if not probe.check(body, truncated):
        return None
    if soft404 is not None and _fingerprint(body, probe.path) == soft404:
        return None
    evidence = {
        "path": probe.path,
        "status_code": status,
        **_size(headers, body, truncated),
        "reason": probe.reason,
    }
    return FindingData(
        code=f"{SLUG}.{probe.code}",
        severity=probe.severity,
        title=probe.title,
        description=f"{probe.path} is publicly served ({probe.reason}). {probe.rationale}",
        location=url,
        evidence=evidence,
    )


def _host_and_scheme(value: str) -> Tuple[str, str]:
    value = (value or "").strip()
    candidate = value if "://" in value else f"https://{value}"
    parts = urlsplit(candidate)
    return parts.scheme, (parts.hostname or "")


class ExposedFilesScanner(BaseScanner):
    """Requests a fixed list of sensitive paths and reports the exposed ones."""

    slug = SLUG
    name = "Exposed sensitive files"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target) -> None:
        value = (getattr(target, "value", "") or "").strip()
        if not value or any(ch.isspace() for ch in value):
            raise ScannerValidationError("Target value is empty or contains whitespace.")
        scheme, host = _host_and_scheme(value)
        if scheme not in {"http", "https"}:
            raise ScannerValidationError("Only http:// and https:// targets are supported.")
        if not host:
            raise ScannerValidationError("Target value has no host to scan.")
        assert_public_url(f"{scheme}://{host}/")

    # Overridable in tests.
    def _sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def _clock(self) -> float:
        return time.monotonic()

    def run(self, target, *, scan=None) -> ScanResult:
        value = getattr(target, "value", target)
        scheme, host = _host_and_scheme(value)
        started = self._clock()
        deadline = started + TOTAL_BUDGET_SECONDS
        state = {"requests": 0, "first": True}

        def get(url: str, *, follow: bool):
            # Count before sending: a failed request still reached the server.
            # The root may follow redirects, so reserve its worst case.
            cost = (MAX_REDIRECTS + 1) if follow else 1
            if state["requests"] + cost > MAX_REQUESTS:
                raise _BudgetExhausted("request limit reached")
            if self._clock() + REQUEST_TOTAL_SECONDS > deadline:
                raise _BudgetExhausted("time budget exhausted")
            if not state["first"]:
                self._sleep(DELAY_SECONDS)
            state["first"] = False
            try:
                resp = self.fetch(url, timeout=REQUEST_TIMEOUT_SECONDS,
                                  total_seconds=REQUEST_TOTAL_SECONDS,
                                  max_bytes=MAX_BODY_BYTES, follow_redirects=follow)
            except Exception:
                state["requests"] += cost  # unknown how far it got: assume the worst
                raise
            state["requests"] += 1 + len(resp.history)
            return resp

        findings: List[FindingData] = []
        checks_run: List[str] = []
        skipped: List[Dict[str, str]] = []
        statuses: Dict[str, Any] = {}

        # 1. Site root: one normal visit, same-host redirects only (finds
        #    http -> https). A redirect to another host is refused by netguard;
        #    the probes then go to the target as given.
        base = f"{scheme}://{host}"
        root = None
        try:
            root = get(f"{base}/", follow=True)
            final_scheme, final_host = _host_and_scheme(root.url)
            if final_host == host and final_scheme in ("http", "https"):
                base = f"{final_scheme}://{host}"
            statuses["/"] = root.status_code
        except _BudgetExhausted as exc:
            skipped.append({"check": "/", "reason": str(exc)})
        except (ScannerRunError, ScannerValidationError) as exc:
            skipped.append({"check": "/", "reason": _safe_reason(exc)})
            statuses["/"] = "error"

        # 2. Soft-404 reference: a random path that cannot exist.
        soft404: Optional[str] = None
        soft404_status: Any = None
        random_path = f"/mw-{secrets.token_hex(8)}-not-found"
        try:
            ref = get(base + random_path, follow=False)
            soft404_status = ref.status_code
            if ref.status_code == 200 and ref.content:
                soft404 = _fingerprint(ref.content, random_path)
        except (_BudgetExhausted, ScannerRunError, ScannerValidationError) as exc:
            soft404_status = "error"
            skipped.append({"check": "soft-404-reference",
                            "reason": _safe_reason(exc) + "; format checks still applied"})

        if root is not None:
            checks_run.append("/")
            finding = classify(ROOT_PROBE, root.status_code, root.headers, root.content,
                               truncated=root.truncated, url=root.url, soft404=soft404)
            if finding:
                findings.append(finding)

        # 3. The fixed list, one request each, no redirects followed.
        rate_limited = False
        for probe in PROBES:
            url = base + probe.path
            if rate_limited:
                skipped.append({"check": probe.path, "reason": "not requested: the server "
                                "asked us to slow down (HTTP 429), so the scan stopped"})
                continue
            try:
                resp = get(url, follow=False)
            except (_BudgetExhausted, ScannerRunError, ScannerValidationError) as exc:
                skipped.append({"check": probe.path, "reason": _safe_reason(exc)})
                statuses[probe.path] = "error"
                continue
            statuses[probe.path] = resp.status_code
            if resp.status_code == 429 or resp.status_code >= 500:
                rate_limited = resp.status_code == 429
                skipped.append({"check": probe.path,
                                "reason": f"server answered HTTP {resp.status_code}; "
                                          "could not tell whether the file exists"})
                continue
            checks_run.append(probe.path)
            finding = classify(probe, resp.status_code, resp.headers, resp.content,
                               truncated=resp.truncated, url=url, soft404=soft404)
            if finding:
                findings.append(finding)

        return ScanResult(
            findings=findings,
            checks_run=checks_run,
            checks_skipped=skipped,
            metadata={
                "base_url": base,
                "requests_made": state["requests"],
                "max_requests": MAX_REQUESTS,
                "elapsed_ms": int((self._clock() - started) * 1000),
                "soft_404_status": soft404_status,
                "catch_all_detected": soft404 is not None,
                "status_codes": statuses,
                "finding_count": len(findings),
            },
        )


class _BudgetExhausted(Exception):
    pass


def _safe_reason(exc: BaseException) -> str:
    """Reason text for checks_skipped. Our own messages only (netguard / budget
    errors name URLs and hosts, never response bodies), capped in length."""
    if isinstance(exc, _BudgetExhausted):
        return f"not requested: {exc}"
    return f"request failed or refused: {str(exc)[:200]}"


scanners.register(ExposedFilesScanner)
