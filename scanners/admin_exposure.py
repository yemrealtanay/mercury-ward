"""Public admin and login panels scanner (ACTIVE).

Requests a short, fixed list of well-known admin and login addresses
(``/wp-login.php``, ``/administrator/``, phpMyAdmin, ...) and reports the
ones that show a real login form to anyone on the internet.

A public login page is not a vulnerability on its own. The finding is a calm
suggestion to limit who can reach it (an IP allow-list, two-factor sign-in, a
non-default address), because public admin pages are where automated
password-guessing starts.

Active, like ``exposed-files``: it requests paths a normal visitor would not
open, so it runs only on a target whose ownership is verified (policy gate)
and ``BaseScanner`` limits every request to that exact host
(``netguard.active_scan_scope``). The public check (no account) never runs
it, because it runs passive scanners only.

Rules this module keeps:

* **GET only, nothing is submitted.** One ``GET`` per path through
  ``self.fetch`` (``netguard.safe_get``); no form is sent, no user name or
  password is tried, no cookie is kept. Probes do not follow redirects; only
  the site root follows same-host redirects (to find http vs https).
* **Small, bounded traffic.** At most :data:`MAX_PATHS` paths, a short pause
  between requests, :data:`MAX_REQUESTS` requests and
  :data:`TOTAL_BUDGET_SECONDS` per scan; at most :data:`MAX_BODY_BYTES` of each
  page is read.
* **Few false alarms.** A page counts only if it answers 200, has a password
  field inside a form **and** carries the panel's own markers (or, for the
  generic ``/admin/`` paths, a login wording), **and** differs from the
  site's answer for a random path that cannot exist (sites that answer 200
  with the same page for every address).
* **Contents are never kept.** Findings hold only the path, status code and a
  fixed reason text from :data:`PANELS`, never bytes or values of the page.
* **Nothing unchecked is reported clean.** A path whose request failed, was
  refused, answered 429/5xx or did not fit the budget goes to
  ``checks_skipped`` with a reason.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .base import (
    BaseScanner,
    FindingData,
    ScannerRunError,
    ScannerValidationError,
    ScanResult,
)
from .netguard import MAX_REDIRECTS, assert_public_url
from .registry import scanners

SLUG = "admin-exposure"

#: Bytes read from each page; login pages are small and their form and
#: markers sit near the top.
MAX_BODY_BYTES = 64 * 1024
REQUEST_TIMEOUT_SECONDS = 10
REQUEST_TOTAL_SECONDS = 15
DELAY_SECONDS = 0.5
TOTAL_BUDGET_SECONDS = 120
#: Hard limit on the path list (task rule: at most 12 paths).
MAX_PATHS = 12

_PASSWORD_FIELD_RE = re.compile(
    rb"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.I)
_FORM_RE = re.compile(rb"<form\b", re.I)
_LOGIN_WORDS_RE = re.compile(
    rb"<title[^>]*>[^<]{0,200}\b(?:log\s?in|sign\s?in|admin(?:istration)?|"
    rb"dashboard|control panel)\b", re.I)


@dataclass(frozen=True)
class Panel:
    """One kind of admin panel: its finding code and how to recognise it."""

    code: str  # short name; the finding code is "admin-exposure.<code>"
    severity: str
    title: str
    #: Byte patterns; at least one must be on the page (case-insensitive).
    markers: Tuple[bytes, ...]
    #: Fixed text stored as the finding's "reason".
    reason: str


PANELS: Dict[str, Panel] = {p.code: p for p in (
    Panel("wordpress-login", "low", "WordPress login page is publicly reachable",
          (b"wp-login.php", b'id="loginform"', b"wp-submit"),
          "WordPress login form (password field and WordPress markers)"),
    Panel("joomla-admin", "low", "Joomla administrator login is publicly reachable",
          (b"com_login", b"joomla"),
          "Joomla administrator login form (password field and Joomla markers)"),
    Panel("drupal-login", "low", "Drupal login page is publicly reachable",
          (b"user-login-form", b'value="user_login', b"drupal"),
          "Drupal login form (password field and Drupal markers)"),
    Panel("django-admin", "low", "Django admin login is publicly reachable",
          (b"django site admin", b"django administration", b'id="login-form"'),
          "Django admin login form (password field and Django admin markers)"),
    Panel("database-admin", "medium", "Database admin tool login is publicly reachable",
          (b"phpmyadmin", b"pma_username", b"adminer", b"auth[driver]"),
          "phpMyAdmin or Adminer login form (password field and tool markers)"),
    Panel("hosting-panel", "medium", "Hosting control panel login is publicly reachable",
          (b"cpanel", b"whm login", b"plesk"),
          "hosting control panel login form (password field and panel markers)"),
    Panel("generic-admin-login", "low", "Admin login page is publicly reachable",
          (),
          "login form at a common admin address (password field and login wording)"),
)}


@dataclass(frozen=True)
class Probe:
    path: str
    #: Panels this path may show, most specific first. The first whose
    #: markers are on the page wins; ``generic-admin-login`` needs only a
    #: password field, a form and login wording in the page title.
    panels: Tuple[str, ...]


#: THE list of paths this scanner requests, in request order. Each entry is a
#: well-known default address of a common panel.
PROBES: Tuple[Probe, ...] = (
    Probe("/wp-login.php", ("wordpress-login",)),
    Probe("/wp-admin/", ("wordpress-login",)),
    Probe("/administrator/", ("joomla-admin", "generic-admin-login")),
    Probe("/user/login", ("drupal-login",)),
    Probe("/admin/", ("django-admin", "wordpress-login", "generic-admin-login")),
    Probe("/admin/login/", ("django-admin", "generic-admin-login")),
    Probe("/phpmyadmin/", ("database-admin",)),
    Probe("/adminer.php", ("database-admin",)),
    Probe("/cpanel", ("hosting-panel",)),
)
assert len(PROBES) <= MAX_PATHS

#: Root (worst case with redirects) + one random path + one per probe.
MAX_REQUESTS = (MAX_REDIRECTS + 1) + 1 + len(PROBES)

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = sorted(f"{SLUG}.{code}" for code in PANELS)

_TOKEN_RE = re.compile(rb"[A-Za-z0-9+/=_-]{16,}")
_DIGITS_RE = re.compile(rb"\d+")
_SPACE_RE = re.compile(rb"\s+")


def fingerprint(body: bytes, *paths: str) -> str:
    """Hash of a page with what changes per request removed.

    The requested path (pages that echo the URL), long token-like values
    (CSRF tokens, nonces) and digits (timestamps) are dropped and white space
    collapsed, so the same catch-all page gives the same fingerprint for every
    address.
    """
    for path in paths:
        if path:
            body = body.replace(path.encode(), b"")
    body = _TOKEN_RE.sub(b"", body)
    body = _DIGITS_RE.sub(b"", body)
    body = _SPACE_RE.sub(b" ", body).strip()
    return hashlib.sha256(body).hexdigest()


def has_login_form(body: bytes) -> bool:
    """A password field inside a page that has a form."""
    return bool(_PASSWORD_FIELD_RE.search(body) and _FORM_RE.search(body))


def _panel_for(probe: Probe, body: bytes) -> Optional[Panel]:
    lowered = body.lower()
    for code in probe.panels:
        panel = PANELS[code]
        if panel.markers:
            if any(marker in lowered for marker in panel.markers):
                return panel
        elif _LOGIN_WORDS_RE.search(body):
            return panel
    return None


def classify(probe: Probe, status: int, body: bytes, *, url: str = "",
             soft404: Optional[str] = None) -> Optional[FindingData]:
    """Return a finding if this response is a real, public login panel.

    Pure function. ``soft404`` is the fingerprint of the site's answer for a
    random path (``None`` if that answer was not a 200 page); a page equal to
    it is a catch-all page, not a panel. The finding carries only path,
    status code and the panel's fixed reason text.
    """
    if status != 200 or not body:
        return None
    if not has_login_form(body):
        return None
    if soft404 is not None and fingerprint(body, probe.path) == soft404:
        return None
    panel = _panel_for(probe, body)
    if panel is None:
        return None
    return FindingData(
        code=f"{SLUG}.{panel.code}",
        severity=panel.severity,
        title=panel.title,
        description=(f"{probe.path} shows a login form to anyone ({panel.reason}). "
                     "A public login page is not a vulnerability on its own; limiting "
                     "who can reach it lowers the risk of password-guessing."),
        location=url,
        evidence={"path": probe.path, "status_code": status, "reason": panel.reason},
    )


def _host_and_scheme(value: str) -> Tuple[str, str]:
    value = (value or "").strip()
    candidate = value if "://" in value else f"https://{value}"
    parts = urlsplit(candidate)
    return parts.scheme, (parts.hostname or "")


class _BudgetExhausted(Exception):
    pass


def _safe_reason(exc: BaseException) -> str:
    if isinstance(exc, _BudgetExhausted):
        return f"not requested: {exc}"
    return f"request failed or refused: {str(exc)[:200]}"


class AdminExposureScanner(BaseScanner):
    """Requests a fixed list of admin/login addresses and reports public login forms."""

    slug = SLUG
    name = "Public admin and login pages"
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
                state["requests"] += cost
                raise
            state["requests"] += 1 + len(resp.history)
            return resp

        findings: List[FindingData] = []
        checks_run: List[str] = []
        skipped: List[Dict[str, str]] = []
        statuses: Dict[str, Any] = {}

        # 1. Site root, same-host redirects only: finds http vs https.
        base = f"{scheme}://{host}"
        try:
            root = get(f"{base}/", follow=True)
            final_scheme, final_host = _host_and_scheme(root.url)
            if final_host == host and final_scheme in ("http", "https"):
                base = f"{final_scheme}://{host}"
            statuses["/"] = root.status_code
        except _BudgetExhausted as exc:
            skipped.append({"check": "site-root", "reason": _safe_reason(exc)})
        except (ScannerRunError, ScannerValidationError) as exc:
            statuses["/"] = "error"
            skipped.append({"check": "site-root",
                            "reason": _safe_reason(exc) + "; paths tried on the address given"})

        # 2. Soft-404 reference: a random path that cannot exist.
        soft404: Optional[str] = None
        soft404_status: Any = None
        random_path = f"/mw-{secrets.token_hex(8)}-not-found"
        try:
            ref = get(base + random_path, follow=False)
            soft404_status = ref.status_code
            if ref.status_code == 200 and ref.content:
                soft404 = fingerprint(ref.content, random_path)
        except (_BudgetExhausted, ScannerRunError, ScannerValidationError) as exc:
            soft404_status = "error"
            skipped.append({"check": "soft-404-reference",
                            "reason": _safe_reason(exc) + "; login-form checks still applied"})

        # 3. The fixed list, one GET each, no redirects followed. One finding
        #    per panel kind (the first path that shows it).
        seen_codes = set()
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
                                          "could not tell whether a login page is there"})
                continue
            checks_run.append(probe.path)
            finding = classify(probe, resp.status_code, resp.content, url=url,
                               soft404=soft404)
            if finding and finding.code not in seen_codes:
                seen_codes.add(finding.code)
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


scanners.register(AdminExposureScanner)
