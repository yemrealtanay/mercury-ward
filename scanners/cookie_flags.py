"""Security flags of first-party cookies (S4-02), a passive scanner without a browser.

One normal visit: ``GET`` of the page the user gave through
``netguard.safe_get``, redirects followed hop by hop by us (at most
:data:`MAX_REDIRECTS`, every hop checked by netguard), no body read. Every
``Set-Cookie`` line of every hop is read from ``header_items`` (duplicates
kept). No browser is needed, so this runs in containers without the
Chromium seccomp profile too.

Only **first-party** cookies count: those set by a response from the
target's own site (same registrable domain, see
:func:`scanners.privacy_trackers.site_key`) with a ``Domain`` attribute, if
any, that the browser would accept. Cookies that delete themselves
(``Max-Age<=0`` or an ``Expires`` date in the past) are ignored.

Checks (one finding per code, listing the cookie names):

* ``missing-secure`` (medium): no ``Secure`` on an HTTPS site, so the cookie
  can also travel over plain HTTP.
* ``session-cookie-without-httponly`` (medium): a cookie with a usual
  session/login name (``scanners/data/cookies/session_cookies.json``)
  without ``HttpOnly``, so page scripts (and injected scripts) can read it.
* ``samesite-none-without-secure`` (medium): ``SameSite=None`` without
  ``Secure``; browsers reject such cookies, and the intent (cross-site use)
  needs ``Secure`` anyway.
* ``missing-samesite`` (low): no ``SameSite`` attribute; browsers then
  default to ``Lax``, but the behaviour differs between browsers.

http-headers (S1) has no cookie check, so nothing is duplicated. **Cookie
values are never stored**: the parser drops the value at once; evidence is
the cookie name, the missing flag and the host that set it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from . import netguard
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError
from .http_headers import HttpHeadersScanner
from .privacy_trackers import site_key
from .registry import scanners

FINDING_CODES = [
    "cookie-flags.missing-secure",
    "cookie-flags.session-cookie-without-httponly",
    "cookie-flags.samesite-none-without-secure",
    "cookie-flags.missing-samesite",
]

CHECKS = [
    "set-cookie-headers",
    "secure-flag",
    "httponly-on-session-cookies",
    "samesite-none-with-secure",
    "samesite-attribute",
]

DATA_PATH = Path(__file__).resolve().parent / "data" / "cookies" / "session_cookies.json"
MAX_FILE_BYTES = 128 * 1024
MAX_PATTERNS = 500
MAX_REDIRECTS = 5
MAX_COOKIES_LISTED = 20
MAX_NAME_CHARS = 100

_PATTERN_RE = re.compile(r"^(?:\*[A-Za-z0-9_.\-]{1,100}|[A-Za-z0-9_.\-]{1,100}\*?)$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class CookieDataError(ValueError):
    """The session-cookie name file is missing, too large or malformed."""


@dataclass(frozen=True)
class SessionNames:
    exact: frozenset
    prefixes: Tuple[str, ...]
    suffixes: Tuple[str, ...]

    def matches(self, name: str) -> bool:
        name = (name or "").lower()
        return (name in self.exact or any(name.startswith(p) for p in self.prefixes)
                or any(name.endswith(s) for s in self.suffixes))


def parse_session_data(data: Any) -> SessionNames:
    if not isinstance(data, dict) or set(data) - {"schema_version", "generated_at", "note",
                                                  "session_cookies"}:
        raise CookieDataError("Session cookie data: top level must be an object with known keys")
    if data.get("schema_version") != 1:
        raise CookieDataError("Session cookie data: schema_version must be 1")
    if not isinstance(data.get("generated_at"), str) or not _DATE_RE.match(data["generated_at"]):
        raise CookieDataError("Session cookie data: generated_at must be a YYYY-MM-DD date")
    items = data.get("session_cookies")
    if not isinstance(items, list) or not items or len(items) > MAX_PATTERNS:
        raise CookieDataError("Session cookie data: session_cookies must be a non-empty list")
    exact, prefixes, suffixes = set(), [], []
    for i, item in enumerate(items):
        if not isinstance(item, dict) or set(item) - {"pattern", "framework"}:
            raise CookieDataError(f"Session cookie data: entry {i} must have 'pattern' and 'framework'")
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or not _PATTERN_RE.match(pattern):
            raise CookieDataError(
                f"Session cookie data: entry {i} pattern must be a name, '<prefix>*' or '*<suffix>'")
        framework = item.get("framework")
        if not isinstance(framework, str) or not framework.strip() or len(framework) > 100:
            raise CookieDataError(f"Session cookie data: entry {i} needs a framework name")
        pattern = pattern.lower()
        if pattern.startswith("*"):
            suffixes.append(pattern[1:])
        elif pattern.endswith("*"):
            prefixes.append(pattern[:-1])
        else:
            exact.add(pattern)
    return SessionNames(exact=frozenset(exact), prefixes=tuple(prefixes), suffixes=tuple(suffixes))


def load_session_names(path: Optional[Path] = None) -> SessionNames:
    path = Path(path or DATA_PATH)
    try:
        stat = path.stat()
    except OSError as exc:
        raise CookieDataError(f"Session cookie data {path.name} cannot be read: {exc.strerror}") from exc
    return _load_cached(str(path), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4)
def _load_cached(path: str, _mtime: int, size: int) -> SessionNames:
    name = Path(path).name
    if size > MAX_FILE_BYTES:
        raise CookieDataError(f"Session cookie data {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
        data = json.loads(raw.decode("utf-8"))
    except OSError as exc:
        raise CookieDataError(f"Session cookie data {name} cannot be read: {exc.strerror}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CookieDataError(f"Session cookie data {name} is not valid JSON: {exc}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise CookieDataError(f"Session cookie data {name} is larger than {MAX_FILE_BYTES} bytes")
    return parse_session_data(data)


def clear_cache() -> None:
    _load_cached.cache_clear()


# ---------------------------------------------------------------------------
# Parsing (pure)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SetCookie:
    """One Set-Cookie line without its value (there is no value field on purpose)."""

    name: str
    host: str           # host of the response that set it
    https: bool         # set by an https:// response
    secure: bool
    http_only: bool
    same_site: str      # "strict", "lax", "none", "" (absent) or "invalid"
    domain: str         # Domain attribute (lower case, no leading dot) or ""
    deletes: bool       # Max-Age<=0 or Expires in the past


def parse_set_cookie(line: str, *, host: str, https: bool,
                     now: Optional[datetime] = None) -> Optional[SetCookie]:
    """Parse one Set-Cookie value; the cookie value is discarded immediately."""
    parts = str(line or "").split(";")
    first = parts[0]
    if "=" not in first:
        return None
    name = first.split("=", 1)[0].strip()
    del first  # holds the value
    if not name or len(name) > MAX_NAME_CHARS:
        return None
    secure = http_only = deletes = False
    same_site = domain = ""
    now = now or datetime.now(timezone.utc)
    for attr in parts[1:]:
        key, _, value = attr.partition("=")
        key, value = key.strip().lower(), value.strip()
        if key == "secure":
            secure = True
        elif key == "httponly":
            http_only = True
        elif key == "samesite":
            same_site = value.lower() if value.lower() in ("strict", "lax", "none") else "invalid"
        elif key == "domain":
            domain = value.lstrip(".").lower()
        elif key == "max-age":
            try:
                deletes = int(value) <= 0
            except ValueError:
                pass
        elif key == "expires" and not deletes:
            try:
                when = parsedate_to_datetime(value)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                deletes = when < now
            except (TypeError, ValueError, IndexError, OverflowError):
                pass
    return SetCookie(name=name, host=host, https=https, secure=secure, http_only=http_only,
                     same_site=same_site, domain=domain, deletes=deletes)


def cookies_from_hops(hops: Iterable[Tuple[str, List[Tuple[str, str]]]]) -> List[SetCookie]:
    """``[(url, header_items), ...]`` -> every parsed Set-Cookie line, in order."""
    found = []
    for url, items in hops:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        for key, value in items:
            if key.lower() != "set-cookie":
                continue
            for line in str(value).split("\n"):  # some servers fold several lines
                cookie = parse_set_cookie(line, host=host, https=parts.scheme == "https")
                if cookie is not None:
                    found.append(cookie)
    return found


def _domain_accepted(cookie: SetCookie) -> bool:
    """The browser accepts the Domain attribute (host itself or a parent of it)."""
    if not cookie.domain:
        return True
    return cookie.host == cookie.domain or cookie.host.endswith("." + cookie.domain)


def analyse(cookies: List[SetCookie], session_names: SessionNames, *, site_host: str,
            https_site: bool, url: str) -> Dict[str, Any]:
    first_party: Dict[str, SetCookie] = {}
    third_party_hosts: List[str] = []
    ignored = {"third_party": 0, "rejected_domain": 0, "deletions": 0}
    for cookie in cookies:
        if site_key(cookie.host) != site_key(site_host):
            ignored["third_party"] += 1
            if cookie.host not in third_party_hosts:
                third_party_hosts.append(cookie.host)
            continue
        if not _domain_accepted(cookie) or site_key(cookie.domain or cookie.host) != site_key(site_host):
            ignored["rejected_domain"] += 1
            continue
        if cookie.deletes:
            ignored["deletions"] += 1
            first_party.pop(cookie.name, None)
            continue
        first_party[cookie.name] = cookie  # a later line replaces an earlier one

    problems: Dict[str, List[Dict[str, str]]] = {code: [] for code in FINDING_CODES}
    for cookie in first_party.values():
        def entry(missing: str, cookie: SetCookie = cookie) -> Dict[str, str]:
            return {"name": cookie.name, "missing": missing, "set_by_host": cookie.host}

        if https_site and not cookie.secure:
            problems["cookie-flags.missing-secure"].append(entry("Secure"))
        if session_names.matches(cookie.name) and not cookie.http_only:
            problems["cookie-flags.session-cookie-without-httponly"].append(entry("HttpOnly"))
        if cookie.same_site == "none" and not cookie.secure:
            problems["cookie-flags.samesite-none-without-secure"].append(entry("Secure (with SameSite=None)"))
        if cookie.same_site in ("", "invalid"):
            problems["cookie-flags.missing-samesite"].append(
                entry("SameSite" if cookie.same_site == "" else "SameSite (invalid value)"))

    texts = {
        "cookie-flags.missing-secure": (
            "medium", "Cookie(s) without the Secure flag on an HTTPS site",
            "These cookies have no Secure flag, so the browser may also send them over plain "
            "HTTP, where they can be read or changed on the way."),
        "cookie-flags.session-cookie-without-httponly": (
            "medium", "Session cookie(s) readable by page scripts (no HttpOnly)",
            "These cookies have names that usually hold a login or session id, and no HttpOnly "
            "flag, so any script on the page, including an injected one, can read them."),
        "cookie-flags.samesite-none-without-secure": (
            "medium", "Cookie(s) with SameSite=None but without Secure",
            "SameSite=None cookies must also be Secure; current browsers reject them otherwise, "
            "so features that rely on them may break."),
        "cookie-flags.missing-samesite": (
            "low", "Cookie(s) without a SameSite attribute",
            "Without SameSite the browser picks its own default (Lax in current Chromium and "
            "Firefox), which differs between browsers; setting it explicitly protects against "
            "cross-site request forgery more predictably."),
    }
    findings = []
    for code in FINDING_CODES:
        items = problems[code]
        if not items:
            continue
        severity, title, description = texts[code]
        findings.append(FindingData(
            code=code, severity=severity, title=title,
            description=description + " Cookie names: "
            + ", ".join(i["name"] for i in items[:MAX_COOKIES_LISTED]) + ".",
            location=url,
            evidence={"cookies": items[:MAX_COOKIES_LISTED], "cookie_count": len(items)},
        ))
    return {
        "findings": findings,
        "metadata": {
            "first_party_cookies": [
                {"name": c.name, "secure": c.secure, "http_only": c.http_only,
                 "same_site": c.same_site or None, "session_like": session_names.matches(c.name),
                 "set_by_host": c.host}
                for c in list(first_party.values())[:50]],
            "first_party_cookie_count": len(first_party),
            "ignored": ignored,
            "third_party_hosts": third_party_hosts[:10],
        },
    }


class CookieFlagsScanner(BaseScanner):
    """Reads the Set-Cookie headers of one normal visit (no browser)."""

    slug = "cookie-flags"
    name = "Cookie security flags"
    target_kinds = ("url", "domain")
    is_active = False

    data_path = None  # overridable in tests

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def run(self, target, *, scan=None) -> ScanResult:
        try:
            session_names = load_session_names(self.data_path)
        except CookieDataError as exc:
            raise ScannerRunError(f"Local data cannot be used: {exc}") from exc
        url = HttpHeadersScanner.build_url(target.value)
        hops: List[Tuple[str, List[Tuple[str, str]]]] = []
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            response = netguard.safe_get(current, max_bytes=0, follow_redirects=False)
            items = list(getattr(response, "header_items", None) or response.headers.items())
            hops.append((current, items))
            location = next((v for k, v in items if k.lower() == "location"), None)
            if response.status_code in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            break
        else:
            raise ScannerRunError(f"Too many redirects (more than {MAX_REDIRECTS}).")

        final_url = hops[-1][0]
        site_host = (urlsplit(url).hostname or "").lower()
        https_site = urlsplit(final_url).scheme == "https"
        outcome = analyse(cookies_from_hops(hops), session_names, site_host=site_host,
                          https_site=https_site, url=final_url)
        checks_run = [c for c in CHECKS if https_site or c != "secure-flag"]
        skipped = [{"check": "cookies-set-by-scripts",
                    "reason": "only cookies in the HTTP response headers of this page and its "
                              "redirects are checked; cookies set by scripts, by other pages or "
                              "after login are not"}]
        if not https_site:
            skipped.append({"check": "secure-flag",
                            "reason": "the page was not reached over HTTPS, so the Secure "
                                      "flag check does not apply"})
        return ScanResult(
            findings=outcome["findings"], checks_run=checks_run, checks_skipped=skipped,
            metadata={"requested_url": url, "final_url": final_url,
                      "redirects": len(hops) - 1, "https": https_site,
                      "finding_count": len(outcome["findings"]), **outcome["metadata"]})


scanners.register(CookieFlagsScanner)
