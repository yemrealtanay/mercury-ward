"""Strictly necessary cookie names (hosting, security, shop platforms).

``scanners/data/cookies/necessary_cookies.json`` lists cookies that a
website's own infrastructure sets so the site can work: bot protection and
load balancing (Cloudflare, AWS, Azure), CSRF tokens and shop carts. The
login / session names of ``session_cookies.json`` (the cookie-flags list)
count as necessary too.

The ``privacy-trackers`` scanner uses this list so that such cookies are
never reported as unknown third-party (possible tracking) cookies, and the
business report can say how many of the cookies are needed for the site to
work. A name in the tracker catalogue always wins over this list.

Local data only, hand-checked against each provider's own documentation;
nothing is fetched at scan time.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional, Tuple

DATA_PATH = Path(__file__).resolve().parent / "data" / "cookies" / "necessary_cookies.json"
MAX_FILE_BYTES = 128 * 1024
MAX_PATTERNS = 500

PURPOSES = ("security", "load balancing", "shopping cart", "website function", "login")

_PATTERN_RE = re.compile(r"^(?:\*[A-Za-z0-9_.\-]{1,100}|[A-Za-z0-9_.\-]{1,100}\*?)$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_KEYS = {"schema_version", "generated_at", "note", "necessary_cookies"}
_ITEM_KEYS = {"pattern", "provider", "purpose", "source"}


class NecessaryCookieDataError(ValueError):
    """The necessary-cookie file is missing, too large or malformed."""


@dataclass(frozen=True)
class _Rule:
    kind: str  # "exact" | "prefix" | "suffix"
    value: str
    provider: str
    purpose: str

    def matches(self, name: str) -> bool:
        if self.kind == "exact":
            return name == self.value
        if self.kind == "prefix":
            return name.startswith(self.value)
        return name.endswith(self.value)


@dataclass(frozen=True)
class NecessaryCookies:
    rules: Tuple[_Rule, ...]
    session_names: Any = None  # cookie_flags.SessionNames, or None
    generated_at: str = ""

    def match(self, name: str) -> Optional[Tuple[str, str]]:
        """``(provider, purpose)`` for a necessary cookie name, else ``None``."""
        lowered = (name or "").lower()
        if not lowered:
            return None
        # Exact names first, so "cart" beats a broader prefix rule.
        for rule in sorted(self.rules, key=lambda r: r.kind != "exact"):
            if rule.matches(lowered):
                return rule.provider, rule.purpose
        if self.session_names is not None and self.session_names.matches(name):
            return "website login or session", "login"
        return None


def parse_necessary_data(data: Any, session_names: Any = None) -> NecessaryCookies:
    if not isinstance(data, dict) or set(data) - _KEYS:
        raise NecessaryCookieDataError("Necessary cookie data: top level must be an object "
                                       "with known keys")
    if data.get("schema_version") != 1:
        raise NecessaryCookieDataError("Necessary cookie data: schema_version must be 1")
    if not isinstance(data.get("generated_at"), str) or not _DATE_RE.match(data["generated_at"]):
        raise NecessaryCookieDataError("Necessary cookie data: generated_at must be a "
                                       "YYYY-MM-DD date")
    items = data.get("necessary_cookies")
    if not isinstance(items, list) or not items or len(items) > MAX_PATTERNS:
        raise NecessaryCookieDataError("Necessary cookie data: necessary_cookies must be a "
                                       "non-empty list")
    rules = []
    for i, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != _ITEM_KEYS:
            raise NecessaryCookieDataError(
                f"Necessary cookie data: entry {i} must have exactly {sorted(_ITEM_KEYS)}")
        pattern = item["pattern"]
        if not isinstance(pattern, str) or not _PATTERN_RE.match(pattern):
            raise NecessaryCookieDataError(
                f"Necessary cookie data: entry {i} pattern must be a name, '<prefix>*' or "
                "'*<suffix>'")
        provider = item["provider"]
        if not isinstance(provider, str) or not provider.strip() or len(provider) > 100:
            raise NecessaryCookieDataError(f"Necessary cookie data: entry {i} needs a provider")
        if item["purpose"] not in PURPOSES:
            raise NecessaryCookieDataError(
                f"Necessary cookie data: entry {i} purpose must be one of {PURPOSES}")
        source = item["source"]
        if not isinstance(source, str) or not source.startswith("https://") or len(source) > 300:
            raise NecessaryCookieDataError(
                f"Necessary cookie data: entry {i} source must be an https URL")
        pattern = pattern.lower()
        if pattern.startswith("*"):
            rules.append(_Rule("suffix", pattern[1:], provider, item["purpose"]))
        elif pattern.endswith("*"):
            rules.append(_Rule("prefix", pattern[:-1], provider, item["purpose"]))
        else:
            rules.append(_Rule("exact", pattern, provider, item["purpose"]))
    return NecessaryCookies(rules=tuple(rules), session_names=session_names,
                            generated_at=data["generated_at"])


def load_necessary_cookies(path: Optional[Path] = None, *,
                           with_session_names: bool = True) -> NecessaryCookies:
    path = Path(path or DATA_PATH)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise NecessaryCookieDataError("Necessary cookie data: file is too large")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NecessaryCookieDataError(f"Necessary cookie data cannot be read: {exc}") from exc
    session_names = None
    if with_session_names:
        # Imported here: cookie_flags imports privacy_trackers, which imports us.
        from .cookie_flags import CookieDataError, load_session_names
        try:
            session_names = load_session_names()
        except CookieDataError as exc:
            raise NecessaryCookieDataError(f"Session cookie data cannot be used: {exc}") from exc
    return parse_necessary_data(data, session_names)


@lru_cache(maxsize=1)
def default_necessary_cookies() -> NecessaryCookies:
    """The shipped list (cached); raises :class:`NecessaryCookieDataError` if broken."""
    return load_necessary_cookies()
