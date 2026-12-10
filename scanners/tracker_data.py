"""Local tracker catalogue for the privacy-trackers scanner (S4-01).

The catalogue lives in ``scanners/data/trackers/trackers.json`` and is read
from disk only; nothing here makes a network request. It is hand-written from
each vendor's own documentation. Lists under a non-commercial licence
(DuckDuckGo Tracker Radar, Disconnect: CC BY-NC-SA) are **not** used.

The file is untrusted input as far as this module is concerned: its size is
capped and every field is checked. Any problem raises
:class:`TrackerDataError`, which the scanner turns into a failed scan before
the page is loaded, instead of reporting a site as free of trackers.

Schema (``schema_version`` 1)::

    {
      "schema_version": 1,
      "generated_at": "2026-11-29",
      "seed_data": true,                  # hand-made starter list
      "note": "...",                      # optional
      "trackers": [
        {
          "id": "google-analytics",       # lower-case kebab-case, unique
          "vendor": "Google Analytics",
          "category": "analytics",        # see CATEGORIES
          "match": [                      # at least one entry, or cookies
            {"host": "google-analytics.com"},            # host and subdomains
            {"host": "googletagmanager.com", "path": "/gtm.js"}   # + path glob
          ],
          "cookies": ["_ga", "_ga_*"],    # exact names or "<prefix>*"
          "note": "...",                  # optional
          "source": "https://..."         # vendor documentation
        }
      ]
    }

Matching rules (:meth:`TrackerCatalogue.match_host` and
:meth:`TrackerCatalogue.match_cookie`):

* ``host`` matches that exact host or any subdomain of it
  (``www.google-analytics.com``), never a name that only contains it
  (``google-analytics-fan.example``, ``evilgoogle-analytics.com``).
* ``path`` (optional) is a case-sensitive glob on the URL path (``*`` also
  matches ``/``); the query string is never part of it.
* A cookie pattern is an exact name, or a prefix followed by ``*``.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DATA_DIR = Path(__file__).resolve().parent / "data" / "trackers"
DEFAULT_PATH = DATA_DIR / "trackers.json"
SCHEMA_VERSION = 1

CATEGORIES = ("analytics", "advertising", "session_replay", "tag_manager", "social", "embedded",
              "other")

#: Upper bounds for an untrusted file.
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TRACKERS = 2000
MAX_MATCHES = 50
MAX_COOKIES = 50

_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~*/-]{0,200}$")
_COOKIE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}\*?$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class TrackerDataError(ValueError):
    """The tracker catalogue is missing, too large or does not match the schema."""


@dataclass(frozen=True)
class HostRule:
    host: str
    path: Optional[str] = None

    def matches(self, host: str, path: str) -> bool:
        if host != self.host and not host.endswith("." + self.host):
            return False
        if self.path is None:
            return True
        return fnmatch.fnmatchcase(path or "/", self.path)


@dataclass(frozen=True)
class Tracker:
    id: str
    vendor: str
    category: str
    rules: Tuple[HostRule, ...]
    cookies: Tuple[str, ...]
    source: str
    note: str = ""

    def matches_cookie(self, name: str) -> bool:
        for pattern in self.cookies:
            if pattern.endswith("*"):
                if name.startswith(pattern[:-1]):
                    return True
            elif name == pattern:
                return True
        return False


@dataclass
class TrackerCatalogue:
    generated_at: str
    seed_data: bool
    trackers: List[Tracker] = field(default_factory=list)

    def match_host(self, host: str, path: str = "/") -> Optional[Tracker]:
        """The tracker a request to ``host`` + ``path`` belongs to, if any.

        Rules with a path are tried before host-only rules, so
        ``googletagmanager.com/gtm.js`` is Tag Manager even if another entry
        lists the bare host.
        """
        host = (host or "").strip().rstrip(".").lower()
        if not host:
            return None
        for with_path in (True, False):
            for tracker in self.trackers:
                for rule in tracker.rules:
                    if (rule.path is not None) == with_path and rule.matches(host, path):
                        return tracker
        return None

    def match_cookie(self, name: str) -> Optional[Tracker]:
        for tracker in self.trackers:
            if tracker.matches_cookie(name or ""):
                return tracker
        return None

    def by_id(self, tracker_id: str) -> Optional[Tracker]:
        return next((t for t in self.trackers if t.id == tracker_id), None)


def _fail(where: str, problem: str) -> None:
    raise TrackerDataError(f"Tracker catalogue: {where}: {problem}")


def _text(value: Any, where: str, *, limit: int, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        _fail(where, f"must be a non-empty string of at most {limit} characters")
    return value.strip()


def _rule(item: Any, where: str) -> HostRule:
    if not isinstance(item, dict) or not item or set(item) - {"host", "path"}:
        _fail(where, "must be an object with 'host' and optional 'path'")
    host = item.get("host")
    if not isinstance(host, str) or not _HOST_RE.match(host):
        _fail(where, "'host' must be a lower-case DNS name with a dot")
    path = item.get("path")
    if path is not None and (not isinstance(path, str) or not _PATH_RE.match(path)):
        _fail(where, "'path' must start with '/' and use only URL path characters and '*'")
    return HostRule(host=host, path=path)


def _tracker(item: Any, where: str) -> Tracker:
    allowed = {"id", "vendor", "category", "match", "cookies", "source", "note"}
    if not isinstance(item, dict):
        _fail(where, "must be an object")
    if set(item) - allowed:
        _fail(where, f"unknown keys {sorted(set(item) - allowed)}")
    tracker_id = item.get("id")
    if not isinstance(tracker_id, str) or not _ID_RE.match(tracker_id) or len(tracker_id) > 60:
        _fail(where, "'id' must be lower-case kebab-case")
    where = f"{where} ({tracker_id})"
    vendor = _text(item.get("vendor"), f"{where}.vendor", limit=100)
    category = item.get("category")
    if category not in CATEGORIES:
        _fail(where, f"'category' must be one of {', '.join(CATEGORIES)}")
    matches = item.get("match", [])
    if not isinstance(matches, list) or len(matches) > MAX_MATCHES:
        _fail(f"{where}.match", "must be a list (size limit)")
    rules = tuple(_rule(m, f"{where}.match[{i}]") for i, m in enumerate(matches))
    cookies = item.get("cookies", [])
    if not isinstance(cookies, list) or len(cookies) > MAX_COOKIES:
        _fail(f"{where}.cookies", "must be a list (size limit)")
    for i, pattern in enumerate(cookies):
        if not isinstance(pattern, str) or not _COOKIE_RE.match(pattern) or pattern == "*":
            _fail(f"{where}.cookies[{i}]", "must be a cookie name or '<prefix>*'")
    if not rules and not cookies:
        _fail(where, "needs at least one 'match' rule or cookie pattern")
    source = item.get("source")
    if not isinstance(source, str) or not source.startswith("https://") or len(source) > 500:
        _fail(f"{where}.source", "must be an https:// URL")
    note = _text(item.get("note"), f"{where}.note", limit=500, required=False)
    return Tracker(id=tracker_id, vendor=vendor, category=category, rules=rules,
                   cookies=tuple(cookies), source=source, note=note)


def parse_tracker_data(data: Any) -> TrackerCatalogue:
    """Validate an already-decoded document and return :class:`TrackerCatalogue`."""
    if not isinstance(data, dict):
        _fail("top level", "must be an object")
    allowed = {"schema_version", "generated_at", "seed_data", "note", "trackers"}
    if set(data) - allowed:
        _fail("top level", f"unknown keys {sorted(set(data) - allowed)}")
    if data.get("schema_version") != SCHEMA_VERSION:
        _fail("schema_version", f"must be {SCHEMA_VERSION}")
    generated_at = data.get("generated_at")
    if not isinstance(generated_at, str) or not _DATE_RE.match(generated_at):
        _fail("generated_at", "must be a YYYY-MM-DD date")
    seed = data.get("seed_data")
    if not isinstance(seed, bool):
        _fail("seed_data", "must be true or false")
    _text(data.get("note"), "note", limit=1000, required=False)
    trackers = data.get("trackers")
    if not isinstance(trackers, list) or not trackers or len(trackers) > MAX_TRACKERS:
        _fail("trackers", "must be a non-empty list (size limit)")
    parsed = [_tracker(t, f"trackers[{i}]") for i, t in enumerate(trackers)]
    seen = set()
    for tracker in parsed:
        if tracker.id in seen:
            _fail("trackers", f"duplicate id {tracker.id!r}")
        seen.add(tracker.id)
    return TrackerCatalogue(generated_at=generated_at, seed_data=seed, trackers=parsed)


def load_tracker_data(path: Optional[Path] = None) -> TrackerCatalogue:
    """Read and validate the catalogue (cached per path and modification time)."""
    path = Path(path or DEFAULT_PATH)
    try:
        stat = path.stat()
    except OSError as exc:
        raise TrackerDataError(
            f"Tracker catalogue {path.name} cannot be read: {exc.strerror}") from exc
    return _load_cached(str(path), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4)
def _load_cached(path: str, _mtime_ns: int, size: int) -> TrackerCatalogue:
    name = Path(path).name
    if size > MAX_FILE_BYTES:
        raise TrackerDataError(f"Tracker catalogue {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise TrackerDataError(f"Tracker catalogue {name} cannot be read: {exc.strerror}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise TrackerDataError(f"Tracker catalogue {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TrackerDataError(f"Tracker catalogue {name} is not valid JSON: {exc}") from exc
    return parse_tracker_data(data)


def clear_cache() -> None:
    _load_cached.cache_clear()
