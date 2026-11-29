"""Local consent-banner data for the privacy-consent scanner (S4-02).

Two hand-written files in ``scanners/data/consent/`` (read from disk only,
nothing here makes a network request):

* ``cmps.json``: consent management platforms (CMPs). For each one the hosts
  its script is served from (to name the tool), the banner containers and the
  ``reject`` / ``accept`` / ``settings`` / ``save`` button selectors of its
  default banner, written from the vendor's own documentation.
* ``button_texts.json``: English button labels per role and the keywords a
  banner-like container must contain to count as a cookie banner (the
  heuristic used when no CMP selector matches).

Both files are untrusted input: size capped, every field checked. Any problem
raises :class:`ConsentDataError`, which the scanner turns into a failed scan
before a page is loaded, so a broken file never makes a site look as if it
had no banner.

Schema of ``cmps.json`` (``schema_version`` 1)::

    {"schema_version": 1, "generated_at": "YYYY-MM-DD", "seed_data": true,
     "note": "...",
     "cmps": [{"id": "onetrust", "name": "OneTrust",
               "hosts": ["cookielaw.org"],          # host and subdomains
               "containers": ["#onetrust-banner-sdk"],
               "buttons": {"reject": [...], "accept": [...],
                           "settings": [...], "save": [...]},
               "source": "https://..."}]}

Schema of ``button_texts.json`` (``schema_version`` 1)::

    {"schema_version": 1, "generated_at": "YYYY-MM-DD", "note": "...",
     "banner_keywords": ["cookie", ...],
     "buttons": {"reject": [...], "accept": [...], "settings": [...], "save": [...]}}

Labels are stored already normalised (:func:`normalise_label`) and must be
unique across roles. Selectors are limited to simple CSS (ids, classes,
attribute selectors, combinators) so a file cannot inject script.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DATA_DIR = Path(__file__).resolve().parent / "data" / "consent"
CMPS_PATH = DATA_DIR / "cmps.json"
TEXTS_PATH = DATA_DIR / "button_texts.json"
SCHEMA_VERSION = 1

ROLES = ("reject", "accept", "settings", "save")

MAX_FILE_BYTES = 512 * 1024
MAX_CMPS = 200
MAX_SELECTORS = 20
MAX_TEXTS = 200
MAX_LABEL_CHARS = 60

_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SELECTOR_RE = re.compile(r"^[A-Za-z0-9_#.\-\[\]=\"' :>,]{1,200}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EDGE_RE = re.compile(r"^[\W_]+|[\W_]+$")


class ConsentDataError(ValueError):
    """A consent data file is missing, too large or does not match the schema."""


def normalise_label(text: str) -> str:
    """Same rule as the browser script: lower case, spaces collapsed, edge punctuation removed."""
    return _EDGE_RE.sub("", " ".join(str(text or "").split()).lower())


@dataclass(frozen=True)
class Cmp:
    id: str
    name: str
    hosts: Tuple[str, ...]
    containers: Tuple[str, ...]
    buttons: Dict[str, Tuple[str, ...]]
    source: str

    def matches_host(self, host: str) -> bool:
        host = (host or "").rstrip(".").lower()
        return any(host == h or host.endswith("." + h) for h in self.hosts)


@dataclass
class ConsentData:
    generated_at: str
    seed_data: bool
    cmps: List[Cmp] = field(default_factory=list)
    texts: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    keywords: Tuple[str, ...] = ()

    def cmp_for_host(self, host: str) -> Optional[Cmp]:
        return next((c for c in self.cmps if c.matches_host(host)), None)

    def role_for_label(self, label: str) -> Optional[str]:
        label = normalise_label(label)
        return next((role for role in ROLES if label in self.texts.get(role, ())), None)

    def browser_rules(self) -> Dict[str, Any]:
        """Plain data for the in-page script (``scanners.browser``)."""
        return {
            "cmps": [{"name": c.name, "containers": list(c.containers),
                      "buttons": {r: list(c.buttons.get(r, ())) for r in ROLES}}
                     for c in self.cmps],
            "texts": {r: list(self.texts.get(r, ())) for r in ROLES},
            "keywords": list(self.keywords),
            "max_label": MAX_LABEL_CHARS,
        }


def _fail(where: str, problem: str) -> None:
    raise ConsentDataError(f"Consent data: {where}: {problem}")


def _list(value: Any, where: str, *, limit: int, allow_empty: bool = True) -> list:
    if not isinstance(value, list) or len(value) > limit or (not value and not allow_empty):
        _fail(where, f"must be a {'non-empty ' if not allow_empty else ''}list "
                     f"of at most {limit} items")
    return value


def _selectors(value: Any, where: str, *, allow_empty: bool = True) -> Tuple[str, ...]:
    items = _list(value, where, limit=MAX_SELECTORS, allow_empty=allow_empty)
    for i, sel in enumerate(items):
        if not isinstance(sel, str) or not _SELECTOR_RE.match(sel):
            _fail(f"{where}[{i}]", "must be a simple CSS selector (ids, classes, attributes)")
    return tuple(items)


def _header(data: Any, name: str, allowed: set) -> str:
    if not isinstance(data, dict):
        _fail(f"{name}: top level", "must be an object")
    if set(data) - allowed:
        _fail(f"{name}: top level", f"unknown keys {sorted(set(data) - allowed)}")
    if data.get("schema_version") != SCHEMA_VERSION:
        _fail(f"{name}: schema_version", f"must be {SCHEMA_VERSION}")
    generated_at = data.get("generated_at")
    if not isinstance(generated_at, str) or not _DATE_RE.match(generated_at):
        _fail(f"{name}: generated_at", "must be a YYYY-MM-DD date")
    note = data.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > 1000):
        _fail(f"{name}: note", "must be a string of at most 1000 characters")
    return generated_at


def _cmp(item: Any, where: str) -> Cmp:
    allowed = {"id", "name", "hosts", "containers", "buttons", "source"}
    if not isinstance(item, dict) or set(item) - allowed:
        _fail(where, f"must be an object with keys {sorted(allowed)}")
    cmp_id = item.get("id")
    if not isinstance(cmp_id, str) or not _ID_RE.match(cmp_id) or len(cmp_id) > 60:
        _fail(where, "'id' must be lower-case kebab-case")
    where = f"{where} ({cmp_id})"
    name = item.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        _fail(f"{where}.name", "must be a non-empty string of at most 80 characters")
    hosts = _list(item.get("hosts", []), f"{where}.hosts", limit=MAX_SELECTORS)
    for i, host in enumerate(hosts):
        if not isinstance(host, str) or not _HOST_RE.match(host):
            _fail(f"{where}.hosts[{i}]", "must be a lower-case DNS name with a dot")
    containers = _selectors(item.get("containers"), f"{where}.containers", allow_empty=False)
    buttons = item.get("buttons")
    if not isinstance(buttons, dict) or set(buttons) - set(ROLES):
        _fail(f"{where}.buttons", f"must be an object with keys from {', '.join(ROLES)}")
    parsed = {role: _selectors(buttons.get(role, []), f"{where}.buttons.{role}")
              for role in ROLES}
    source = item.get("source")
    if not isinstance(source, str) or not source.startswith("https://") or len(source) > 500:
        _fail(f"{where}.source", "must be an https:// URL")
    return Cmp(id=cmp_id, name=name.strip(), hosts=tuple(hosts), containers=containers,
               buttons=parsed, source=source)


def parse_consent_data(cmps_doc: Any, texts_doc: Any) -> ConsentData:
    """Validate both decoded documents and return :class:`ConsentData`."""
    generated_at = _header(cmps_doc, "cmps.json",
                           {"schema_version", "generated_at", "seed_data", "note", "cmps"})
    seed = cmps_doc.get("seed_data")
    if not isinstance(seed, bool):
        _fail("cmps.json: seed_data", "must be true or false")
    items = _list(cmps_doc.get("cmps"), "cmps.json: cmps", limit=MAX_CMPS, allow_empty=False)
    cmps = [_cmp(item, f"cmps[{i}]") for i, item in enumerate(items)]
    if len({c.id for c in cmps}) != len(cmps):
        _fail("cmps.json: cmps", "duplicate id")

    _header(texts_doc, "button_texts.json",
            {"schema_version", "generated_at", "note", "banner_keywords", "buttons"})
    keywords = _list(texts_doc.get("banner_keywords"), "button_texts.json: banner_keywords",
                     limit=50, allow_empty=False)
    for i, word in enumerate(keywords):
        if not isinstance(word, str) or not word.strip() or word != word.lower() or len(word) > 40:
            _fail(f"banner_keywords[{i}]", "must be a lower-case word of at most 40 characters")
    buttons = texts_doc.get("buttons")
    if not isinstance(buttons, dict) or set(buttons) != set(ROLES):
        _fail("button_texts.json: buttons", f"must have exactly the keys {', '.join(ROLES)}")
    texts: Dict[str, Tuple[str, ...]] = {}
    seen: Dict[str, str] = {}
    for role in ROLES:
        labels = _list(buttons[role], f"buttons.{role}", limit=MAX_TEXTS, allow_empty=False)
        for i, label in enumerate(labels):
            if (not isinstance(label, str) or not label or len(label) > MAX_LABEL_CHARS
                    or normalise_label(label) != label):
                _fail(f"buttons.{role}[{i}]",
                      f"must be a normalised label (lower case, single spaces, no edge "
                      f"punctuation) of at most {MAX_LABEL_CHARS} characters")
            if label in seen:
                _fail(f"buttons.{role}[{i}]", f"{label!r} is already listed under {seen[label]!r}")
            seen[label] = role
        texts[role] = tuple(labels)
    return ConsentData(generated_at=generated_at, seed_data=seed, cmps=cmps, texts=texts,
                       keywords=tuple(keywords))


def _read_json(path: Path) -> Any:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConsentDataError(f"Consent data {path.name} cannot be read: {exc.strerror}") from exc
    if size > MAX_FILE_BYTES:
        raise ConsentDataError(f"Consent data {path.name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ConsentDataError(f"Consent data {path.name} cannot be read: {exc.strerror}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise ConsentDataError(f"Consent data {path.name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConsentDataError(f"Consent data {path.name} is not valid JSON: {exc}") from exc


def load_consent_data(cmps_path: Optional[Path] = None,
                      texts_path: Optional[Path] = None) -> ConsentData:
    """Read and validate both files (cached per path and modification time)."""
    paths = (Path(cmps_path or CMPS_PATH), Path(texts_path or TEXTS_PATH))
    stamps = []
    for path in paths:
        try:
            stat = path.stat()
        except OSError as exc:
            raise ConsentDataError(
                f"Consent data {path.name} cannot be read: {exc.strerror}") from exc
        stamps.append((str(path), stat.st_mtime_ns, stat.st_size))
    return _load_cached(tuple(stamps))


@lru_cache(maxsize=4)
def _load_cached(stamps) -> ConsentData:
    (cmps_path, _, _), (texts_path, _, _) = stamps
    return parse_consent_data(_read_json(Path(cmps_path)), _read_json(Path(texts_path)))


def clear_cache() -> None:
    _load_cached.cache_clear()
