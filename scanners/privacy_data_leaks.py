"""Does the page hand visitor data to other companies? (S4-03), a passive scanner with a browser.

Two page loads in the sandboxed browser of :mod:`scanners.browser` (every
S4-01/S4-02 network rule applies: every request fetched by us through
``netguard.safe_get``, ``GET`` only, lab mode contacts only the lab host).
This scanner **never clicks, types or scrolls**.

1. **Normal visit** (no test values): third-party request addresses are
   checked for values that look like an e-mail address or a phone number
   (``personal-data-in-third-party-request``). Only the kind of value, the
   parameter name and the host are kept, never the value.
2. **Canary visit**: the page is opened once more with made-up, clearly
   artificial test values in its address::

       ?email=mw-canary-<random>@example.invalid&name=MWCanary<random>&phone=07700900<nnn>

   ``example.invalid`` can never be a real mailbox (RFC 2606 / RFC 6761) and
   07700 900000-900999 is Ofcom's range of numbers reserved for drama, never
   given to anyone. New random values for every scan. Every request the page
   then makes is looked at **in memory, before it is sent** (the browser
   layer's inspector hook): its full address and, for ``POST`` beacons and
   form posts (which are never sent anyway), its body. The test values are
   searched as they are, URL-encoded (up to three times), base64 (any
   alignment, also URL-safe) and as SHA-256 / MD5 hashes of the usual
   normalised forms (lower case; phone also as +44 / 44 digits).

   * plain / encoded / base64 → ``page-url-sent-to-third-party``: the page's
     full address (with whatever a visitor's address contains, such as a
     search or a form's ``GET`` values) is shared with that company;
   * hash → ``hashed-data-sent-to-third-party``: the page deliberately hashes
     visitor details for matching (e.g. "advanced matching" pixels).

   A third-party request that contains a test value is **withheld**: it is
   recorded and aborted, so the test values reach the target site only,
   never Google, Meta or any other company.

What is kept: host, vendor and category from the local tracker catalogue,
parameter **name**, which test field (email/name/phone) and the form
(plain/url-encoded/base64/sha256/md5). Never a value, a body or a full URL.
The test values exist only in this process's memory for the scan; every
output is checked for them before it is returned (:func:`scrub`), and they
are never logged. Texts are worded "we could not find" / "check with your
privacy adviser": automated check, not legal advice.

:func:`analyse` is pure (it reads the recorded hits);
:meth:`PrivacyDataLeaksScanner.run` only loads the page twice.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, unquote, unquote_plus, urlencode, urlsplit, urlunsplit

from . import browser
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, ScannerValidationError
from .http_headers import HttpHeadersScanner
from .privacy_trackers import PrivacyTrackersScanner, is_third_party
from .registry import scanners
from .tracker_data import TrackerCatalogue, TrackerDataError, load_tracker_data

FINDING_CODES = [
    "privacy-data-leaks.page-url-sent-to-third-party",
    "privacy-data-leaks.hashed-data-sent-to-third-party",
    "privacy-data-leaks.personal-data-in-third-party-request",
]

CHECKS = [
    "personal-data-in-third-party-urls",
    "test-values-in-third-party-urls",
    "test-values-in-request-bodies",
    "hashed-test-values",
]

#: Categories whose receiving the page address is "high"; others are "medium".
TRACKING_CATEGORIES = ("advertising", "analytics", "social", "session_replay")
CATEGORY_LABELS = {"advertising": "advertising", "session_replay": "session recording",
                   "social": "social media", "analytics": "analytics",
                   "tag_manager": "tag manager", "embedded": "embedded service",
                   "other": "other"}

FORM_PLAIN = "plain"
FORM_ENCODED = "url-encoded"
FORM_BASE64 = "base64"
FORM_SHA256 = "sha256"
FORM_MD5 = "md5"
HASH_FORMS = (FORM_SHA256, FORM_MD5)

CANARY_LABEL = "[canary]"
CAPTURE_SECONDS = 40.0
MAX_HITS = 500
MAX_HOSTS = 5
MAX_PARAMS = 10
MAX_FINDINGS_PER_CODE = 10
MAX_DECODE_LEVELS = 3
MAX_JSON_DEPTH = 6
MAX_PARAM_CHARS = 50

NOT_LEGAL_ADVICE = "Automated check, not legal advice."
CANARY_NOTE = (
    "The scanner opened the page with made-up test values in its address "
    "(an e-mail address at example.invalid, a made-up name and a phone number from "
    "a range reserved for drama). No real person's data was used, and the request "
    "carrying the test values was not sent to this company.")

_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]{1,64}@[a-z0-9\-]{1,63}(?:\.[a-z0-9\-]{1,63})*\.([a-z]{2,24})")
#: "logo@2x.png" is a file name, not an address.
_FILE_TLDS = frozenset({"png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "js", "css",
                        "map", "woff", "woff2", "ttf", "html", "htm", "php", "json", "mp4"})
_PHONE_PARAM_RE = re.compile(r"(?i)^(?:.*[_\-.\[])?(?:phone|telephone|tel|mobile|msisdn|cell|ph)(?:[_\-.\]].*)?$")
_PHONE_VALUE_RE = re.compile(r"^\+?\d{10,15}$")
_PARAM_SAFE_RE = re.compile(r"[^A-Za-z0-9_.\-\[\]:]")


# ---------------------------------------------------------------------------
# Test values ("canary")
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Needle:
    text: str           # what is searched (lower case unless case_sensitive)
    field: str          # "email", "name" or "phone"
    form: str           # FORM_*
    case_sensitive: bool = False


@dataclass(frozen=True)
class Canary:
    """Made-up test values for one scan. Never stored, logged or reported."""

    email: str
    name: str
    phone: str

    @classmethod
    def new(cls) -> "Canary":
        token = secrets.token_hex(6)
        return cls(email=f"mw-canary-{token}@example.invalid",
                   name=f"MWCanary{token}",
                   phone=f"07700900{secrets.randbelow(1000):03d}")

    def literals(self) -> List[str]:
        """Strings that identify this scan's test values in any encoding (for scrub)."""
        token = self.email[len("mw-canary-"):].split("@", 1)[0]
        return [token, self.phone, self.phone[1:]]

    def params(self) -> List[Tuple[str, str]]:
        return [("email", self.email), ("name", self.name), ("phone", self.phone)]

    def variants(self) -> Dict[str, List[str]]:
        """Each field in the forms a page may normalise it to before hashing."""
        national = self.phone[1:]
        return {
            "email": _unique([self.email, self.email.lower()]),
            "name": _unique([self.name, self.name.lower()]),
            "phone": _unique([self.phone, "+44" + national, "44" + national]),
        }

    def url(self, page_url: str) -> str:
        """``page_url`` with the test values added to its query."""
        parts = urlsplit(page_url)
        query = parts.query + ("&" if parts.query else "") + urlencode(self.params())
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


def _unique(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _b64_fragments(raw: bytes) -> Set[str]:
    """Base64 text of ``raw`` at every byte alignment inside a longer string.

    The characters that depend on neighbouring bytes are dropped, so the
    fragment is found whatever comes before or after the value.
    """
    found: Set[str] = set()
    for offset in range(3):
        data = b"\0" * offset + raw
        encoded = base64.b64encode(data).decode("ascii").rstrip("=")
        start = -(-8 * offset // 6)
        end = (8 * len(data)) // 6
        fragment = encoded[start:end]
        if len(fragment) >= 12:
            found.add(fragment)
            found.add(fragment.replace("+", "-").replace("/", "_"))
    return found


def needles_for(canary: Canary) -> List[Needle]:
    needles: List[Needle] = []
    for field_name, values in canary.variants().items():
        for value in values:
            raw = value.encode("utf-8")
            needles.append(Needle(value.lower(), field_name, FORM_PLAIN))
            for fragment in _b64_fragments(raw):
                needles.append(Needle(fragment, field_name, FORM_BASE64, case_sensitive=True))
            for form, algorithm in ((FORM_SHA256, hashlib.sha256), (FORM_MD5, hashlib.md5)):
                digest = algorithm(raw).digest()
                needles.append(Needle(digest.hex(), field_name, form))
                b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
                needles.append(Needle(b64, field_name, form, case_sensitive=True))
                needles.append(Needle(b64.replace("+", "-").replace("/", "_"), field_name, form,
                                      case_sensitive=True))
    unique: Dict[Tuple[str, bool], Needle] = {}
    for needle in needles:
        unique.setdefault((needle.text, needle.case_sensitive), needle)
    return list(unique.values())


def _layers(text: str) -> List[str]:
    """``text`` and its URL-decoded forms (up to MAX_DECODE_LEVELS levels)."""
    layers = [text]
    current = text
    for _ in range(MAX_DECODE_LEVELS):
        decoded = unquote(current)
        if decoded == current:
            break
        layers.append(decoded)
        current = decoded
    plus = unquote_plus(current)
    if plus not in layers:
        layers.append(plus)
    return layers


def find_in(text: str, needles: Sequence[Needle]) -> List[Tuple[Needle, str]]:
    """Every needle found in ``text`` with its form (plain vs url-encoded)."""
    if not text:
        return []
    layers = _layers(text)
    lowered = [layer.lower() for layer in layers]
    hits: List[Tuple[Needle, str]] = []
    for needle in needles:
        pool = layers if needle.case_sensitive else lowered
        index = next((i for i, layer in enumerate(pool) if needle.text in layer), None)
        if index is None:
            continue
        form = needle.form
        if form == FORM_PLAIN and (index > 0 or len(layers) > 1):
            # Found only after decoding, or inside a value that is itself
            # URL-encoded (e.g. a whole page address passed as a parameter).
            form = FORM_ENCODED
        hits.append((needle, form))
    return hits


# ---------------------------------------------------------------------------
# Where in a request a value sits
# ---------------------------------------------------------------------------

def _param_label(name: str, needles: Sequence[Needle] = ()) -> str:
    label = _PARAM_SAFE_RE.sub("", unquote_plus(name or ""))[:MAX_PARAM_CHARS]
    if not label:
        return "(unnamed)"
    lowered = label.lower()
    if any((n.text in label) if n.case_sensitive else (n.text in lowered) for n in needles):
        return "(in a parameter name)"
    return label


def _query_pieces(url: str) -> List[Tuple[str, str]]:
    """``[(parameter name, raw value), ...]`` plus ``("(path)", path)``; values not decoded."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    pieces = [("(path)", parts.path or "")]
    for pair in (parts.query or "").split("&"):
        if not pair:
            continue
        name, _, value = pair.partition("=")
        pieces.append((name, value))
    return pieces


def _json_pieces(data: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, str]]:
    if depth > MAX_JSON_DEPTH:
        return []
    pieces: List[Tuple[str, str]] = []
    if isinstance(data, dict):
        for key, value in list(data.items())[:200]:
            path = f"{prefix}.{key}" if prefix else str(key)
            pieces += _json_pieces(value, path, depth + 1)
    elif isinstance(data, list):
        for value in data[:200]:
            pieces += _json_pieces(value, prefix + "[]", depth + 1)
    elif isinstance(data, str):
        pieces.append((prefix or "(body)", data))
    return pieces


def _body_pieces(body: bytes) -> List[Tuple[str, str]]:
    text = body.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            return _json_pieces(json.loads(stripped)) or [("(body)", text)]
        except ValueError:
            pass
    if "=" in text and "\n" not in stripped and " " not in stripped:
        pieces = []
        for pair in stripped.split("&"):
            name, _, value = pair.partition("=")
            pieces.append((name, value))
        return pieces
    return [("(body)", text)]


# ---------------------------------------------------------------------------
# Inspectors (called by the browser for every request, in memory)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LeakHit:
    """A test value seen in a request. No value, no URL."""

    host: str
    tracker_id: str     # "" if not in the catalogue
    vendor: str
    category: str       # catalogue category or "" (unknown)
    field: str          # email / name / phone
    form: str           # FORM_*
    where: str          # "url" or "body"
    param: str
    method: str


@dataclass(frozen=True)
class PersonalHit:
    """An e-mail- or phone-like value on the normal visit. No value."""

    host: str
    tracker_id: str
    vendor: str
    category: str
    kind: str           # "email" or "phone"
    param: str


def _tracker(catalogue: TrackerCatalogue, host: str, url: str):
    try:
        path = urlsplit(url).path or "/"
    except ValueError:
        path = "/"
    tracker = catalogue.match_host(host, path)
    if tracker is None:
        return "", "", ""
    return tracker.id, tracker.vendor, tracker.category


class CanaryInspector:
    """Looks for the test values in third-party requests; withholds those requests."""

    def __init__(self, needles: Sequence[Needle], site_host: str, catalogue: TrackerCatalogue):
        self.needles = list(needles)
        self.site_host = site_host
        self.catalogue = catalogue
        self.hits: Set[LeakHit] = set()
        self.third_party_requests = 0
        self.bodies_checked = 0
        self.withheld = 0

    def __call__(self, url: str, method: str, body: Optional[bytes]) -> bool:
        host = browser.url_host(url)
        if not host or not is_third_party(host, self.site_host):
            return False
        self.third_party_requests += 1
        found = False
        tracker_id, vendor, category = _tracker(self.catalogue, host, url)
        sources = [("url", piece) for piece in _query_pieces(url)]
        if body:
            self.bodies_checked += 1
            sources += [("body", piece) for piece in _body_pieces(body)]
        for where, (name, value) in sources:
            matches = [(n, f, None) for n, f in find_in(value, self.needles)]
            if name not in ("(path)", "(body)"):
                # A value written into a parameter name counts too.
                matches += [(n, f, "(in a parameter name)") for n, f in find_in(name, self.needles)]
            for needle, form, label in matches:
                found = True
                if len(self.hits) >= MAX_HITS:
                    break
                param = label or (name if name in ("(path)", "(body)")
                                  else _param_label(name, self.needles))
                self.hits.add(LeakHit(host=host, tracker_id=tracker_id, vendor=vendor,
                                      category=category, field=needle.field, form=form,
                                      where=where, param=param, method=method))
        if found:
            self.withheld += 1
        return found  # withhold: the test values never reach a third party


def personal_values(name: str, raw_value: str) -> List[str]:
    """Kinds of personal data ("email", "phone") a query value looks like."""
    kinds = []
    text = _layers(raw_value)[-1].strip().lower()
    for match in _EMAIL_RE.finditer(text):
        if match.group(1) not in _FILE_TLDS:
            kinds.append("email")
            break
    # Phone numbers only in parameters named like one: tracker addresses are
    # full of long numbers (ids, timestamps) that are not phone numbers.
    digits = re.sub(r"[\s\-().]", "", text)
    if (_PHONE_PARAM_RE.match(unquote_plus(name or "").strip())
            and _PHONE_VALUE_RE.match(digits) and digits.startswith(("+", "0", "44"))):
        kinds.append("phone")
    return kinds


class PersonalDataInspector:
    """Normal visit: e-mail / phone-like values in third-party request addresses."""

    def __init__(self, site_host: str, catalogue: TrackerCatalogue):
        self.site_host = site_host
        self.catalogue = catalogue
        self.hits: Set[PersonalHit] = set()
        self.third_party_requests = 0

    def __call__(self, url: str, method: str, body: Optional[bytes]) -> bool:
        host = browser.url_host(url)
        if not host or not is_third_party(host, self.site_host):
            return False
        self.third_party_requests += 1
        tracker_id, vendor, category = _tracker(self.catalogue, host, url)
        for name, value in _query_pieces(url)[1:]:
            for kind in personal_values(name, value):
                if len(self.hits) < MAX_HITS:
                    self.hits.add(PersonalHit(host=host, tracker_id=tracker_id, vendor=vendor,
                                              category=category, kind=kind,
                                              param=_param_label(name)))
        return False  # the normal visit withholds nothing extra


# ---------------------------------------------------------------------------
# Analysis (pure)
# ---------------------------------------------------------------------------

def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def _group(hits: Iterable[Any]) -> List[Tuple[str, List[Any]]]:
    """Group hits per vendor (catalogued) or per host (unknown)."""
    groups: Dict[str, List[Any]] = {}
    for hit in hits:
        groups.setdefault(hit.tracker_id or f"host:{hit.host}", []).append(hit)
    return sorted(groups.items(), key=lambda kv: (kv[1][0].vendor or "~", kv[0]))


def _destination(hits: List[Any]) -> Dict[str, Any]:
    first = hits[0]
    hosts = sorted({h.host for h in hits})
    return {"vendor": first.vendor or None,
            "category": first.category or "unknown",
            "host": hosts[0], "hosts": hosts[:MAX_HOSTS]}


def _who(dest: Dict[str, Any]) -> str:
    if dest["vendor"]:
        label = CATEGORY_LABELS.get(dest["category"], dest["category"])
        return f"{dest['vendor']} ({label}, {dest['host']})"
    return f"another company's server ({dest['host']})"


def _not_sent(capture: Optional[browser.PageCapture], hosts: Sequence[str]) -> int:
    if capture is None:
        return 0
    return sum(1 for r in capture.aborted if r.host in hosts)


def analyse(*, personal_hits: Iterable[PersonalHit], leak_hits: Iterable[LeakHit],
            natural: browser.PageCapture, canary_capture: Optional[browser.PageCapture],
            catalogue: TrackerCatalogue, canary_kept: bool = True,
            canary_problem: str = "") -> Dict[str, Any]:
    """Findings, coverage and metadata from the recorded hits (no values in them)."""
    location = natural.final_url or natural.requested_url
    findings: List[FindingData] = []
    checks_run = ["personal-data-in-third-party-urls"]
    skipped = [
        _skip("other-pages", "only the given page is loaded, not the rest of the website"),
        _skip("typed-form-data",
              "nothing is typed into forms and nothing is clicked, so data a visitor types "
              "and that scripts send on is not checked"),
        _skip("other-encodings",
              "only plain, URL-encoded and base64 forms of the test values and their SHA-256 "
              "and MD5 hashes are recognised; other hashes, encryption or splitting are not"),
        _skip("personal-data-in-request-bodies",
              "on the normal visit only the addresses of third-party requests are checked "
              "for personal data, not POST bodies; on the test-value visit bodies are checked"),
        _skip("referrer-header",
              "the page address the browser would send in the Referer header is not checked"),
    ]
    if catalogue.seed_data:
        skipped.append(_skip("tracker-catalogue:complete-data",
                             "only the hand-written seed list of common trackers is installed; "
                             "a company not on the list is named by its host only"))

    leak_hits = list(leak_hits)
    if canary_capture is None or not canary_capture.final_url or not canary_kept:
        reason = canary_problem or "the page could not be loaded with the test values"
        for check in ("test-values-in-third-party-urls", "test-values-in-request-bodies",
                      "hashed-test-values"):
            skipped.append(_skip(check, f"not checked: {reason}"))
        leak_hits = []
    else:
        checks_run += ["test-values-in-third-party-urls", "test-values-in-request-bodies",
                       "hashed-test-values"]

    # 1. The page address (with test values) went to a third party.
    plain = [h for h in leak_hits if h.form not in HASH_FORMS]
    for _key, hits in _group(plain)[:MAX_FINDINGS_PER_CODE]:
        dest = _destination(hits)
        tracking = dest["category"] in TRACKING_CATEGORIES
        findings.append(FindingData(
            code="privacy-data-leaks.page-url-sent-to-third-party",
            severity="high" if tracking else "medium",
            title=f"The page address with visitor details is shared with {dest['vendor'] or dest['host']}",
            description=(
                f"When we opened the page with made-up test details in its address, the page "
                f"passed them on to {_who(dest)}. This means the full page address is shared, "
                "including anything a visitor's address contains, such as search words or "
                "details sent by a form. This may need consent or a change; check with your "
                f"privacy adviser. {CANARY_NOTE} {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={**dest,
                      "parameters": sorted({h.param for h in hits})[:MAX_PARAMS],
                      "formats": sorted({h.form for h in hits}),
                      "test_fields": sorted({h.field for h in hits}),
                      "found_in": sorted({h.where for h in hits}),
                      "test_values": "canary",
                      "requests_not_sent": _not_sent(canary_capture, dest["hosts"]),
                      "note": CANARY_NOTE},
        ))

    # 2. Hashed test values went to a third party.
    hashed = [h for h in leak_hits if h.form in HASH_FORMS]
    for _key, hits in _group(hashed)[:MAX_FINDINGS_PER_CODE]:
        dest = _destination(hits)
        fields = sorted({h.field for h in hits})
        findings.append(FindingData(
            code="privacy-data-leaks.hashed-data-sent-to-third-party",
            severity="high",
            title=f"Visitor details are sent in hashed form to {dest['vendor'] or dest['host']}",
            description=(
                f"When we opened the page with made-up test details ({', '.join(fields)}), the "
                f"page turned them into a hash and sent it to {_who(dest)}. A hash of an e-mail "
                "address or phone number is still personal data: it is used to match visitors "
                "with the company's own records. This usually needs consent; check with your "
                f"privacy adviser. {CANARY_NOTE} {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={**dest,
                      "parameters": sorted({h.param for h in hits})[:MAX_PARAMS],
                      "formats": sorted({h.form for h in hits}),
                      "test_fields": fields,
                      "found_in": sorted({h.where for h in hits}),
                      "test_values": "canary",
                      "requests_not_sent": _not_sent(canary_capture, dest["hosts"]),
                      "note": CANARY_NOTE},
        ))

    # 3. Personal-looking values on the normal visit.
    personal_hits = list(personal_hits)
    for _key, hits in _group(personal_hits)[:MAX_FINDINGS_PER_CODE]:
        dest = _destination(hits)
        kinds = sorted({h.kind for h in hits})
        findings.append(FindingData(
            code="privacy-data-leaks.personal-data-in-third-party-request",
            severity="medium",
            title=f"A request to {dest['vendor'] or dest['host']} contains what looks like "
                  f"{' and '.join('an e-mail address' if k == 'email' else 'a phone number' for k in kinds)}",
            description=(
                f"On a normal visit, without any test values, the page sent a request to "
                f"{_who(dest)} whose address contains a value that looks like "
                f"{' and '.join('an e-mail address' if k == 'email' else 'a phone number' for k in kinds)}. "
                "The value itself was not stored. Check where it comes from and whether it "
                f"should be shared; check with your privacy adviser. {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={**dest, "kinds": kinds,
                      "parameters": sorted({h.param for h in hits})[:MAX_PARAMS]},
        ))

    for name, capture in (("normal_visit", natural), ("test_value_visit", canary_capture)):
        if capture is None or not capture.final_url:
            continue
        if browser.LIMIT_TIME in capture.limits_hit:
            skipped.append(_skip(f"complete-page-load:{name}",
                                 "the time limit was reached; requests after that were not seen"))
        if browser.LIMIT_REQUESTS in capture.limits_hit:
            skipped.append(_skip(f"all-requests:{name}",
                                 f"the page made more than {browser.MAX_REQUESTS} requests; the "
                                 "rest were not looked at"))
        if browser.LIMIT_HOST_REQUESTS in capture.limits_hit:
            skipped.append(_skip(f"all-requests:per-site:{name}",
                                 f"more than {browser.MAX_REQUESTS_PER_HOST} requests went to one "
                                 "site; the rest to that site were not looked at"))

    order = {code: i for i, code in enumerate(FINDING_CODES)}
    findings.sort(key=lambda f: order.get(f.code, 99))
    return {
        "findings": findings,
        "checks_run": [c for c in CHECKS if c in checks_run],
        "checks_skipped": skipped,
        "metadata": {
            "test_values": "canary (made-up values, not stored)",
            "leaks": [{"vendor": h.vendor or None, "category": h.category or "unknown",
                       "host": h.host, "test_field": h.field, "format": h.form, "found_in": h.where,
                       "parameter": h.param, "method": h.method}
                      for h in sorted(leak_hits, key=lambda h: (h.host, h.field, h.form, h.param))][:50],
            "personal_data": [{"vendor": h.vendor or None, "category": h.category or "unknown",
                               "host": h.host, "kind": h.kind, "parameter": h.param}
                              for h in sorted(personal_hits, key=lambda h: (h.host, h.kind, h.param))][:50],
            "tracker_catalogue": {"generated_at": catalogue.generated_at,
                                  "seed_data": catalogue.seed_data,
                                  "trackers": len(catalogue.trackers)},
        },
    }


def scrub(value: Any, needles: Sequence[Needle], extra: Sequence[str] = ()) -> Any:
    """Replace any test value (in any form) left in ``value`` with ``[canary]``.

    The analysis never puts values into its output; this is the last check
    before anything leaves the scanner (findings, metadata, coverage, errors).
    ``extra``: more literal strings to remove whatever surrounds them (the
    scan's random token, so URL-encoded or cut-off forms go too).
    """
    if isinstance(value, str):
        out = value
        for text in extra:
            if text and text.lower() in out.lower():
                out = re.sub(re.escape(text), CANARY_LABEL, out, flags=re.I)
        for needle in needles:
            if needle.case_sensitive:
                out = out.replace(needle.text, CANARY_LABEL)
            elif needle.text in out.lower():
                out = re.sub(re.escape(needle.text), CANARY_LABEL, out, flags=re.I)
        return out
    if isinstance(value, dict):
        return {scrub(k, needles, extra): scrub(v, needles, extra) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, needles, extra) for v in value]
    return value


@contextmanager
def scrubbed_logs(needles: Sequence[Needle], extra: Sequence[str]):
    """While the scan runs, remove the test values from every log record.

    Libraries log request lines at DEBUG level (urllib3 logs the full URL with
    its query), so the record factory is wrapped, as ``redact`` does: every
    record of the process is cleaned when it is created. On exit the wrapper
    is removed, or switched off and emptied if another wrapper was put on top
    of it meanwhile.
    """
    state = {"needles": list(needles), "extra": list(extra)}
    previous = logging.getLogRecordFactory()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        if state["needles"] or state["extra"]:
            try:
                message = record.getMessage()
            except Exception:  # a broken format string: leave it to the handler
                return record
            cleaned = scrub(message, state["needles"], state["extra"])
            if cleaned != message:
                record.msg, record.args = cleaned, None
        return record

    logging.setLogRecordFactory(factory)
    try:
        yield
    finally:
        state["needles"], state["extra"] = [], []
        if logging.getLogRecordFactory() is factory:
            logging.setLogRecordFactory(previous)


def _query_names(url: str) -> Set[str]:
    try:
        return {name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    except ValueError:
        return set()


class PrivacyDataLeaksScanner(BaseScanner):
    """Two sandboxed page loads: a normal visit and one with made-up test values."""

    slug = "privacy-data-leaks"
    name = "Visitor data shared with other companies"
    target_kinds = ("url", "domain")
    is_active = False
    uses_browser = True

    #: Overridable in tests.
    data_path = None
    fetcher: Optional[browser.Fetcher] = None
    capture_seconds = CAPTURE_SECONDS

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def _capture(self, url: str, inspector, lab) -> browser.PageCapture:
        return browser.capture_page(url, fetcher=self.fetcher, allowed_hosts=lab,
                                    total_seconds=self.capture_seconds, inspector=inspector)

    def run(self, target, *, scan=None) -> ScanResult:
        try:
            catalogue = load_tracker_data(self.data_path)
        except TrackerDataError as exc:
            raise ScannerRunError(f"Tracker catalogue cannot be used: {exc}") from exc

        url = HttpHeadersScanner.build_url(target.value)
        lab = PrivacyTrackersScanner.lab_hosts(url)
        site_host = browser.url_host(url)
        canary = Canary.new()
        needles = needles_for(canary)
        personal = PersonalDataInspector(site_host, catalogue)
        with scrubbed_logs(needles, canary.literals()):
            return self._run(url, lab, site_host, catalogue, canary, needles, personal)

    def _run(self, url, lab, site_host, catalogue, canary, needles, personal) -> ScanResult:
        try:
            natural = self._capture(url, personal, lab)
            if not natural.final_url:
                reason = natural.errors[0] if natural.errors else "page not loaded"
                if browser.REASON_NOT_PUBLIC in reason:
                    raise ScannerValidationError(f"Target cannot be scanned: {reason}")
                raise ScannerRunError(f"The page could not be loaded: {reason}")
            leaks = CanaryInspector(needles, site_host, catalogue)
            canary_capture = self._capture(canary.url(url), leaks, lab)
        except browser.BrowserUnavailable as exc:
            reason = f"not run: {exc}"
            raise ScannerRunError(
                f"Browser not available: {exc}",
                checks_skipped=[_skip(check, reason) for check in CHECKS],
            ) from exc

        kept = True
        problem = ""
        if not canary_capture.final_url:
            problem = "the page could not be loaded with the test values"
        elif not {"email", "name", "phone"} <= _query_names(canary_capture.final_url):
            kept, problem = False, ("the website removed the test values from the page address "
                                    "when it redirected, so they could not be followed")
        outcome = analyse(personal_hits=personal.hits, leak_hits=leaks.hits, natural=natural,
                          canary_capture=canary_capture, catalogue=catalogue,
                          canary_kept=kept, canary_problem=problem)
        metadata = {
            "requested_url": natural.requested_url,
            "final_url": natural.final_url,
            "status_code": natural.status_code,
            "lab_mode": natural.lab_mode,
            "interaction": "none (no click, no typing); two page loads",
            "normal_visit": {"third_party_requests": personal.third_party_requests,
                             "requests": len(natural.requests),
                             "limits_hit": list(natural.limits_hit),
                             "timing_ms": dict(natural.timing)},
            "test_value_visit": {"loaded": bool(canary_capture.final_url),
                                 "test_values_kept_in_address": kept,
                                 "third_party_requests": leaks.third_party_requests,
                                 "request_bodies_checked": leaks.bodies_checked,
                                 "requests_withheld": leaks.withheld,
                                 "requests": len(canary_capture.requests),
                                 "limits_hit": list(canary_capture.limits_hit),
                                 "errors": list(canary_capture.errors),
                                 "timing_ms": dict(canary_capture.timing)},
            "finding_count": len(outcome["findings"]),
            **outcome["metadata"],
        }
        # Last check: no test value in any form may leave the scanner.
        extra = canary.literals()
        findings = [FindingData(code=f.code, severity=f.severity,
                                title=scrub(f.title, needles, extra),
                                description=scrub(f.description, needles, extra),
                                location=scrub(f.location, needles, extra),
                                evidence=scrub(f.evidence, needles, extra))
                    for f in outcome["findings"]]
        result = ScanResult(findings=findings, checks_run=outcome["checks_run"],
                            checks_skipped=scrub(outcome["checks_skipped"], needles, extra),
                            metadata=scrub(metadata, needles, extra))
        return result


scanners.register(PrivacyDataLeaksScanner)
