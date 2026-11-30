"""Do people's names appear on the website? A passive scanner without a browser.

Ported from Iceberg X Mercury Ward V1 (``detectors/names.js``): two
capitalised words side by side, where the first is a known first name
(``scanners/data/privacy/first_names.txt``) and the second is not an address,
company or common word ("Road", "Ltd", "Your", ...). A possessive "'s" is
dropped; "Rachel Riley Neil King" gives two names, not three.

What it does (every request is a ``GET`` through ``netguard.safe_get``):

1. One ``GET`` of the site's home page (redirects followed as by any visitor,
   at most :data:`MAX_BODY_BYTES` of HTML read).
2. At most :data:`MAX_EXTRA_PAGES` more pages **on the same host**, chosen
   from the home page's links whose text or path suggests people ("team",
   "about", "staff", "contact", ...), each fetched once (redirects followed
   by us, same host only, at most :data:`MAX_REDIRECTS` hops). So at most
   :data:`MAX_PAGES` pages per scan.
3. The visible text of each page (no scripts, styles or templates) is
   searched for names.

Privacy: the names found are **never** stored, logged or reported. They live
in memory during :meth:`PrivacyNamesScanner.run` only; findings, evidence
and metadata carry the number of names per page and the page (host and path;
a path segment that looks like a person's name is replaced by "…").

Calm by design: a name on a website is usually there on purpose (a team
page, a signature, a review), so the finding is ``info`` and only asks the
owner to check that everyone listed is happy to be there. Matching is a
word-list heuristic for English text and can be wrong both ways; pages
built by JavaScript are skipped with that reason instead of being reported
as having no names.

:func:`find_names` and :func:`analyse` are pure; ``run`` only fetches.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urljoin, urlsplit

from . import netguard, page_html
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, ScannerValidationError
from .base import coerce_headers
from .http_headers import HttpHeadersScanner
from .registry import scanners

FINDING_CODES = [
    "privacy-names.names-on-pages",
]

CHECKS = [
    "names-in-page-text",
]

DATA_PATH = Path(__file__).resolve().parent / "data" / "privacy" / "first_names.txt"
MAX_FILE_BYTES = 64 * 1024
MAX_NAMES_IN_FILE = 5000
MAX_BODY_BYTES = 512 * 1024
MAX_EXTRA_PAGES = 4
MAX_PAGES = 1 + MAX_EXTRA_PAGES
MAX_REDIRECTS = 2
#: Pause between two requests to the site (seconds); tests set it to 0.
PAUSE_SECONDS = 0.5

NOT_LEGAL_ADVICE = "Automated check, not legal advice."
SCRIPT_NOTE = ("the page looks as if it is built by JavaScript, so its text may not be in the "
               "HTML this check reads (it does not run scripts)")

#: Second words that make a pair "not a name": address words, company words
#: and common words (from V1, plus a few general business and page words).
NOT_SURNAME: FrozenSet[str] = frozenset("""
road rd street st avenue ave lane close way drive court house park place gardens garden square
hill grove crescent terrace mews row walk rise view vale green wharf quay yard parade gate mount
wood woods field fields meadow meadows common end bank cottage cottages villas mansions buildings
chase approach circus heights estate boulevard bridge station line hall manor lodge farm mill
point tower towers centre center passage path hospital school college church chapel abbey market
cross island valley forest hospice
ltd limited plc llp inc co company estates agents agency lettings letting sales homes property
properties group partners associates team residential surveyors mortgages financial solicitors
law trust foundation services service solutions consulting consultants design studio studios
digital media shop store stores boutique cafe restaurant hotel clinic care centres holdings
the and or of our your you we for to in on at with from by is are has have this that it its my
all more read view contact call email about news blog home search book menu policy terms
privacy cookie cookies statement notice page login account basket cart checkout payment
payments period advice day days week month year
""".split())

#: Link text / path words that suggest a page about people (lower case).
PEOPLE_LINK_TEXTS = ("our team", "the team", "meet the team", "team", "our people", "people",
                     "staff", "about", "about us", "who we are", "our story", "contact",
                     "contact us", "testimonials", "reviews", "leadership", "directors")
PEOPLE_LINK_PATHS = ("team", "people", "staff", "about", "who-we-are", "our-story", "contact",
                     "testimonial", "review", "leadership", "directors")

_LETTER = r"[^\W\d_]"
_WORD_RE = re.compile(_LETTER + r"(?:" + _LETTER + r"|['’\-]|[̀-ͯ])*")
_SPACE_ONLY_RE = re.compile(r"\s+")
_POSSESSIVE_RE = re.compile(r"['’]s$")
_TRAILING_RE = re.compile(r"['’\-]+$")
_SLUG_SPLIT_RE = re.compile(r"[-_.+\s]+")


class NamesDataError(ValueError):
    """The first-name list is missing, too large or malformed."""


# ---------------------------------------------------------------------------
# First-name list
# ---------------------------------------------------------------------------

def parse_first_names(text: str) -> FrozenSet[str]:
    names = set()
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 40 or not all(ch.isalpha() or ch in "'’-" for ch in line):
            raise NamesDataError(f"First-name list: line {number} is not a single name")
        names.add(line.lower())
    if not names:
        raise NamesDataError("First-name list is empty")
    if len(names) > MAX_NAMES_IN_FILE:
        raise NamesDataError(f"First-name list has more than {MAX_NAMES_IN_FILE} names")
    return frozenset(names)


def load_first_names(path: Optional[Path] = None) -> FrozenSet[str]:
    path = Path(path or DATA_PATH)
    try:
        stat = path.stat()
    except OSError as exc:
        raise NamesDataError(f"First-name list {path.name} cannot be read: {exc.strerror}") from exc
    return _load_cached(str(path), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4)
def _load_cached(path: str, _mtime: int, size: int) -> FrozenSet[str]:
    name = Path(path).name
    if size > MAX_FILE_BYTES:
        raise NamesDataError(f"First-name list {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
        text = raw.decode("utf-8")
    except OSError as exc:
        raise NamesDataError(f"First-name list {name} cannot be read: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise NamesDataError(f"First-name list {name} is not UTF-8") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise NamesDataError(f"First-name list {name} is larger than {MAX_FILE_BYTES} bytes")
    return parse_first_names(text)


def clear_cache() -> None:
    _load_cached.cache_clear()


# ---------------------------------------------------------------------------
# Matching (pure)
# ---------------------------------------------------------------------------

def _is_first_word(word: str) -> bool:
    """"Sarah": an upper-case letter followed only by lower-case letters."""
    return len(word) >= 2 and word[0].isupper() and word[1:].isalpha() and word[1:].islower()


def find_names(text: str, first_names: FrozenSet[str]) -> Dict[str, int]:
    """Names in ``text`` as ``{lower-case "first last": count}``.

    Internal only: callers keep nothing but the counts. Same rules as V1's
    ``detect()``: the first word is a known first name, the second starts
    with a capital, both are separated by spaces only, and a name's surname
    does not start another name ("Rachel Riley Neil King").
    """
    found: Dict[str, int] = {}
    words = list(_WORD_RE.finditer(text))
    last_surname_start = -1
    for first, second in zip(words, words[1:]):
        if first.start() == last_surname_start:
            continue
        if not _SPACE_ONLY_RE.fullmatch(text[first.end():second.start()]):
            continue
        first_word, last_word = first.group(), second.group()
        if not _is_first_word(first_word) or not last_word[0].isupper():
            continue
        last = _TRAILING_RE.sub("", _POSSESSIVE_RE.sub("", last_word))
        if len(last) < 2:
            continue
        if first_word.lower() not in first_names or last.lower() in NOT_SURNAME:
            continue
        last_surname_start = second.start()
        key = f"{first_word} {last}".lower()
        found[key] = found.get(key, 0) + 1
    return found


def safe_page(url: str, first_names: FrozenSet[str]) -> str:
    """``host/path`` of ``url`` with path segments that look like a name hidden.

    "/team/sarah-jones" becomes "/team/…", so the page can be reported
    without writing the name.
    """
    shown = page_html.host_and_path(url)
    host, _, path = shown.partition("/")
    segments = []
    for segment in path.split("/"):
        words = [w.lower() for w in _SLUG_SPLIT_RE.split(unquote(segment)) if w]
        segments.append("…" if any(w in first_names for w in words) else segment)
    return f"{host}/{'/'.join(segments)}"


@dataclass
class PageResult:
    url: str
    page: str                      # host/path, names hidden (see safe_page)
    fetched: bool = False
    read: bool = False
    status: Optional[int] = None
    problem: str = ""
    script_built: bool = False
    truncated: bool = False
    #: In memory only; never put into findings, metadata or logs.
    names: Dict[str, int] = field(default_factory=dict, repr=False)

    @property
    def name_count(self) -> int:
        return len(self.names)

    @property
    def mentions(self) -> int:
        return sum(self.names.values())


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def analyse(pages: Sequence[PageResult], location: str) -> Dict[str, Any]:
    """Findings and coverage from the pages read (counts only, no names)."""
    findings: List[FindingData] = []
    skipped = [
        _skip("other-pages", f"only the home page and at most {MAX_EXTRA_PAGES} pages it links "
                             "to about people (team, about, contact, ...) on the same site are "
                             "read"),
        _skip("names-in-images-and-files",
              "names in images, PDFs and other files, and text added by scripts, are not "
              "checked"),
    ]
    usable = [p for p in pages if p.read and not p.script_built]
    for p in pages:
        if p.read and p.script_built:
            skipped.append(_skip(f"names-in-page-text:{p.page}", f"not checked: {SCRIPT_NOTE}"))
        elif p.fetched and not p.read:
            skipped.append(_skip(f"names-in-page-text:{p.page}", f"not checked: {p.problem}"))
        if p.truncated:
            skipped.append(_skip(f"text-after-size-limit:{p.page}",
                                 f"only the first {MAX_BODY_BYTES // 1024} KB of the page "
                                 "were read"))
    if not usable:
        skipped.append(_skip("names-in-page-text", "not checked: no page text could be read"))
        return {"findings": [], "checks_run": [], "checks_skipped": skipped,
                "metadata": {"pages_read": 0, "pages_with_names": 0, "names_found": 0}}

    with_names = [p for p in usable if p.names]
    distinct = set()
    for p in with_names:
        distinct.update(p.names)
    if with_names:
        pages_text = "1 page" if len(with_names) == 1 else f"{len(with_names)} pages"
        findings.append(FindingData(
            code="privacy-names.names-on-pages",
            severity="info",
            title="People's names appear on the website",
            description=(
                f"We noticed what look like people's names on {pages_text} of the website "
                f"({len(distinct)} different name(s) in total). This is often intended, for "
                "example on a team or contact page. Check that everyone named is happy to be "
                "listed and that the information is still up to date. The names are not "
                "stored or shown in this report. This is a simple word check and can be "
                f"wrong. {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={"names_found": len(distinct),
                      "pages": [{"page": p.page, "names": p.name_count}
                                for p in with_names]},
        ))
    return {
        "findings": findings,
        "checks_run": list(CHECKS),
        "checks_skipped": skipped,
        "metadata": {"pages_read": len(usable), "pages_with_names": len(with_names),
                     "names_found": len(distinct)},
    }


# ---------------------------------------------------------------------------
# Page selection (pure)
# ---------------------------------------------------------------------------

def _has_phrase(text: str, phrases: Sequence[str]) -> bool:
    return any(re.search(r"(?<![a-z0-9])" + re.escape(p) + r"(?![a-z0-9])", text)
               for p in phrases)


def people_links(home_url: str, page: page_html.ParsedPage) -> List[str]:
    """Same-host links that suggest a page about people, in page order, unique.

    At most :data:`MAX_EXTRA_PAGES`; the home page itself is never included.
    """
    host = (urlsplit(home_url).hostname or "").lower()
    home_key = home_url.split("#", 1)[0]
    chosen: List[str] = []
    for link in page.links:
        href = link.href.strip()
        if not href or href.startswith("#") or href.lower().startswith(
                ("javascript:", "mailto:", "tel:", "data:")):
            continue
        absolute = page_html.resolve(home_url, page, href)
        try:
            parts = urlsplit(absolute)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != host:
            continue
        if absolute in (home_key, home_key.rstrip("/")) or absolute in chosen:
            continue
        path = unquote(parts.path or "").lower()
        if not (_has_phrase(link.text, PEOPLE_LINK_TEXTS)
                or any(word in path for word in PEOPLE_LINK_PATHS)):
            continue
        chosen.append(absolute)
        if len(chosen) >= MAX_EXTRA_PAGES:
            break
    return chosen


def _is_html(headers: Dict[str, str]) -> bool:
    content_type = headers.get("content-type", "").lower()
    return not content_type or "html" in content_type


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class PrivacyNamesScanner(BaseScanner):
    """Reads the home page and at most four same-site pages about people."""

    slug = "privacy-names"
    name = "People's names on the website"
    target_kinds = ("domain",)
    is_active = False

    data_path = None             # overridable in tests
    pause_seconds = PAUSE_SECONDS

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def _read(self, result: PageResult, response) -> Optional[page_html.ParsedPage]:
        headers = coerce_headers(response.headers)
        result.status = response.status_code
        if not 200 <= response.status_code < 300:
            result.problem = f"the page answered HTTP {response.status_code}"
            return None
        if not _is_html(headers):
            result.problem = "the page is not HTML"
            return None
        if not response.content:
            result.problem = "the page body is empty"
            return None
        parsed = page_html.parse(page_html.decode(response.content,
                                                  headers.get("content-type", "")),
                                 keep_case=True)
        result.read = True
        result.truncated = bool(getattr(response, "truncated", False)) or parsed.truncated
        result.script_built = page_html.looks_script_built(parsed)
        if not result.script_built:
            result.names = find_names(parsed.text, self._first_names)
        return parsed

    def _fetch_extra(self, url: str, host: str) -> PageResult:
        """One linked page, same host only; redirects followed by us."""
        result = PageResult(url=url, page=safe_page(url, self._first_names))
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            if (urlsplit(current).hostname or "").lower() != host:
                result.problem = "it redirects to another site, which is not fetched"
                return result
            result.fetched = True
            try:
                response = netguard.safe_get(current, max_bytes=MAX_BODY_BYTES,
                                             follow_redirects=False, same_host_only=True)
            except (ScannerRunError, ScannerValidationError):
                result.problem = "the request failed or timed out"
                return result
            location = coerce_headers(response.headers).get("location")
            if response.status_code in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            self._read(result, response)
            return result
        result.problem = "too many redirects"
        return result

    def run(self, target, *, scan=None) -> ScanResult:
        try:
            self._first_names = load_first_names(self.data_path)
        except NamesDataError as exc:
            raise ScannerRunError(f"Local data cannot be used: {exc}") from exc
        url = HttpHeadersScanner.build_url(target.value)
        if not urlsplit(url).path:
            url += "/"
        response = self.fetch(url, max_bytes=MAX_BODY_BYTES)
        final_url = response.url or url
        home = PageResult(url=final_url, page=safe_page(final_url, self._first_names),
                          fetched=True)
        parsed = self._read(home, response)
        pages = [home]
        if parsed is not None:
            host = (urlsplit(final_url).hostname or "").lower()
            for link in people_links(final_url, parsed):
                if self.pause_seconds:
                    time.sleep(self.pause_seconds)
                pages.append(self._fetch_extra(link, host))
        outcome = analyse(pages, final_url)
        return ScanResult(
            findings=outcome["findings"], checks_run=outcome["checks_run"],
            checks_skipped=outcome["checks_skipped"],
            metadata={"requested_url": url, "final_url": final_url,
                      "status_code": response.status_code,
                      "pages_fetched": sum(1 for p in pages if p.fetched),
                      "pages": [{"page": p.page, "read": p.read, "status": p.status,
                                 "problem": p.problem or None, "script_built": p.script_built,
                                 "names": p.name_count} for p in pages],
                      "first_names_in_list": len(self._first_names),
                      **outcome["metadata"]})


scanners.register(PrivacyNamesScanner)
