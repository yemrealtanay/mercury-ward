"""Can visitors find a privacy notice? (S4-03), a passive scanner without a browser.

What it does (no browser, so it runs in any container; every request through
``netguard.safe_get``):

1. One ``GET`` of the page the user gave (redirects followed as by any
   visitor, at most :data:`MAX_BODY_BYTES` of HTML read).
2. Links on that page are matched against the word lists in
   ``scanners/data/privacy/notice.json`` (link text and link path):
   privacy / cookie policy links and a contact page link. ``mailto:`` and
   ``tel:`` links, and e-mail addresses or phone numbers in the text, count
   as contact details (only *that* they exist is kept, never the value).
3. At most :data:`MAX_POLICY_PAGES` policy pages **on the same host** are
   fetched once each (redirects followed by us, same host only, at most
   :data:`MAX_POLICY_REDIRECTS` hops). Their visible text is checked for
   simple signals: "personal data", "your rights", the ICO, "cookies", and
   contact details. A link to another host (a hosted policy service) is
   recorded but not fetched.

Limits, said in the coverage instead of guessed: a page built by JavaScript
may have no links in its HTML, so then "not found" becomes a skipped check
with that reason. Word signals are English only and say nothing about
whether a notice is complete or correct. Texts say "we could not find" and
"check with your privacy adviser": automated check, not legal advice.

:func:`analyse` is pure; :meth:`PrivacyNoticeScanner.run` only fetches.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote, urljoin, urlsplit

from . import netguard, page_html
from .base import BaseScanner, FindingData, ScanResult, ScannerRunError, ScannerValidationError
from .base import coerce_headers
from .http_headers import HttpHeadersScanner
from .registry import scanners

FINDING_CODES = [
    "privacy-notice.privacy-policy-not-found",
    "privacy-notice.privacy-policy-unreachable",
    "privacy-notice.cookie-information-not-found",
    "privacy-notice.contact-details-not-found",
    "privacy-notice.rights-or-ico-not-mentioned",
]

CHECKS = [
    "privacy-policy-link",
    "privacy-policy-reachable",
    "cookie-information",
    "contact-details",
    "rights-and-regulator",
]

DATA_PATH = Path(__file__).resolve().parent / "data" / "privacy" / "notice.json"
MAX_FILE_BYTES = 64 * 1024
MAX_WORDS = 50
MAX_WORD_CHARS = 60
MAX_BODY_BYTES = 512 * 1024
MAX_POLICY_PAGES = 2
MAX_POLICY_REDIRECTS = 2
MAX_LISTED_LINKS = 10

NOT_LEGAL_ADVICE = "Automated check, not legal advice."
SIGNALS = ("personal_data", "rights", "regulator", "cookies")
SIGNAL_LABELS = {"personal_data": "personal data", "rights": "your rights",
                 "regulator": "the ICO (Information Commissioner's Office)", "cookies": "cookies"}
SCRIPT_NOTE = (
    "The page looks as if it is built by JavaScript, so its links may not be in the HTML "
    "this check reads (it does not run scripts).")

_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]{1,64}@[a-z0-9\-]{1,63}(?:\.[a-z0-9\-]{1,63})*\.[a-z]{2,24}\b")
_PHONE_RE = re.compile(r"(?:\+44\s?\(?0?\)?\s?|\(?\b0)\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class NoticeDataError(ValueError):
    """The privacy-notice word file is missing, too large or malformed."""


@dataclass(frozen=True)
class WordList:
    texts: Tuple[str, ...]
    hrefs: Tuple[str, ...]


@dataclass(frozen=True)
class NoticeData:
    privacy: WordList
    cookie: WordList
    contact: WordList
    signals: Dict[str, Tuple[str, ...]]


def _words(value: Any, where: str) -> Tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_WORDS:
        raise NoticeDataError(f"Privacy notice data: {where} must be a list of 1-{MAX_WORDS} words")
    out = []
    for item in value:
        if (not isinstance(item, str) or not item.strip() or len(item) > MAX_WORD_CHARS
                or item != item.strip().lower()):
            raise NoticeDataError(f"Privacy notice data: {where} entries must be short lower-case text")
        out.append(item)
    if len(set(out)) != len(out):
        raise NoticeDataError(f"Privacy notice data: {where} has duplicates")
    return tuple(out)


def _word_list(value: Any, where: str) -> WordList:
    if not isinstance(value, dict) or set(value) != {"texts", "hrefs"}:
        raise NoticeDataError(f"Privacy notice data: {where} must have 'texts' and 'hrefs'")
    return WordList(_words(value["texts"], f"{where}.texts"), _words(value["hrefs"], f"{where}.hrefs"))


def parse_notice_data(data: Any) -> NoticeData:
    keys = {"schema_version", "generated_at", "note", "policy_links", "contact_links",
            "content_signals"}
    if not isinstance(data, dict) or set(data) - keys or not {"policy_links", "contact_links",
                                                               "content_signals"} <= set(data):
        raise NoticeDataError("Privacy notice data: top level must be an object with known keys")
    if data.get("schema_version") != 1:
        raise NoticeDataError("Privacy notice data: schema_version must be 1")
    if not isinstance(data.get("generated_at"), str) or not _DATE_RE.match(data["generated_at"]):
        raise NoticeDataError("Privacy notice data: generated_at must be a YYYY-MM-DD date")
    links = data["policy_links"]
    if not isinstance(links, dict) or set(links) != {"privacy", "cookie"}:
        raise NoticeDataError("Privacy notice data: policy_links must have 'privacy' and 'cookie'")
    signals = data["content_signals"]
    if not isinstance(signals, dict) or set(signals) != set(SIGNALS):
        raise NoticeDataError("Privacy notice data: content_signals must have "
                              + ", ".join(SIGNALS))
    return NoticeData(
        privacy=_word_list(links["privacy"], "policy_links.privacy"),
        cookie=_word_list(links["cookie"], "policy_links.cookie"),
        contact=_word_list(data["contact_links"], "contact_links"),
        signals={name: _words(signals[name], f"content_signals.{name}") for name in SIGNALS},
    )


def load_notice_data(path: Optional[Path] = None) -> NoticeData:
    path = Path(path or DATA_PATH)
    try:
        stat = path.stat()
    except OSError as exc:
        raise NoticeDataError(f"Privacy notice data {path.name} cannot be read: {exc.strerror}") from exc
    return _load_cached(str(path), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4)
def _load_cached(path: str, _mtime: int, size: int) -> NoticeData:
    name = Path(path).name
    if size > MAX_FILE_BYTES:
        raise NoticeDataError(f"Privacy notice data {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
        data = json.loads(raw.decode("utf-8"))
    except OSError as exc:
        raise NoticeDataError(f"Privacy notice data {name} cannot be read: {exc.strerror}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NoticeDataError(f"Privacy notice data {name} is not valid JSON: {exc}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise NoticeDataError(f"Privacy notice data {name} is larger than {MAX_FILE_BYTES} bytes")
    return parse_notice_data(data)


def clear_cache() -> None:
    _load_cached.cache_clear()


# ---------------------------------------------------------------------------
# Matching (pure)
# ---------------------------------------------------------------------------

def has_phrase(text: str, phrases: Sequence[str]) -> bool:
    """A phrase occurs in ``text`` as whole words (``text`` is lower case)."""
    for phrase in phrases:
        if re.search(r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])", text):
            return True
    return False


def link_kinds(link: page_html.Link, absolute: str, data: NoticeData) -> Set[str]:
    """{"privacy", "cookie", "contact"} for one link (empty if none)."""
    kinds: Set[str] = set()
    try:
        path = unquote(urlsplit(absolute).path or "").lower()
    except ValueError:
        path = ""
    if link.rel == "privacy-policy":
        kinds.add("privacy")
    for kind, words in (("privacy", data.privacy), ("cookie", data.cookie),
                        ("contact", data.contact)):
        if has_phrase(link.text, words.texts) or any(h in path for h in words.hrefs):
            kinds.add(kind)
    return kinds


def contact_details(page: page_html.ParsedPage) -> Dict[str, bool]:
    """Whether the page shows an e-mail address or phone number (never which)."""
    hrefs = [link.href.strip().lower() for link in page.links]
    return {
        "email": any(h.startswith("mailto:") for h in hrefs) or bool(_EMAIL_RE.search(page.text)),
        "phone": any(h.startswith("tel:") for h in hrefs) or bool(_PHONE_RE.search(page.text)),
    }


def signals_in(page: page_html.ParsedPage, data: NoticeData) -> Dict[str, bool]:
    return {name: has_phrase(page.text, data.signals[name]) for name in SIGNALS}


@dataclass
class PolicyLink:
    url: str                    # absolute, no fragment (never stored as such; see page())
    kinds: Set[str]
    same_host: bool
    same_page: bool = False

    @property
    def page(self) -> str:
        return page_html.host_and_path(self.url)


@dataclass
class PolicyPage:
    """Result of fetching one policy link (or the home page itself)."""

    link: PolicyLink
    fetched: bool = False
    ok: bool = False
    status: Optional[int] = None
    problem: str = ""           # why it could not be read
    unreachable: bool = False   # the site answered 4xx/5xx or the request failed
    script_built: bool = False
    signals: Dict[str, bool] = field(default_factory=dict)
    contact: Dict[str, bool] = field(default_factory=dict)


@dataclass
class HomePage:
    url: str
    page: page_html.ParsedPage
    status: int
    truncated: bool = False

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()


def find_links(home: HomePage, data: NoticeData) -> Tuple[List[PolicyLink], bool]:
    """Policy links (privacy/cookie) in page order, and whether a contact link exists."""
    links: Dict[str, PolicyLink] = {}
    contact_link = False
    home_key = home.url.split("#", 1)[0]
    for link in home.page.links:
        href = link.href.strip()
        lowered = href.lower()
        if not href or lowered.startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        if href.startswith("#"):
            continue  # an anchor or a script-opened panel on this page
        absolute = page_html.resolve(home.url, home.page, href)
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        kinds = link_kinds(link, absolute, data)
        if "contact" in kinds:
            contact_link = True
        kinds.discard("contact")
        if not kinds:
            continue
        host = (urlsplit(absolute).hostname or "").lower()
        entry = links.get(absolute)
        if entry is None:
            links[absolute] = PolicyLink(url=absolute, kinds=set(kinds), same_host=host == home.host,
                                         same_page=absolute == home_key)
        else:
            entry.kinds |= kinds
    return list(links.values()), contact_link


def pages_to_fetch(links: Sequence[PolicyLink]) -> List[PolicyLink]:
    """At most MAX_POLICY_PAGES same-host links: privacy first, then cookie."""
    candidates = [l for l in links if l.same_host and not l.same_page]
    ordered = ([l for l in candidates if "privacy" in l.kinds]
               + [l for l in candidates if "privacy" not in l.kinds])
    chosen: List[PolicyLink] = []
    for link in ordered:
        if link in chosen:
            continue
        if "privacy" not in link.kinds and any("cookie" in c.kinds for c in chosen):
            continue  # one cookie page is enough
        if "privacy" in link.kinds and any("privacy" in c.kinds for c in chosen):
            continue  # one privacy page is enough
        chosen.append(link)
        if len(chosen) >= MAX_POLICY_PAGES:
            break
    return chosen


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def analyse(home: HomePage, links: Sequence[PolicyLink], pages: Sequence[PolicyPage],
            contact_link: bool, data: NoticeData) -> Dict[str, Any]:
    findings: List[FindingData] = []
    checks_run: List[str] = []
    skipped = [
        _skip("other-pages", "only the given page and at most two policy pages it links to "
                             "on the same site are read"),
        _skip("policy-content",
              "the policy text is only checked for a few English words; whether it is complete, "
              "correct or up to date is not checked"),
    ]
    location = home.url
    script_built = page_html.looks_script_built(home.page)
    home_signals = signals_in(home.page, data)
    home_contact = contact_details(home.page)
    if home.truncated:
        skipped.append(_skip("html-after-size-limit",
                             f"only the first {MAX_BODY_BYTES // 1024} KB of the page were read"))

    # Pages whose text can be used for content signals (incl. the home page
    # itself when a policy link points to it).
    readable: List[Tuple[Set[str], Dict[str, bool]]] = []
    for link in links:
        if link.same_page and not script_built:
            readable.append((link.kinds, home_signals))
    for result in pages:
        if result.ok and not result.script_built:
            readable.append((result.link.kinds, result.signals))

    privacy_links = [l for l in links if "privacy" in l.kinds]
    cookie_links = [l for l in links if "cookie" in l.kinds]
    privacy_pages = [p for p in pages if "privacy" in p.link.kinds]
    privacy_read = [s for kinds, s in readable if "privacy" in kinds]

    # 1. Is there a privacy policy link?
    if privacy_links:
        checks_run.append("privacy-policy-link")
    elif script_built:
        skipped.append(_skip("privacy-policy-link", f"not checked: {SCRIPT_NOTE}"))
    else:
        checks_run.append("privacy-policy-link")
        findings.append(FindingData(
            code="privacy-notice.privacy-policy-not-found",
            severity="medium",
            title="We could not find a link to a privacy policy on the page",
            description=(
                "We could not find a link to a privacy policy or privacy notice on this page "
                "(we looked at link texts and addresses, in English). Visitors should be able "
                "to find out easily how their personal data is used. Check with your privacy "
                f"adviser. {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={"page": page_html.host_and_path(home.url),
                      "links_on_page": len(home.page.links),
                      "words_looked_for": list(data.privacy.texts)},
        ))

    # 2. Does the privacy policy open?
    failed = [p for p in privacy_pages if p.unreachable]
    if privacy_read or any(p.ok for p in privacy_pages):
        checks_run.append("privacy-policy-reachable")
    elif failed:
        checks_run.append("privacy-policy-reachable")
        findings.append(FindingData(
            code="privacy-notice.privacy-policy-unreachable",
            severity="medium",
            title="The privacy policy link does not open",
            description=(
                "The page links to a privacy policy, but when we followed the link the page "
                f"did not open ({failed[0].problem}). Visitors who look for it cannot read it. "
                f"Check the link and the page. {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={"links": [{"page": p.link.page, "status": p.status, "problem": p.problem}
                                for p in failed[:MAX_LISTED_LINKS]]},
        ))
    elif privacy_links:
        reasons = sorted({p.problem for p in privacy_pages if p.problem}) or [
            "the link points to another site, which is not fetched"
            if any(not l.same_host for l in privacy_links) else "the link was not followed"]
        skipped.append(_skip("privacy-policy-reachable", "not checked: " + "; ".join(reasons)))
    else:
        skipped.append(_skip("privacy-policy-reachable", "not checked: no privacy policy link "
                                                         "was found"))

    # 3. Cookie information: a cookie policy link, or "cookies" in the policy.
    cookie_ok_links = [l for l in cookie_links if not any(
        p.link is l and p.unreachable for p in pages)]
    if cookie_ok_links or any(s.get("cookies") for _kinds, s in readable):
        checks_run.append("cookie-information")
    elif privacy_read or (not privacy_links and not cookie_links and not script_built):
        checks_run.append("cookie-information")
        broken_cookie = [p for p in pages if "cookie" in p.link.kinds and p.unreachable]
        findings.append(FindingData(
            code="privacy-notice.cookie-information-not-found",
            severity="low",
            title="We could not find information about cookies",
            description=(
                "We could not find a cookie policy link on the page, "
                + ("and the privacy policy we read does not mention cookies. "
                   if privacy_read else "and no privacy policy we could read. ")
                + "Visitors should be told which cookies are used and why. Check with your "
                f"privacy adviser. {NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={"cookie_policy_link": bool(cookie_links),
                      "cookie_policy_unreachable": bool(broken_cookie),
                      "privacy_policy_read": bool(privacy_read)},
        ))
    else:
        reason = SCRIPT_NOTE if script_built and not links else (
            "the privacy policy could not be read, so whether it mentions cookies is unknown")
        skipped.append(_skip("cookie-information", f"not checked: {reason}"))

    # 4. Contact details on the page or in a policy.
    policy_contact = any(any(p.contact.values()) for p in pages if p.ok)
    found_contact = contact_link or any(home_contact.values()) or policy_contact
    if found_contact:
        checks_run.append("contact-details")
    elif script_built:
        skipped.append(_skip("contact-details", f"not checked: {SCRIPT_NOTE}"))
    else:
        checks_run.append("contact-details")
        findings.append(FindingData(
            code="privacy-notice.contact-details-not-found",
            severity="low",
            title="We could not find contact details",
            description=(
                "We could not find an e-mail address, a phone number or a link to a contact "
                "page on this page" + (" or in the privacy policy" if any(p.ok for p in pages)
                                       else "")
                + ". Visitors who have a question about their data need a way to reach you. "
                f"{NOT_LEGAL_ADVICE}"),
            location=location,
            evidence={"page": page_html.host_and_path(home.url),
                      "policy_pages_read": sum(1 for p in pages if p.ok)},
        ))

    # 5. Rights and the ICO in the policy text.
    if privacy_read:
        checks_run.append("rights-and-regulator")
        missing = [name for name in ("rights", "regulator")
                   if not any(s.get(name) for s in privacy_read)]
        if missing:
            findings.append(FindingData(
                code="privacy-notice.rights-or-ico-not-mentioned",
                severity="info",
                title="The privacy policy may not mention visitors' rights or the ICO",
                description=(
                    "In the privacy policy we read we could not find "
                    + " or ".join(SIGNAL_LABELS[m] for m in missing)
                    + ". A privacy notice usually explains people's rights and that they can "
                    "complain to the ICO. This is a simple word check; check with your privacy "
                    f"adviser. {NOT_LEGAL_ADVICE}"),
                location=location,
                evidence={"not_found": [SIGNAL_LABELS[m] for m in missing],
                          "pages": [p.link.page for p in pages if p.ok and "privacy" in p.link.kinds]
                          or [page_html.host_and_path(home.url)]},
            ))
    else:
        skipped.append(_skip("rights-and-regulator",
                             "not checked: no privacy policy text could be read"))

    order = {code: i for i, code in enumerate(FINDING_CODES)}
    findings.sort(key=lambda f: order.get(f.code, 99))
    return {
        "findings": findings,
        "checks_run": [c for c in CHECKS if c in checks_run],
        "checks_skipped": skipped,
        "metadata": {
            "script_built_page": script_built,
            "links_on_page": len(home.page.links),
            "policy_links": [{"page": l.page, "kinds": sorted(l.kinds), "same_site": l.same_host,
                              "same_page": l.same_page} for l in links[:MAX_LISTED_LINKS]],
            "policy_pages": [{"page": p.link.page, "kinds": sorted(p.link.kinds),
                              "fetched": p.fetched, "status": p.status, "read": p.ok,
                              "problem": p.problem or None, "script_built": p.script_built,
                              "signals": dict(p.signals)} for p in pages],
            "contact": {"contact_page_link": contact_link,
                        "email_on_page": home_contact["email"],
                        "phone_on_page": home_contact["phone"],
                        "in_policy": policy_contact},
        },
    }


def _is_html(headers: Dict[str, str]) -> bool:
    content_type = headers.get("content-type", "").lower()
    return not content_type or "html" in content_type


def fetch_home(scanner: BaseScanner, url: str) -> Tuple[Optional[HomePage], str, Any]:
    """GET the page (redirects followed). Returns (home, reason it is unusable, response)."""
    response = scanner.fetch(url, max_bytes=MAX_BODY_BYTES)
    headers = coerce_headers(response.headers)
    final_url = response.url or url
    if not 200 <= response.status_code < 300:
        return None, f"the page answered HTTP {response.status_code}", response
    if not _is_html(headers):
        return None, "the page is not HTML", response
    if not response.content:
        return None, "the page body is empty", response
    text = page_html.decode(response.content, headers.get("content-type", ""))
    return (HomePage(url=final_url, page=page_html.parse(text), status=response.status_code,
                     truncated=bool(response.truncated)), "", response)


class PrivacyNoticeScanner(BaseScanner):
    """Reads the page and at most two same-site policy pages (no browser)."""

    slug = "privacy-notice"
    name = "Privacy notice and contact details"
    target_kinds = ("url", "domain")
    is_active = False

    data_path = None  # overridable in tests

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def _fetch_policy(self, link: PolicyLink, host: str) -> PolicyPage:
        """One policy page, same host only; redirects followed by us."""
        result = PolicyPage(link=link)
        current = link.url
        for _hop in range(MAX_POLICY_REDIRECTS + 1):
            if (urlsplit(current).hostname or "").lower() != host:
                result.problem = "it redirects to another site, which is not fetched"
                return result
            result.fetched = True
            try:
                response = netguard.safe_get(current, max_bytes=MAX_BODY_BYTES,
                                             follow_redirects=False, same_host_only=True)
            except (ScannerRunError, ScannerValidationError):
                result.problem, result.unreachable = "the request failed or timed out", True
                return result
            headers = coerce_headers(response.headers)
            result.status = response.status_code
            location = headers.get("location")
            if response.status_code in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            if response.status_code >= 400:
                result.problem = f"HTTP {response.status_code}"
                result.unreachable = True
                return result
            if not 200 <= response.status_code < 300:
                result.problem = f"HTTP {response.status_code}"
                return result
            if not _is_html(headers) or not response.content:
                result.problem = "the linked page is not an HTML page"
                return result
            page = page_html.parse(page_html.decode(response.content,
                                                    headers.get("content-type", "")))
            result.ok = True
            result.script_built = page_html.looks_script_built(page)
            result.signals = signals_in(page, self._data)
            result.contact = contact_details(page)
            return result
        result.problem = "too many redirects"
        return result

    def run(self, target, *, scan=None) -> ScanResult:
        try:
            self._data = load_notice_data(self.data_path)
        except NoticeDataError as exc:
            raise ScannerRunError(f"Local data cannot be used: {exc}") from exc
        url = HttpHeadersScanner.build_url(target.value)
        home, problem, response = fetch_home(self, url)
        base_meta = {"requested_url": url, "final_url": response.url or url,
                     "status_code": response.status_code}
        if home is None:
            return ScanResult(findings=[], checks_run=[],
                              checks_skipped=[_skip(c, f"not checked: {problem}") for c in CHECKS],
                              metadata={**base_meta, "finding_count": 0, "requests": 1})
        links, contact_link = find_links(home, self._data)
        pages = [self._fetch_policy(link, home.host) for link in pages_to_fetch(links)]
        outcome = analyse(home, links, pages, contact_link, self._data)
        skipped = list(outcome["checks_skipped"])
        not_fetched = [l for l in links if l.same_host and not l.same_page
                       and l not in [p.link for p in pages]]
        if not_fetched:
            skipped.append(_skip("more-policy-pages",
                                 f"{len(not_fetched)} more policy link(s) on the same site were "
                                 f"not fetched (at most {MAX_POLICY_PAGES} pages are read)"))
        return ScanResult(
            findings=outcome["findings"], checks_run=outcome["checks_run"],
            checks_skipped=skipped,
            metadata={**base_meta, "finding_count": len(outcome["findings"]),
                      "requests": 1 + sum(1 for p in pages if p.fetched),
                      "html_bytes": len(response.content), **outcome["metadata"]})


scanners.register(PrivacyNoticeScanner)
