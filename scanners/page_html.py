"""Read one HTML page without a browser (S4-03): links, forms and visible text.

Shared by the browser-free privacy scanners (privacy-notice, insecure-forms).
The page is fetched by the caller through ``netguard.safe_get`` (size cap,
deadline, public addresses only); this module only parses bytes it is given,
with the standard library's :class:`html.parser.HTMLParser`. Nothing here
opens a connection, runs a script or follows a link.

What is kept is small and bounded: link targets with their text (at most
:data:`MAX_LINKS`), forms with their action, method and field **types** (at
most :data:`MAX_FORMS`), and up to :data:`MAX_TEXT_CHARS` of visible text used
for simple word checks. Field names and values are read only to classify a
field (e.g. "this is a name field"); they are not kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit

MAX_LINKS = 2000
MAX_FORMS = 50
MAX_FIELDS = 100
MAX_TEXT_CHARS = 300_000
MAX_LINK_TEXT = 200

#: Input types that send nothing the visitor typed.
NON_DATA_INPUTS = frozenset({"submit", "button", "reset", "image"})
#: Attribute values that mark a field as a person's name.
_NAME_FIELD_RE = re.compile(
    r"(?i)^(?:(?:full|first|last|given|family|sur|fore|middle|user)[-_ ]?name|name|surname|fname|lname"
    r"|forename|your[-_ ]?name|contact[-_ ]?name)$")
_NAME_AUTOCOMPLETE = frozenset({"name", "given-name", "family-name", "additional-name",
                                "honorific-prefix", "nickname"})
_SPACE_RE = re.compile(r"\s+")

#: Ids of empty "app root" elements that JavaScript frameworks fill in.
_APP_ROOT_IDS = frozenset({"root", "app", "__next", "__nuxt", "___gatsby", "svelte", "q-app"})


@dataclass
class Link:
    href: str           # as written in the page (resolved later by the caller)
    text: str           # visible text, alt / aria-label / title, normalised
    rel: str = ""


@dataclass
class FormField:
    type: str           # input type ("text", "password", "email", ...), "textarea" or "select"
    name_like: bool     # looks like a person's name field (by name, id or autocomplete)


@dataclass
class Form:
    action: str         # as written ("" if absent)
    method: str         # "get" or "post" (lower case)
    fields: List[FormField] = field(default_factory=list)


@dataclass
class ParsedPage:
    links: List[Link] = field(default_factory=list)
    forms: List[Form] = field(default_factory=list)
    text: str = ""              # visible text, lower case, spaces collapsed
    script_count: int = 0
    noscript_text: str = ""
    app_root: bool = False      # an element with a typical framework root id
    base_href: str = ""
    truncated: bool = False     # a limit above was reached


class _Parser(HTMLParser):
    def __init__(self, keep_case: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.keep_case = keep_case
        self.page = ParsedPage()
        self._text: List[str] = []
        self._text_len = 0
        self._skip_depth = 0       # inside <script>, <style>, <template>
        self._noscript = 0
        self._noscript_text: List[str] = []
        self._link: Optional[Dict[str, object]] = None
        self._form: Optional[Form] = None

    # -- helpers ---------------------------------------------------------
    def _add_text(self, data: str) -> None:
        if self._text_len >= MAX_TEXT_CHARS:
            self.page.truncated = True
            return
        self._text.append(data)
        self._text_len += len(data)

    def _add_field(self, kind: str, attrs: Dict[str, str]) -> None:
        if self._form is None:
            return
        if len(self._form.fields) >= MAX_FIELDS:
            self.page.truncated = True
            return
        hints = (attrs.get("name", ""), attrs.get("id", ""))
        name_like = (attrs.get("autocomplete", "").strip().lower() in _NAME_AUTOCOMPLETE
                     or any(_NAME_FIELD_RE.match(h.strip()) for h in hints if h))
        self._form.fields.append(FormField(type=kind, name_like=name_like))

    # -- events ----------------------------------------------------------
    def handle_starttag(self, tag, attrs_list):
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        if tag in ("script", "style", "template"):
            if tag == "script":
                self.page.script_count += 1
            self._skip_depth += 1
            return
        if tag == "noscript":
            self._noscript += 1
            return
        if attrs.get("id", "").strip().lower() in _APP_ROOT_IDS:
            self.page.app_root = True
        if tag == "base" and not self.page.base_href:
            self.page.base_href = attrs.get("href", "").strip()
        elif tag == "a" and "href" in attrs:
            self._close_link()
            self._link = {"href": attrs["href"].strip(), "parts": [],
                          "extra": attrs.get("aria-label") or attrs.get("title") or "",
                          "rel": attrs.get("rel", "")}
        elif tag == "link" and "privacy-policy" in attrs.get("rel", "").lower().split():
            self._append_link(Link(href=attrs.get("href", "").strip(), text="",
                                   rel="privacy-policy"))
        elif tag == "img" and self._link is not None and attrs.get("alt"):
            self._link["parts"].append(" " + attrs["alt"] + " ")
        elif tag == "form":
            if len(self.page.forms) >= MAX_FORMS:
                self.page.truncated = True
                self._form = None
                return
            method = attrs.get("method", "get").strip().lower()
            self._form = Form(action=attrs.get("action", "").strip(),
                              method=method if method in ("get", "post", "dialog") else "get")
            self.page.forms.append(self._form)
        elif tag == "input":
            kind = attrs.get("type", "text").strip().lower() or "text"
            if kind not in NON_DATA_INPUTS:
                self._add_field(kind[:20], attrs)
        elif tag in ("textarea", "select"):
            self._add_field(tag, attrs)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "a":
            self._close_link()

    def handle_endtag(self, tag):
        if tag in ("script", "style", "template"):
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag == "noscript":
            self._noscript = max(0, self._noscript - 1)
        elif tag == "a":
            self._close_link()
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._skip_depth:
            return
        if self._noscript:
            self._noscript_text.append(data)
            return
        self._add_text(" " + data + " ")
        if self._link is not None:
            self._link["parts"].append(data)

    # -- links -----------------------------------------------------------
    def _append_link(self, link: Link) -> None:
        if len(self.page.links) >= MAX_LINKS:
            self.page.truncated = True
            return
        self.page.links.append(link)

    def _close_link(self) -> None:
        if self._link is None:
            return
        text = normalise("".join(self._link["parts"]) or str(self._link["extra"]))
        self._append_link(Link(href=str(self._link["href"]), text=text[:MAX_LINK_TEXT],
                               rel=str(self._link["rel"])[:50]))
        self._link = None

    def finish(self) -> ParsedPage:
        self._close_link()
        text = "".join(self._text)
        self.page.text = (_SPACE_RE.sub(" ", text).strip() if self.keep_case
                          else normalise(text))[:MAX_TEXT_CHARS]
        self.page.noscript_text = normalise("".join(self._noscript_text))[:2000]
        return self.page


def normalise(text: str) -> str:
    return _SPACE_RE.sub(" ", str(text or "")).strip().lower()


def decode(body: bytes, content_type: str = "") -> str:
    """Bytes to text: charset from the Content-Type, else UTF-8 (errors replaced)."""
    match = re.search(r"charset=[\"']?([A-Za-z0-9_\-]+)", content_type or "")
    if match:
        try:
            return body.decode(match.group(1), errors="replace")
        except LookupError:
            pass
    return body.decode("utf-8", errors="replace")


def parse(html: str, *, keep_case: bool = False) -> ParsedPage:
    """Parse ``html``. ``keep_case=True`` keeps the visible text's letter case
    (spaces are still collapsed); link texts are always lower case."""
    parser = _Parser(keep_case=keep_case)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover - HTMLParser is lenient; keep what was read
        parser.page.truncated = True
    return parser.finish()


def looks_script_built(page: ParsedPage) -> bool:
    """The HTML is probably filled in by JavaScript, so links may be missing.

    True when the page has scripts and almost no visible text, or an empty
    framework root element, or a <noscript> note asking to enable JavaScript.
    """
    if page.script_count == 0:
        return False
    if "javascript" in page.noscript_text and ("enable" in page.noscript_text
                                               or "turn on" in page.noscript_text):
        return True
    if len(page.text) < 200:
        return True
    return page.app_root and len(page.links) < 3


def resolve(page_url: str, page: ParsedPage, href: str) -> str:
    """Absolute URL of ``href`` (honours <base href>), without the fragment."""
    base = urljoin(page_url, page.base_href) if page.base_href else page_url
    try:
        absolute = urljoin(base, href)
    except ValueError:
        return ""
    return absolute.split("#", 1)[0]


def host_and_path(url: str) -> str:
    """``host/path`` of a URL: no scheme, query, fragment or user info."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return ""
    return f"{host}{parts.path or '/'}"[:300]
