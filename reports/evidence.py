"""The short "what we checked" line shown under each finding in the reports.

One calm sentence such as::

    Checked https://example.co.uk/: the Strict-Transport-Security header was not present.

Rules:

* **Built only from data the finding already has**: its stored ``location``
  and its ``code``. No request is made.
* **Where** is the finding's location reduced to something safe to show: for
  a URL only ``scheme://host/path`` (user info, query string and fragment are
  dropped, a long path is shortened), otherwise a bare hostname or
  ``host:port``. Anything else (free text, an e-mail address) is not shown.
  A path segment that looks like a token reduces the URL to the site
  address, and findings about personal data (:data:`SITE_ONLY_PREFIXES`)
  always show only the site address. The result is passed through
  ``scanners.redact.redact_text``.
* **What** comes from the explanation library: the optional ``checked``
  field of ``explanations/findings.yaml`` (a lower-case sentence part), or
  the library ``title`` when there is none. Never scanner text, evidence
  values, response bodies, names or e-mail addresses.
* **No usable location, no line**: a finding without evidence of where it was
  seen gets ``""`` and the template shows nothing.
"""

from __future__ import annotations

import re
from typing import Any, Dict
from urllib.parse import urlsplit, urlunsplit

from explanations.loader import get_explanation, has_explanation
from scanners.redact import redact_text

#: Longest path shown; longer paths are cut and end in "…".
MAX_PATH_CHARS = 60
#: Hard cap on the whole sentence.
MAX_LINE_CHARS = 240
#: Findings about personal data: the page path could itself name a person
#: (``/team/jane-smith``), so only the site address is shown.
SITE_ONLY_PREFIXES = ("privacy-names.", "privacy-data-leaks.")

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::\d{1,5})?$"
)
_IPV6_RE = re.compile(r"^\[[0-9a-f:.]+\](?::\d{1,5})?$")
_PATH_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


def safe_where(location: Any) -> str:
    """The part of ``location`` that may be shown, or ``""``."""
    text = str(location or "").strip()
    if not text or any(c.isspace() for c in text):
        return ""
    if "://" in text:
        return _safe_url(text)
    host = text.lower().rstrip(".")
    if "@" in host:
        return ""
    if _HOST_RE.match(host) or _IPV6_RE.match(host):
        return redact_text(host)
    return ""


def _safe_url(text: str) -> str:
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    host = parts.hostname.rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    if not (_HOST_RE.match(netloc) or _IPV6_RE.match(netloc)):
        return ""
    path = parts.path or "/"
    if not _PATH_RE.match(path):
        return ""
    if any(_looks_like_token(segment) for segment in path.split("/")):
        # A path such as /reset/<token> is reduced to the site address.
        path = "/"
    if len(path) > MAX_PATH_CHARS:
        path = path[:MAX_PATH_CHARS] + "…"
    # User info, query string and fragment are never shown.
    return redact_text(urlunsplit((parts.scheme.lower(), netloc, path, "", "")))


def _site_only(where: str) -> str:
    if "://" not in where:
        return where
    parts = urlsplit(where)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _looks_like_token(segment: str) -> bool:
    """A path segment that may be an opaque value (token, key, id) rather than a name."""
    if "%" in segment or len(segment) > 40:
        return True
    letters = sum(c.isalpha() for c in segment)
    digits = sum(c.isdigit() for c in segment)
    return len(segment) >= 16 and letters > 0 and digits >= 4


def what_text(code: str) -> str:
    """Library sentence part saying what was seen, without a final full stop."""
    if not has_explanation(code):
        return ""
    entry = get_explanation(code)
    text = str(entry.get("checked") or "").strip()
    if not text:
        text = _lower_first(str(entry.get("title") or "").strip())
    return " ".join(text.split()).rstrip(".")


def _lower_first(text: str) -> str:
    # "Browsers are ..." -> "browsers are ..."; "HTTPS ..." stays as it is.
    if len(text) > 1 and text[0].isupper() and text[1].islower():
        return text[0].lower() + text[1:]
    return text


def evidence_line(item: Dict[str, Any]) -> str:
    """The "what we checked" sentence for one serialized finding, or ``""``."""
    code = str(item.get("code") or "")
    where = safe_where(item.get("location"))
    if where and code.startswith(SITE_ONLY_PREFIXES):
        where = _site_only(where)
    what = what_text(code)
    if not where or not what:
        return ""
    line = f"Checked {where}: {what}."
    if len(line) > MAX_LINE_CHARS:
        line = line[: MAX_LINE_CHARS - 1].rstrip() + "…"
    return line
