"""Load a page in a real browser and record what it requests (S4-01, S4-02, S4-03).

Shared browser layer for the privacy scanners (privacy-trackers, the
consent-banner check privacy-consent, privacy-data-leaks). The scanned site's
JavaScript runs on our server, so the browser is treated as hostile:

* **Chromium never touches the network itself.** Every request of the page,
  of every iframe, worker and popup is caught with ``context.route`` and
  fetched by us through :func:`scanners.netguard.safe_get` (DNS resolved
  once and pinned, public addresses only, ports 80/443, size cap, deadline).
  The answer is handed back with ``route.fulfill``. Redirects are followed by
  us hop by hop (every hop checked again and recorded) and the browser only
  ever sees the final answer: a 3xx given to ``route.fulfill`` would make
  Chromium send the next request itself, outside the route (tested).
  Because Chromium makes no DNS lookup and no connection of its own, a DNS
  rebinding answer cannot reach it.
* Defence in depth if a request ever escapes the route:
  ``--host-resolver-rules=MAP * ~NOTFOUND`` (Chromium resolves no name and no
  IP literal) and a proxy on a closed local port (any direct connection
  fails); WebRTC may not use UDP outside the proxy; WebSockets are caught
  with ``route_web_socket`` and never opened.
* Only ``GET`` is sent. Other methods (``POST`` beacons, form posts) are
  recorded and aborted, so nothing the page wants to send leaves the server.
  Schemes other than http/https (``file:``, ``ftp:``, ...) are never fetched;
  ``data:`` and ``blob:`` stay inside the browser.
* Fresh, non-persistent context per scan, closed with the browser in every
  case (also on errors and time-outs). Downloads off, service workers
  blocked, no permission granted (location, camera, notifications are
  denied), dialogs dismissed. Chromium's sandbox stays on
  (``chromium_sandbox=True``); if it cannot start, the capture fails with
  :class:`BrowserUnavailable` instead of running unsandboxed.
* Limits: total time (:data:`MAX_TOTAL_SECONDS`), number of requests
  (:data:`MAX_REQUESTS`), bytes per resource and in total, a short settle
  wait after ``load`` until the network is idle.
* **Per-site limits (W-05).** No single host gets more than
  :data:`MAX_REQUESTS_PER_HOST` requests in one page load, more than
  :data:`MAX_CONCURRENT_PER_HOST` at the same time, or more than one every
  :data:`MIN_INTERVAL_PER_HOST` seconds (redirect hops count as requests).
  The scanned site and every third-party host it pulls in are counted
  separately, so a page with hundreds of images cannot make us hammer one
  server. Requests over the count are recorded and aborted with
  :data:`REASON_HOST_LIMIT` and reported in the scanner's coverage.
* **No bodies and no cookie values are kept.** A request is recorded as its
  URL without query values (parameter names only, no fragment, no user
  info), method, resource type, host and outcome. A cookie is recorded as its
  name, domain, path, lifetime and flags; its value is never read into our
  data structures.
* No typing, no form filling, no login, no scrolling. The only interaction
  is the consent-button click of S4-02 (below); a plain capture clicks
  nothing.

Consent interaction (S4-02, :func:`capture_consent_runs`). The browser may
click **cookie consent buttons only**, found in one of two ways:

* a container and button selector from the local CMP catalogue
  (``scanners/data/consent/cmps.json``), or
* the heuristic: a visible ``button`` / ``input type=button`` /
  ``role=button`` inside a visible banner-like container (``role=dialog``,
  ``alertdialog``, ``aria-modal=true`` or ``position: fixed/sticky``) whose
  text mentions cookies or consent, with a label equal to one of the English
  labels in ``button_texts.json``.

Never clicked: links (``a[href]`` other than ``#`` / ``javascript:``) or
anything containing one, submit/reset buttons of a form, disabled or
invisible elements, anything outside a banner. Playwright's click checks
that the element itself receives the click, so an overlay is never clicked
instead. At most :data:`MAX_CLICKS` clicks per run. After the first click a
navigation of the top frame is not fetched: the request is recorded and
aborted and the run stops (``stopped="navigation"``). Popups (``window.open``,
``target=_blank``) are closed and their documents never loaded, in every
capture (recorded with :data:`REASON_POPUP`). Every run is a fresh context of its own (no
cookie or storage carried over); all runs together share one time budget
(:data:`CONSENT_TOTAL_SECONDS`).

Lab mode (``allowed_hosts``): every request to another host is recorded and
aborted, so a lab scan never contacts Google, Meta or any other real server.

Request inspector (S4-03, ``inspector`` argument of :func:`capture_page`): a
callback that sees every request the page makes **before** it is sanitised,
refused or aborted: the full URL (query values included), the method and, for
requests with a body (``POST`` beacons, form posts, which are never sent), at
most :data:`MAX_INSPECT_BODY_BYTES` of the body. Redirect hops and WebSocket
URLs are passed too. This is the only place where query values and bodies are
visible, and only in memory: the browser layer keeps nothing of what it hands
to the inspector, and the inspector must not keep values either
(privacy-data-leaks only records where a match was seen). If the inspector
returns ``True`` the request is **not sent** (recorded and aborted with
:data:`REASON_WITHHELD`): privacy-data-leaks uses this so its test values
never reach a third party. An exception in the inspector is logged by type
only and never stops the capture.

:func:`capture_page` is the entry point; tests replace :data:`fetch_once`'s
role with the ``fetcher`` argument to serve local pages without a network.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

from django.conf import settings

from . import netguard
from .base import ScannerRunError, ScannerValidationError

logger = logging.getLogger(__name__)

MAX_TOTAL_SECONDS = 45.0
MAX_REQUESTS = 300
SETTLE_SECONDS = 5.0
MAX_RESOURCE_BYTES = 3_000_000
#: The page itself (top-level document) may be larger than its resources: some
#: sites inline images or SVG and send several MB of HTML when the client does
#: not ask for compression (netguard never does). Counted in MAX_TOTAL_BYTES too.
MAX_DOCUMENT_BYTES = 10_000_000
MAX_TOTAL_BYTES = 30_000_000
MAX_REDIRECTS = 5
MAX_CONCURRENT_FETCHES = 6
# Per site (exact hostname), within one page load (W-05).
MAX_REQUESTS_PER_HOST = 100
MAX_CONCURRENT_PER_HOST = 2
MIN_INTERVAL_PER_HOST = 0.1
REQUEST_TIMEOUT_SECONDS = 10.0
LAUNCH_TIMEOUT_SECONDS = 20.0
MAX_COOKIES = 300
MAX_PATH_CHARS = 300
MAX_QUERY_NAMES = 20
#: Bytes of a request body handed to the inspector (S4-03); the rest is ignored.
MAX_INSPECT_BODY_BYTES = 64 * 1024

# Consent interaction (S4-02).
MAX_CLICKS = 2
CONSENT_TOTAL_SECONDS = 120.0
CONSENT_RUN_SECONDS = 40.0
CLICK_TIMEOUT_SECONDS = 3.0
POST_CLICK_WAIT_SECONDS = 1.5
BANNER_POLL_SECONDS = 3.0
EVALUATE_TIMEOUT_SECONDS = 5.0
MAX_FRAMES_SEARCHED = 10
MAX_BUTTON_LABELS = 5

STRATEGY_NONE = "none"
STRATEGY_REJECT = "reject"
STRATEGY_ACCEPT = "accept"
STRATEGIES = (STRATEGY_NONE, STRATEGY_REJECT, STRATEGY_ACCEPT)

STOP_NO_BANNER = "no-banner"
STOP_NO_BUTTON = "no-button"
STOP_NAVIGATION = "navigation"
STOP_CLICK_FAILED = "click-failed"
STOP_TIME = "time-limit"
STOP_NOT_LOADED = "page-not-loaded"

#: Chromium flags (on top of Playwright's defaults, which already disable
#: background networking, component updates, sync and similar).
LAUNCH_ARGS = (
    # No DNS lookup at all, also not for IP literals: a request that escaped
    # the route fails with ERR_NAME_NOT_RESOLVED.
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--dns-prefetch-disable",
    "--disable-features=DnsOverHttps,NetworkPrediction,InterestFeedContentSuggestions,"
    "MediaRouter,OptimizationHints,Translate",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-sync",
    "--no-pings",
    "--no-first-run",
)
#: A proxy nobody listens on: a direct connection that escaped the route fails.
DEAD_PROXY = {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}

#: Response headers not passed to the browser (hop-by-hop, or describing the
#: wire encoding that safe_get already removed).
_DROP_HEADERS = {
    "connection", "keep-alive", "transfer-encoding", "content-encoding",
    "content-length", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "upgrade", "alt-svc",
}

# Abort reasons (fixed texts; they reach metadata and coverage).
REASON_SCHEME = "scheme not allowed (only http and https are fetched)"
REASON_METHOD = "not sent: only GET requests are made"
REASON_PORT = "port not allowed (only 80 and 443)"
REASON_LAB = "lab mode: only the lab host is contacted"
REASON_NOT_PUBLIC = "blocked: host is internal, not public or cannot be resolved"
REASON_FAILED = "request failed or timed out"
REASON_TOO_LARGE = "response larger than the size limit"
REASON_REQUEST_LIMIT = "request limit reached"
REASON_HOST_LIMIT = "per-site request limit reached"
REASON_BYTES_LIMIT = "total size limit reached"
REASON_TIME_LIMIT = "time limit reached"
REASON_REDIRECTS = "too many redirects"
REASON_WEBSOCKET = "WebSocket connections are not opened"
REASON_NAVIGATION = "not loaded: the click navigated away from the page"
REASON_POPUP = "not loaded: popups are closed"
REASON_WITHHELD = "not sent: it contained the scanner's test values"

LIMIT_TIME = "time-limit"
LIMIT_REQUESTS = "request-limit"
LIMIT_HOST_REQUESTS = "site-request-limit"
LIMIT_BYTES = "size-limit"


class BrowserUnavailable(ScannerRunError):
    """Playwright or Chromium is missing, or Chromium (with its sandbox) did not start."""


#: Reason given by the browser-free image ("app" variant of the Dockerfile,
#: used where the host does not allow Chromium's sandbox, e.g. Railway).
NO_BROWSER_IMAGE_REASON = (
    "This server runs without a browser (browser-free image), so the page was "
    "not loaded in a browser. The browser never runs without its sandbox."
)


def image_has_no_browser() -> bool:
    """True in the browser-free image (``MW_IMAGE_VARIANT=app``, set by the Dockerfile)."""
    return os.environ.get("MW_IMAGE_VARIANT", "").strip().lower() == "app"


@dataclass
class FetchedResource:
    """One HTTP answer, without following redirects."""

    status: int
    headers: List[Tuple[str, str]]
    body: bytes = b""
    truncated: bool = False

    def header(self, name: str) -> Optional[str]:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)


#: ``fetcher(url, timeout) -> FetchedResource``; one hop, no redirects. A
#: fetcher that also takes ``max_bytes`` gets the size limit of each request
#: (the default one does); others keep their own.
#: Raises ScannerValidationError for a refused host, ScannerRunError otherwise.
Fetcher = Callable[[str, float], FetchedResource]

#: ``inspector(url, method, body) -> withhold``: sees every request before it is
#: sanitised (S4-03). ``body`` is None or at most MAX_INSPECT_BODY_BYTES bytes.
#: In memory only; it must not store values. A true result means "do not send".
Inspector = Callable[[str, str, Optional[bytes]], Optional[bool]]


def fetch_once(url: str, timeout: float, max_bytes: int = MAX_RESOURCE_BYTES) -> FetchedResource:
    """Default fetcher: one ``GET`` through ``netguard.safe_get``, no redirects."""
    response = netguard.safe_get(
        url, timeout=min(REQUEST_TIMEOUT_SECONDS, max(timeout, 0.5)),
        total_seconds=max(timeout, 0.5), max_bytes=max_bytes,
        follow_redirects=False,
    )
    items = list(getattr(response, "header_items", None) or response.headers.items())
    return FetchedResource(status=response.status_code, headers=items,
                           body=response.content, truncated=response.truncated)


@dataclass
class CapturedRequest:
    url: str            # sanitised: no query values, no fragment, no user info
    method: str
    resource_type: str
    host: str
    frame: str          # "main", "sub" (iframe, worker, popup) or ""
    outcome: str        # "fetched", "redirected", "aborted"
    reason: str = ""
    status: Optional[int] = None
    phase: int = 0      # number of consent clicks made before this request

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"


@dataclass
class CapturedCookie:
    """A cookie's name and attributes. There is no value field on purpose."""

    name: str
    domain: str
    path: str
    session: bool
    expires_days: Optional[int]
    http_only: bool
    secure: bool
    same_site: str
    set_by: str         # "http-header" or "script"


@dataclass
class BannerInfo:
    """A consent banner as seen by the in-page script (labels only, no HTML)."""

    found: bool = False
    cmp: str = ""             # CMP name from the catalogue, "" if unknown
    detected_by: str = ""     # "cmp-catalogue", "heuristic" or ""
    frame: str = ""           # "main" or "sub"
    buttons: List[Dict[str, str]] = field(default_factory=list)  # [{"role", "label"}]

    def has(self, role: str) -> bool:
        return any(b.get("role") == role for b in self.buttons)


@dataclass
class ConsentInteraction:
    """What one run did with the banner (S4-02)."""

    strategy: str = STRATEGY_NONE
    first_layer: BannerInfo = field(default_factory=BannerInfo)
    second_layer: Optional[BannerInfo] = None
    clicks: List[Dict[str, str]] = field(default_factory=list)  # [{"role", "label", "layer"}]
    #: Phase (``CapturedRequest.phase``) of requests made after the decisive
    #: click (reject/save/accept); None if that click was not made.
    decision_phase: Optional[int] = None
    stopped: str = ""         # STOP_* or "" when the run went as planned
    stop_detail: str = ""
    #: (name, domain) of cookies present right before the decisive click.
    cookies_before_decision: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def decided(self) -> bool:
        return self.decision_phase is not None and self.stopped == ""


@dataclass
class PageCapture:
    requested_url: str
    final_url: str = ""
    status_code: Optional[int] = None
    requests: List[CapturedRequest] = field(default_factory=list)
    cookies: List[CapturedCookie] = field(default_factory=list)
    limits_hit: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    timing: Dict[str, int] = field(default_factory=dict)
    lab_mode: bool = False
    network_idle: bool = False
    consent: Optional[ConsentInteraction] = None

    @property
    def aborted(self) -> List[CapturedRequest]:
        return [r for r in self.requests if r.outcome == "aborted"]

    def requests_after(self, phase: Optional[int]) -> List[CapturedRequest]:
        if phase is None:
            return []
        return [r for r in self.requests if r.phase >= phase]

    def to_dict(self) -> Dict:
        data = asdict(self)
        data["aborted"] = [asdict(r) for r in self.aborted]
        return data


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def sanitize_url(url: str) -> str:
    """URL without query values, fragment or user info (``?a&b`` keeps names)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "invalid:"
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https", "ws", "wss"):
        return f"{scheme}:" if scheme else "invalid:"
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    path = (parts.path or "/")[:MAX_PATH_CHARS]
    names: List[str] = []
    for name, _value in parse_qsl(parts.query, keep_blank_values=True):
        name = name[:50]
        if name and name not in names:
            names.append(name)
        if len(names) >= MAX_QUERY_NAMES:
            break
    return f"{scheme}://{netloc}{path}" + ("?" + "&".join(names) if names else "")


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def _url_key(url: str) -> str:
    """Compare URLs the way Chromium writes them (no fragment, "/" path)."""
    parts = urlsplit(url)
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}{query}"


def cookie_names_from_headers(headers: Iterable[Tuple[str, str]]) -> List[str]:
    names = []
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        for line in str(value).split("\n"):
            name = line.split(";", 1)[0].split("=", 1)[0].strip()
            if name and len(name) <= 100:
                names.append(name)
    return names


def _browser_headers(headers: Sequence[Tuple[str, str]]) -> Dict[str, str]:
    merged: Dict[str, List[str]] = {}
    for key, value in headers:
        lower = key.lower()
        if lower in _DROP_HEADERS:
            continue
        merged.setdefault(lower, []).append(str(value))
    return {k: ("\n" if k == "set-cookie" else ", ").join(v) for k, v in merged.items()}


def _cookie_from_browser(raw: Dict, header_cookies: set, now: float) -> CapturedCookie:
    # Only these keys are read; the "value" key is never touched.
    expires = raw.get("expires", -1)
    session = not isinstance(expires, (int, float)) or expires < 0
    days = None if session else max(0, int(round((float(expires) - now) / 86400)))
    name = str(raw.get("name", ""))[:100]
    return CapturedCookie(
        name=name,
        domain=str(raw.get("domain", "")).lstrip(".").lower()[:253],
        path=str(raw.get("path", "/"))[:200],
        session=session,
        expires_days=days,
        http_only=bool(raw.get("httpOnly", False)),
        secure=bool(raw.get("secure", False)),
        same_site=str(raw.get("sameSite", ""))[:10],
        set_by="http-header" if name in header_cookies else "script",
    )


def _post_body(request) -> Optional[bytes]:
    """The request body for the inspector (None for GET or if unreadable)."""
    try:
        if request.method.upper() == "GET":
            return None
        return request.post_data_buffer
    except Exception:  # pragma: no cover - defensive
        return None


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------

def size_limit(resource_type: str, frame: str) -> int:
    """Bytes one response may have: more for the page itself than for its resources."""
    return MAX_DOCUMENT_BYTES if (resource_type == "document" and frame == "main") \
        else MAX_RESOURCE_BYTES


def _takes_max_bytes(fetcher) -> bool:
    try:
        params = inspect.signature(fetcher).parameters
    except (TypeError, ValueError):
        return False
    return "max_bytes" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


class _Session:
    """State of one capture: counters, limits and the request log."""

    def __init__(self, capture: PageCapture, *, fetcher: Fetcher, deadline: float,
                 max_requests: int, allowed_hosts: Optional[frozenset],
                 inspector: Optional[Inspector] = None):
        self.capture = capture
        self.fetcher = fetcher
        self.fetcher_takes_max_bytes = _takes_max_bytes(fetcher)
        self.inspector = inspector
        self.deadline = deadline
        self.max_requests = max_requests
        self.allowed_hosts = allowed_hosts
        self.request_count = 0
        self.host_counts: Dict[str, int] = {}
        self.host_semaphores: Dict[str, asyncio.Semaphore] = {}
        self.host_next_start: Dict[str, float] = {}
        self.total_bytes = 0
        self.header_cookies: set = set()
        self.semaphore = asyncio.Semaphore(MAX_CONCURRENT_FETCHES)
        self.prefetched: Dict[str, FetchedResource] = {}
        self.closed = False
        # Consent interaction state (S4-02).
        self.phase = 0          # consent clicks made so far
        self.navigated = False  # a top-frame navigation was refused after a click

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def inspect(self, url: str, method: str, body: Optional[bytes] = None) -> bool:
        """Hand one request to the inspector (S4-03); True = do not send it.

        Nothing of ``url`` or ``body`` is kept here.
        """
        if self.inspector is None:
            return False
        if body is not None:
            body = bytes(body[:MAX_INSPECT_BODY_BYTES])
        try:
            return bool(self.inspector(url, method.upper()[:10], body))
        except Exception as exc:  # never let the inspector break the capture
            logger.debug("request inspector failed: %s", type(exc).__name__)
            return False

    def limit(self, name: str) -> None:
        if name not in self.capture.limits_hit:
            self.capture.limits_hit.append(name)

    def record(self, url: str, method: str, resource_type: str, frame: str,
               outcome: str, reason: str = "", status: Optional[int] = None) -> None:
        self.capture.requests.append(CapturedRequest(
            url=sanitize_url(url), method=method.upper()[:10], resource_type=resource_type[:20],
            host=url_host(url), frame=frame, outcome=outcome, reason=reason, status=status,
            phase=self.phase))

    def refusal(self, url: str, method: str) -> Optional[str]:
        """Reason not to fetch ``url`` (checked for every request and every hop)."""
        scheme = urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            return REASON_SCHEME
        if method.upper() != "GET":
            return REASON_METHOD
        try:
            netguard.check_url(url)
        except ScannerValidationError:
            return REASON_PORT
        if self.allowed_hosts is not None and url_host(url) not in self.allowed_hosts:
            return REASON_LAB
        if self.remaining() <= 0:
            self.limit(LIMIT_TIME)
            return REASON_TIME_LIMIT
        if self.request_count >= self.max_requests:
            self.limit(LIMIT_REQUESTS)
            return REASON_REQUEST_LIMIT
        if self.host_counts.get(url_host(url), 0) >= MAX_REQUESTS_PER_HOST:
            self.limit(LIMIT_HOST_REQUESTS)
            return REASON_HOST_LIMIT
        if self.total_bytes >= MAX_TOTAL_BYTES:
            self.limit(LIMIT_BYTES)
            return REASON_BYTES_LIMIT
        return None

    @contextlib.asynccontextmanager
    async def host_slot(self, host: str):
        """At most MAX_CONCURRENT_PER_HOST requests to ``host`` at a time, paced.

        Starts to one host are spaced MIN_INTERVAL_PER_HOST apart; the wait
        never runs past the deadline (the caller re-checks it afterwards).
        """
        semaphore = self.host_semaphores.get(host)
        if semaphore is None:
            semaphore = self.host_semaphores[host] = asyncio.Semaphore(MAX_CONCURRENT_PER_HOST)
        async with semaphore:
            now = time.monotonic()
            start = max(now, self.host_next_start.get(host, now))
            self.host_next_start[host] = start + MIN_INTERVAL_PER_HOST
            wait = min(start - now, max(self.remaining(), 0))
            if wait > 0:
                await asyncio.sleep(wait)
            yield

    async def fetch(self, url: str, method: str, resource_type: str, frame: str
                    ) -> Tuple[Optional[FetchedResource], str]:
        """Fetch ``url`` following redirects ourselves. Returns (resource, final url)."""
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            reason = self.refusal(current, method)
            if reason:
                self.record(current, method, resource_type, frame, "aborted", reason)
                return None, current
            self.request_count += 1
            host = url_host(current)
            self.host_counts[host] = self.host_counts.get(host, 0) + 1
            try:
                async with self.host_slot(host), self.semaphore:
                    # The deadline may have passed while waiting for a slot.
                    if self.remaining() <= 0 or self.closed:
                        self.limit(LIMIT_TIME)
                        self.record(current, method, resource_type, frame, "aborted",
                                    REASON_TIME_LIMIT)
                        return None, current
                    timeout = min(REQUEST_TIMEOUT_SECONDS, self.remaining())
                    sized = ({"max_bytes": size_limit(resource_type, frame)}
                             if self.fetcher_takes_max_bytes else {})
                    resource = await asyncio.to_thread(self.fetcher, current, timeout, **sized)
            except ScannerValidationError:
                self.record(current, method, resource_type, frame, "aborted", REASON_NOT_PUBLIC)
                return None, current
            except Exception as exc:  # ScannerRunError, unexpected fetcher errors
                logger.debug("browser fetch failed: %s", type(exc).__name__)
                self.record(current, method, resource_type, frame, "aborted", REASON_FAILED)
                return None, current
            self.total_bytes += len(resource.body)
            self.header_cookies.update(cookie_names_from_headers(resource.headers))
            location = resource.header("location")
            if resource.status in (301, 302, 303, 307, 308) and location:
                self.record(current, method, resource_type, frame, "redirected",
                            status=resource.status)
                current = urljoin(current, location)
                if self.inspect(current, method):  # the next hop is a request of its own
                    self.record(current, method, resource_type, frame, "aborted",
                                REASON_WITHHELD)
                    return None, current
                continue
            if resource.truncated:
                self.record(current, method, resource_type, frame, "aborted", REASON_TOO_LARGE,
                            status=resource.status)
                return None, current
            self.record(current, method, resource_type, frame, "fetched", status=resource.status)
            return resource, current
        self.record(current, method, resource_type, frame, "aborted", REASON_REDIRECTS)
        return None, current

    async def handle_route(self, route, page) -> None:
        request = route.request
        url, method = request.url, request.method
        try:
            resource_type = request.resource_type
        except Exception:  # pragma: no cover - defensive
            resource_type = "other"
        popup = False
        try:
            frame_obj = request.frame
            frame = "main" if page is not None and frame_obj == page.main_frame else "sub"
            popup = page is not None and frame_obj.page != page
        except Exception:
            # Service/shared worker requests have no frame, and neither has
            # the first navigation of a popup (its frame does not exist yet).
            frame = "sub"
            try:
                popup = page is not None and request.is_navigation_request()
            except Exception:  # pragma: no cover - defensive
                popup = False
        scheme = urlsplit(url).scheme.lower()
        withhold = scheme in ("http", "https") and self.inspect(url, method, _post_body(request))
        try:
            if scheme in ("data", "blob"):
                await route.continue_()  # stays inside the browser, no network
                return
            if withhold:
                self.record(url, method, resource_type, frame, "aborted", REASON_WITHHELD)
                await route.abort("blockedbyclient")
                return
            if self.closed:
                await route.abort()
                return
            if popup:
                # Popups are closed and their documents never loaded.
                self.record(url, method, resource_type, "sub", "aborted", REASON_POPUP)
                await route.abort("blockedbyclient")
                return
            if self.phase > 0 and frame == "main" and request.is_navigation_request():
                # After a consent click a new top-level document is never
                # loaded; the run stops on navigation.
                self.navigated = True
                self.record(url, method, resource_type, frame, "aborted", REASON_NAVIGATION)
                await route.abort("blockedbyclient")
                return
            prefetched = self.prefetched.pop(_url_key(url), None) if (
                frame == "main" and request.is_navigation_request()) else None
            if prefetched is not None:
                resource = prefetched
            else:
                resource, _final = await self.fetch(url, method, resource_type, frame)
            if resource is None:
                await route.abort("blockedbyclient")
                return
            await route.fulfill(status=resource.status, headers=_browser_headers(resource.headers),
                                body=resource.body)
        except Exception as exc:  # page closed meanwhile, or a Playwright error
            logger.debug("route handling failed: %s", type(exc).__name__)
            try:
                await route.abort()
            except Exception:
                pass

    async def handle_websocket(self, ws) -> None:
        self.inspect(ws.url, "GET")
        self.record(ws.url, "GET", "websocket", "", "aborted", REASON_WEBSOCKET)
        try:
            await ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Consent banner script (S4-02)
# ---------------------------------------------------------------------------

#: Runs inside the page. ``args.rules`` comes from
#: :meth:`scanners.consent_data.ConsentData.browser_rules`. Without
#: ``args.wanted`` it returns a summary of the banner (labels only); with
#: ``args.wanted`` (roles in order of preference) it returns the one element
#: that may be clicked, or null. Both modes use the same rules, so only what
#: the summary calls a consent button can ever be clicked.
CONSENT_JS = r"""
(args) => {
  const rules = args.rules, wanted = args.wanted || null;
  const ROLES = ["reject", "accept", "settings", "save"];
  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim().toLowerCase()
      .replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, "");
  const safeMatches = (el, sel) => { try { return el.matches(sel); } catch (e) { return false; } };
  const parentOf = (el) => {
    if (el.parentElement) return el.parentElement;
    const root = el.getRootNode && el.getRootNode();
    return (root && root instanceof ShadowRoot) ? root.host : null;
  };
  const visible = (el) => {
    if (!el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    if (el.checkVisibility && !el.checkVisibility({opacityProperty: true, visibilityProperty: true})) return false;
    return true;
  };
  const textOf = (el) => { try { return String(el.innerText || "").toLowerCase(); } catch (e) { return ""; } };
  const cmpOf = (el) => {
    for (const c of rules.cmps) for (const s of c.containers) if (safeMatches(el, s)) return c;
    return null;
  };
  const bannerLike = (el) => {
    const role = (el.getAttribute("role") || "").toLowerCase();
    if (role === "dialog" || role === "alertdialog" || el.getAttribute("aria-modal") === "true") return true;
    const pos = getComputedStyle(el).position;
    return pos === "fixed" || pos === "sticky";
  };
  const containerOf = (el) => {
    let node = parentOf(el), heuristic = null, depth = 0;
    while (node && depth < 60) {
      if (node.nodeType === 1) {
        const c = cmpOf(node);
        if (c) return {el: node, cmp: c};
        if (!heuristic && bannerLike(node)) {
          const t = textOf(node);
          if (t.length <= 5000 && rules.keywords.some((k) => t.includes(k))) heuristic = node;
        }
      }
      node = parentOf(node); depth++;
    }
    return heuristic ? {el: heuristic, cmp: null} : null;
  };
  const linkLike = (a) => {
    const h = (a.getAttribute("href") || "").trim().toLowerCase();
    return !(h === "" || h.startsWith("#") || h.startsWith("javascript:"));
  };
  const clickable = (el) => {
    const tag = el.tagName.toLowerCase();
    const role = (el.getAttribute("role") || "").toLowerCase();
    if (tag === "input") {
      if ((el.getAttribute("type") || "").toLowerCase() !== "button") return false;
    } else if (tag === "button") {
      if ((el.type === "submit" || el.type === "reset") && el.form) return false;
    } else if (role !== "button") {
      return false;
    }
    if (tag === "a" && el.hasAttribute("href") && linkLike(el)) return false;
    const outer = el.closest("a[href]");
    if (outer && linkLike(outer)) return false;
    for (const a of el.querySelectorAll("a[href]")) if (linkLike(a)) return false;
    if (el.disabled || el.getAttribute("aria-disabled") === "true") return false;
    return visible(el);
  };
  const labelOf = (el) => norm(el.innerText || el.value || el.getAttribute("aria-label") || el.getAttribute("title"));
  const roleOf = (el, cont) => {
    if (cont.cmp) for (const r of ROLES) for (const s of cont.cmp.buttons[r] || []) if (safeMatches(el, s)) return r;
    const label = labelOf(el);
    if (!label || label.length > rules.max_label) return null;
    for (const r of ROLES) if ((rules.texts[r] || []).includes(label)) return r;
    return null;
  };

  // Every element, also inside open shadow roots (closed ones cannot be read).
  const roots = [document], elements = [];
  for (let i = 0; i < roots.length && i < 200; i++) {
    for (const el of roots[i].querySelectorAll("*")) {
      if (elements.length >= 30000) break;
      elements.push(el);
      if (el.shadowRoot) roots.push(el.shadowRoot);
    }
  }
  const groups = new Map();
  const visibleCmps = [];
  for (const el of elements) {
    const c = cmpOf(el);
    if (c && visible(el)) visibleCmps.push({el, cmp: c});
    const tag = el.tagName.toLowerCase();
    if (tag !== "button" && tag !== "input" && (el.getAttribute("role") || "").toLowerCase() !== "button") continue;
    if (!clickable(el)) continue;
    const cont = containerOf(el);
    if (!cont || !visible(cont.el)) continue;
    const role = roleOf(el, cont);
    if (!role) continue;
    if (!groups.has(cont.el)) groups.set(cont.el, {cont, buttons: []});
    groups.get(cont.el).buttons.push({el, role, label: labelOf(el).slice(0, rules.max_label)});
  }
  const ordered = [...groups.values()].sort((a, b) =>
      (b.cont.cmp ? 1 : 0) - (a.cont.cmp ? 1 : 0)
      || new Set(b.buttons.map((x) => x.role)).size - new Set(a.buttons.map((x) => x.role)).size);
  if (wanted) {
    for (const role of wanted) for (const g of ordered) {
      const hit = g.buttons.find((x) => x.role === role);
      if (hit) return hit.el;
    }
    return null;
  }
  if (!ordered.length) {
    if (visibleCmps.length) return {found: true, cmp: visibleCmps[0].cmp.name, by: "cmp-catalogue", buttons: []};
    return {found: false, cmp: "", by: "", buttons: []};
  }
  const best = ordered[0], seen = new Set(), buttons = [];
  for (const b of best.buttons) {
    const key = b.role + "|" + b.label;
    if (seen.has(key)) continue;
    seen.add(key);
    buttons.push({role: b.role, label: b.label});
  }
  return {found: true, cmp: best.cont.cmp ? best.cont.cmp.name : "",
          by: best.cont.cmp ? "cmp-catalogue" : "heuristic", buttons};
}
"""

#: Second layer: never pick "accept" there, and prefer rejecting over saving.
SECOND_LAYER_ROLES = ("reject", "save")


def _banner_from_js(raw, frame: str) -> BannerInfo:
    if not isinstance(raw, dict) or not raw.get("found"):
        return BannerInfo()
    buttons = []
    for item in (raw.get("buttons") or [])[:MAX_BUTTON_LABELS]:
        if isinstance(item, dict) and item.get("role") in ("reject", "accept", "settings", "save"):
            buttons.append({"role": item["role"], "label": str(item.get("label", ""))[:60]})
    by = raw.get("by") if raw.get("by") in ("cmp-catalogue", "heuristic") else ""
    return BannerInfo(found=True, cmp=str(raw.get("cmp") or "")[:80], detected_by=by,
                      frame=frame, buttons=buttons)


class _Clicker:
    """Finds and clicks consent buttons for one run; enforces MAX_CLICKS."""

    def __init__(self, page, session: _Session, rules: Dict, settle_seconds: float):
        self.page = page
        self.session = session
        self.rules = rules
        self.settle_seconds = settle_seconds
        self.clicks = 0

    def _frames(self):
        main = self.page.main_frame
        others = [f for f in self.page.frames if f != main][:MAX_FRAMES_SEARCHED - 1]
        return [(main, "main")] + [(f, "sub") for f in others]

    async def detect(self) -> BannerInfo:
        for frame, name in self._frames():
            try:
                raw = await asyncio.wait_for(
                    frame.evaluate(CONSENT_JS, {"rules": self.rules, "wanted": None}),
                    timeout=EVALUATE_TIMEOUT_SECONDS)
            except Exception as exc:  # detached frame, page script blocking, ...
                logger.debug("banner detection failed: %s", type(exc).__name__)
                continue
            info = _banner_from_js(raw, name)
            if info.found:
                return info
        return BannerInfo()

    async def detect_with_poll(self) -> BannerInfo:
        """Banners often appear a moment after load: look a few times."""
        waited = 0.0
        while True:
            info = await self.detect()
            if info.found or waited >= BANNER_POLL_SECONDS or self.session.remaining() < 2:
                return info
            await asyncio.sleep(1.0)
            waited += 1.0

    async def click(self, roles: Sequence[str], layer: int, interaction: ConsentInteraction
                    ) -> Optional[str]:
        """Click the first consent button with one of ``roles``.

        Returns the role clicked, or None (no such button, or the click
        failed: ``interaction.stopped`` says which).
        """
        if self.clicks >= MAX_CLICKS:
            raise ScannerRunError("consent interaction tried more than the allowed clicks")
        if self.session.remaining() < CLICK_TIMEOUT_SECONDS + 1:
            interaction.stopped, interaction.stop_detail = STOP_TIME, "no time left to click"
            return None
        for role, frame in [(r, f) for r in roles for f, _name in self._frames()]:
            try:
                handle = await asyncio.wait_for(
                    frame.evaluate_handle(CONSENT_JS, {"rules": self.rules, "wanted": [role]}),
                    timeout=EVALUATE_TIMEOUT_SECONDS)
            except Exception:
                continue
            element = handle.as_element()
            if element is None:
                await handle.dispose()
                continue
            try:
                label = await self._label(element)
                before = _url_key(self.page.url)
                self.clicks += 1
                self.session.phase += 1
                await asyncio.wait_for(
                    element.click(timeout=CLICK_TIMEOUT_SECONDS * 1000, no_wait_after=True),
                    timeout=CLICK_TIMEOUT_SECONDS + 2)
            except Exception as exc:
                interaction.stopped = STOP_CLICK_FAILED
                interaction.stop_detail = f"the click on the banner button failed ({type(exc).__name__})"
                return None
            finally:
                try:
                    await element.dispose()
                except Exception:
                    pass
            interaction.clicks.append({"role": role, "label": label, "layer": str(layer)})
            await self.settle()
            if self.session.navigated or _url_key(self.page.url).split("#")[0] != before.split("#")[0]:
                self.session.navigated = True
                interaction.stopped = STOP_NAVIGATION
                interaction.stop_detail = "the click tried to open another page"
            return role
        return None

    @staticmethod
    async def _label(element) -> str:
        raw = await asyncio.wait_for(element.evaluate(
            "e => String(e.innerText || e.value || e.getAttribute('aria-label') || '')"),
            timeout=EVALUATE_TIMEOUT_SECONDS)
        from .consent_data import normalise_label  # local import: no cycle at module load

        return normalise_label(raw)[:60]

    async def settle(self) -> None:
        await asyncio.sleep(min(POST_CLICK_WAIT_SECONDS, max(0.0, self.session.remaining())))
        settle = min(self.settle_seconds, max(0.0, self.session.remaining()))
        if settle > 0:
            try:
                await self.page.wait_for_load_state("networkidle", timeout=settle * 1000)
            except Exception:
                pass


async def _cookie_names(context) -> List[Tuple[str, str]]:
    raw = await context.cookies()
    # Only name and domain are read; values are never touched.
    names = [(str(c.get("name", ""))[:100], str(c.get("domain", "")).lstrip(".").lower()[:253])
             for c in raw[:MAX_COOKIES]]
    del raw
    return names


async def _interact(clicker: _Clicker, context, strategy: str,
                    interaction: ConsentInteraction) -> None:
    first = await clicker.detect_with_poll()
    interaction.first_layer = first
    if strategy == STRATEGY_NONE:
        return
    if not first.found:
        interaction.stopped, interaction.stop_detail = STOP_NO_BANNER, "no cookie banner was found"
        return
    if strategy == STRATEGY_ACCEPT:
        if not first.has("accept"):
            interaction.stopped = STOP_NO_BUTTON
            interaction.stop_detail = "no accept button was found on the banner"
            return
        interaction.cookies_before_decision = await _cookie_names(context)
        if await clicker.click(["accept"], 1, interaction) and not interaction.stopped:
            interaction.decision_phase = clicker.session.phase
        return
    # Reject: first layer, else one click into the settings and reject or
    # save there without ticking anything.
    if first.has("reject"):
        interaction.cookies_before_decision = await _cookie_names(context)
        if await clicker.click(["reject"], 1, interaction) and not interaction.stopped:
            interaction.decision_phase = clicker.session.phase
        return
    if not first.has("settings"):
        interaction.stopped = STOP_NO_BUTTON
        interaction.stop_detail = "no reject or settings button was found on the banner"
        return
    if not await clicker.click(["settings"], 1, interaction) or interaction.stopped:
        return
    second = await clicker.detect_with_poll()
    interaction.second_layer = second
    if not (second.has("reject") or second.has("save")):
        interaction.stopped = STOP_NO_BUTTON
        interaction.stop_detail = "no reject or save button was found after opening the settings"
        return
    interaction.cookies_before_decision = await _cookie_names(context)
    if await clicker.click(list(SECOND_LAYER_ROLES), 2, interaction) and not interaction.stopped:
        interaction.decision_phase = clicker.session.phase


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

async def _launch(pw):
    from playwright.async_api import Error as PlaywrightError

    try:
        return await pw.chromium.launch(
            headless=True, chromium_sandbox=True, args=list(LAUNCH_ARGS),
            proxy=dict(DEAD_PROXY), handle_sigint=False, handle_sigterm=False,
            handle_sighup=False, timeout=LAUNCH_TIMEOUT_SECONDS * 1000,
        )
    except PlaywrightError as exc:
        first = (str(exc).strip().splitlines() or [""])[0][:200]
        sandbox = "sandbox" in str(exc).lower()
        raise BrowserUnavailable(
            "Chromium could not start" + (" with its sandbox" if sandbox else "")
            + f" ({first}). The scan does not run without the sandbox."
        ) from exc


async def _run_in_context(browser_obj, session: _Session, final_url: str, *,
                          settle_seconds: float, strategy: Optional[str],
                          rules: Optional[Dict], started: float) -> None:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import TimeoutError as PlaywrightTimeout

    capture = session.capture
    user_agent = getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1")
    # A fresh, non-persistent context per run: no cookies or storage carried over.
    context = await browser_obj.new_context(
        user_agent=user_agent, accept_downloads=False, service_workers="block",
        java_script_enabled=True, ignore_https_errors=False, bypass_csp=False,
        permissions=[], geolocation=None, locale="en-GB",
        timezone_id="Europe/London", viewport={"width": 1280, "height": 800},
    )
    try:
        page_ref: Dict[str, object] = {}

        async def on_route(route):
            await session.handle_route(route, page_ref.get("page"))

        def on_page(new_page):
            if page_ref.get("page") is not None and new_page != page_ref.get("page"):
                asyncio.ensure_future(new_page.close())  # popups are closed

        await context.route("**/*", on_route)
        await context.route_web_socket(re.compile(r".*"), session.handle_websocket)
        context.on("page", on_page)
        page = await context.new_page()
        page_ref["page"] = page
        page.on("dialog", lambda dialog: asyncio.ensure_future(dialog.dismiss()))

        remaining_ms = max(1000, int(session.remaining() * 1000))
        try:
            await page.goto(final_url, wait_until="load", timeout=remaining_ms)
            capture.timing["load_ms"] = int((time.monotonic() - started) * 1000)
        except PlaywrightTimeout:
            session.limit(LIMIT_TIME)
        except PlaywrightError as exc:
            capture.errors.append("page load error: " + (str(exc).splitlines() or [""])[0][:200])
        settle = min(settle_seconds, max(0.0, session.remaining()))
        if settle > 0:
            try:
                await page.wait_for_load_state("networkidle", timeout=settle * 1000)
                capture.network_idle = True
            except PlaywrightTimeout:
                pass
            except PlaywrightError:
                pass
        if rules is not None:
            interaction = ConsentInteraction(strategy=strategy or STRATEGY_NONE)
            capture.consent = interaction
            clicker = _Clicker(page, session, rules, settle_seconds)
            await _interact(clicker, context, interaction.strategy, interaction)
            if session.remaining() <= 0 and not interaction.stopped and interaction.strategy != STRATEGY_NONE \
                    and interaction.decision_phase is None:
                interaction.stopped, interaction.stop_detail = STOP_TIME, "the time limit was reached"
        if session.remaining() <= 0:
            session.limit(LIMIT_TIME)
        now = time.time()
        raw_cookies = await context.cookies()
        capture.cookies = [_cookie_from_browser(c, session.header_cookies, now)
                           for c in raw_cookies[:MAX_COOKIES]]
        del raw_cookies
    finally:
        session.closed = True
        try:
            await context.close()
        except Exception:  # pragma: no cover - the browser close below ends it anyway
            pass


async def _capture_runs(url: str, *, fetcher: Fetcher, total_seconds: float, run_seconds: float,
                        max_requests: int, settle_seconds: float,
                        allowed_hosts: Optional[frozenset],
                        strategies: Sequence[Optional[str]],
                        rules: Optional[Dict],
                        skip_without_banner: bool = False,
                        inspector: Optional[Inspector] = None) -> List[PageCapture]:
    if image_has_no_browser():
        raise BrowserUnavailable(NO_BROWSER_IMAGE_REASON)
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise BrowserUnavailable("Playwright is not installed in this image.") from exc

    overall_started = time.monotonic()
    overall_deadline = overall_started + total_seconds
    captures: List[PageCapture] = []
    pw_manager = None
    browser_obj = None
    try:
        for index, strategy in enumerate(strategies):
            started = time.monotonic()
            capture = PageCapture(requested_url=sanitize_url(url), lab_mode=allowed_hosts is not None)
            captures.append(capture)
            first = captures[0].consent
            if index > 0 and skip_without_banner and (first is None or not first.first_layer.found):
                # No banner on the first visit: nothing to click, no extra load.
                capture.consent = ConsentInteraction(
                    strategy=strategy or STRATEGY_NONE, stopped=STOP_NO_BANNER,
                    stop_detail="not run: no cookie banner was found on the first visit")
                continue
            budget = min(run_seconds, overall_deadline - started)
            if budget <= 2:
                capture.limits_hit.append(LIMIT_TIME)
                capture.errors.append("page not loaded: the time budget for all runs was used")
                if rules is not None:
                    capture.consent = ConsentInteraction(
                        strategy=strategy or STRATEGY_NONE, stopped=STOP_TIME,
                        stop_detail="the time budget for all runs was used")
                continue
            session = _Session(capture, fetcher=fetcher, deadline=started + budget,
                               max_requests=max_requests, allowed_hosts=allowed_hosts,
                               inspector=inspector)
            # The page itself first (redirects followed and checked hop by
            # hop), so the browser loads the final URL and relative links
            # resolve correctly. Nothing is launched if it cannot be loaded.
            main, final_url = await session.fetch(url, "GET", "document", "main")
            if main is None:
                reason = capture.requests[-1].reason if capture.requests else REASON_FAILED
                capture.errors.append(f"page not loaded: {reason}")
                capture.timing["total_ms"] = int((time.monotonic() - started) * 1000)
                if rules is not None:
                    capture.consent = ConsentInteraction(strategy=strategy or STRATEGY_NONE,
                                                         stopped=STOP_NOT_LOADED,
                                                         stop_detail=f"page not loaded: {reason}")
                continue
            capture.final_url = sanitize_url(final_url)
            capture.status_code = main.status
            session.prefetched[_url_key(final_url)] = main
            if browser_obj is None:
                pw_manager = async_playwright()
                pw = await pw_manager.__aenter__()
                browser_obj = await _launch(pw)
            await _run_in_context(browser_obj, session, final_url, settle_seconds=settle_seconds,
                                  strategy=strategy, rules=rules, started=started)
            capture.timing["total_ms"] = int((time.monotonic() - started) * 1000)
    finally:
        if browser_obj is not None:
            try:
                await browser_obj.close()
            except Exception:  # pragma: no cover - the driver exit kills it anyway
                pass
        if pw_manager is not None:
            try:
                await pw_manager.__aexit__(None, None, None)
            except Exception:  # pragma: no cover
                pass
    return captures


def _run_sync(coroutine, hard_limit: float):
    # Hard stop a little after the budget: on expiry the coroutine is
    # cancelled, which still runs the browser.close() / driver shutdown above.
    try:
        return asyncio.run(asyncio.wait_for(coroutine, timeout=hard_limit))
    except asyncio.TimeoutError as exc:
        raise ScannerRunError(
            f"Browser capture did not finish within {hard_limit:.0f} s and was stopped."
        ) from exc


def _allowed(allowed_hosts: Optional[Iterable[str]]) -> Optional[frozenset]:
    return None if allowed_hosts is None else frozenset(h.lower() for h in allowed_hosts)


def capture_page(url: str, *, fetcher: Optional[Fetcher] = None,
                 total_seconds: float = MAX_TOTAL_SECONDS,
                 max_requests: int = MAX_REQUESTS,
                 settle_seconds: float = SETTLE_SECONDS,
                 allowed_hosts: Optional[Iterable[str]] = None,
                 inspector: Optional[Inspector] = None) -> PageCapture:
    """Load ``url`` once (no interaction) and return what the page requested.

    ``allowed_hosts`` (lab mode): only these hosts are fetched; every other
    request is recorded and aborted. ``inspector`` (S4-03) sees every request
    of the page before it is sanitised and may withhold it (see the module
    docstring). Raises :class:`BrowserUnavailable` if Chromium cannot start
    with its sandbox. The browser is closed before this returns or raises.
    """
    coroutine = _capture_runs(url, fetcher=fetcher or fetch_once, total_seconds=total_seconds,
                              run_seconds=total_seconds, max_requests=max_requests,
                              settle_seconds=settle_seconds, allowed_hosts=_allowed(allowed_hosts),
                              strategies=[None], rules=None, inspector=inspector)
    hard_limit = total_seconds + settle_seconds + LAUNCH_TIMEOUT_SECONDS + 10
    return _run_sync(coroutine, hard_limit)[0]


def capture_consent_runs(url: str, rules: Dict, *, fetcher: Optional[Fetcher] = None,
                         strategies: Sequence[str] = STRATEGIES,
                         total_seconds: float = CONSENT_TOTAL_SECONDS,
                         run_seconds: float = CONSENT_RUN_SECONDS,
                         max_requests: int = MAX_REQUESTS,
                         settle_seconds: float = SETTLE_SECONDS,
                         allowed_hosts: Optional[Iterable[str]] = None,
                         skip_without_banner: bool = True) -> List[PageCapture]:
    """Load ``url`` once per strategy, each in a fresh context (S4-02).

    ``"none"`` only looks for the banner, ``"reject"`` clicks reject (or
    settings, then reject/save), ``"accept"`` clicks accept. Every capture
    carries a :class:`ConsentInteraction`. ``rules`` is
    :meth:`scanners.consent_data.ConsentData.browser_rules`. All runs share
    ``total_seconds``; one run gets at most ``run_seconds``. With
    ``skip_without_banner`` the later runs are not made (no page load) when
    the first run found no banner.
    """
    for strategy in strategies:
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown consent strategy {strategy!r}")
    coroutine = _capture_runs(url, fetcher=fetcher or fetch_once, total_seconds=total_seconds,
                              run_seconds=run_seconds, max_requests=max_requests,
                              settle_seconds=settle_seconds, allowed_hosts=_allowed(allowed_hosts),
                              strategies=list(strategies), rules=rules,
                              skip_without_banner=skip_without_banner)
    hard_limit = total_seconds + LAUNCH_TIMEOUT_SECONDS + 15
    return _run_sync(coroutine, hard_limit)
