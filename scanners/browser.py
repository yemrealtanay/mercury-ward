"""Load one page in a real browser and record what it requests (S4-01).

Shared browser layer for the privacy scanners (privacy-trackers now, the
consent-banner checks of S4-02 and S4-03 later). The scanned site's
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
* **No bodies and no cookie values are kept.** A request is recorded as its
  URL without query values (parameter names only, no fragment, no user
  info), method, resource type, host and outcome. A cookie is recorded as its
  name, domain, path, lifetime and flags; its value is never read into our
  data structures.
* No clicks, no typing, no form filling, no login (S4-01: first load only).

Lab mode (``allowed_hosts``): every request to another host is recorded and
aborted, so a lab scan never contacts Google, Meta or any other real server.

:func:`capture_page` is the entry point; tests replace :data:`fetch_once`'s
role with the ``fetcher`` argument to serve local pages without a network.
"""

from __future__ import annotations

import asyncio
import logging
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
MAX_TOTAL_BYTES = 30_000_000
MAX_REDIRECTS = 5
MAX_CONCURRENT_FETCHES = 6
REQUEST_TIMEOUT_SECONDS = 10.0
LAUNCH_TIMEOUT_SECONDS = 20.0
MAX_COOKIES = 300
MAX_PATH_CHARS = 300
MAX_QUERY_NAMES = 20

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
REASON_BYTES_LIMIT = "total size limit reached"
REASON_TIME_LIMIT = "time limit reached"
REASON_REDIRECTS = "too many redirects"
REASON_WEBSOCKET = "WebSocket connections are not opened"

LIMIT_TIME = "time-limit"
LIMIT_REQUESTS = "request-limit"
LIMIT_BYTES = "size-limit"


class BrowserUnavailable(ScannerRunError):
    """Playwright or Chromium is missing, or Chromium (with its sandbox) did not start."""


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


#: ``fetcher(url, timeout) -> FetchedResource``; one hop, no redirects.
#: Raises ScannerValidationError for a refused host, ScannerRunError otherwise.
Fetcher = Callable[[str, float], FetchedResource]


def fetch_once(url: str, timeout: float) -> FetchedResource:
    """Default fetcher: one ``GET`` through ``netguard.safe_get``, no redirects."""
    response = netguard.safe_get(
        url, timeout=min(REQUEST_TIMEOUT_SECONDS, max(timeout, 0.5)),
        total_seconds=max(timeout, 0.5), max_bytes=MAX_RESOURCE_BYTES,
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

    @property
    def aborted(self) -> List[CapturedRequest]:
        return [r for r in self.requests if r.outcome == "aborted"]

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


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------

class _Session:
    """State of one capture: counters, limits and the request log."""

    def __init__(self, capture: PageCapture, *, fetcher: Fetcher, deadline: float,
                 max_requests: int, allowed_hosts: Optional[frozenset]):
        self.capture = capture
        self.fetcher = fetcher
        self.deadline = deadline
        self.max_requests = max_requests
        self.allowed_hosts = allowed_hosts
        self.request_count = 0
        self.total_bytes = 0
        self.header_cookies: set = set()
        self.semaphore = asyncio.Semaphore(MAX_CONCURRENT_FETCHES)
        self.prefetched: Dict[str, FetchedResource] = {}
        self.closed = False

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def limit(self, name: str) -> None:
        if name not in self.capture.limits_hit:
            self.capture.limits_hit.append(name)

    def record(self, url: str, method: str, resource_type: str, frame: str,
               outcome: str, reason: str = "", status: Optional[int] = None) -> None:
        self.capture.requests.append(CapturedRequest(
            url=sanitize_url(url), method=method.upper()[:10], resource_type=resource_type[:20],
            host=url_host(url), frame=frame, outcome=outcome, reason=reason, status=status))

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
        if self.total_bytes >= MAX_TOTAL_BYTES:
            self.limit(LIMIT_BYTES)
            return REASON_BYTES_LIMIT
        return None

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
            try:
                async with self.semaphore:
                    # The deadline may have passed while waiting for a slot.
                    if self.remaining() <= 0 or self.closed:
                        self.limit(LIMIT_TIME)
                        self.record(current, method, resource_type, frame, "aborted",
                                    REASON_TIME_LIMIT)
                        return None, current
                    timeout = min(REQUEST_TIMEOUT_SECONDS, self.remaining())
                    resource = await asyncio.to_thread(self.fetcher, current, timeout)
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
        try:
            frame_obj = request.frame
            frame = "main" if page is not None and frame_obj == page.main_frame else "sub"
        except Exception:
            frame = "sub"  # service worker / shared worker requests have no frame
        scheme = urlsplit(url).scheme.lower()
        try:
            if scheme in ("data", "blob"):
                await route.continue_()  # stays inside the browser, no network
                return
            if self.closed:
                await route.abort()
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
        self.record(ws.url, "GET", "websocket", "", "aborted", REASON_WEBSOCKET)
        try:
            await ws.close()
        except Exception:
            pass


async def _capture(url: str, *, fetcher: Fetcher, total_seconds: float, max_requests: int,
                   settle_seconds: float, allowed_hosts: Optional[frozenset]) -> PageCapture:
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeout
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise BrowserUnavailable("Playwright is not installed in this image.") from exc

    started = time.monotonic()
    capture = PageCapture(requested_url=sanitize_url(url), lab_mode=allowed_hosts is not None)
    session = _Session(capture, fetcher=fetcher, deadline=started + total_seconds,
                       max_requests=max_requests, allowed_hosts=allowed_hosts)

    # The page itself first (redirects followed and checked hop by hop), so
    # the browser loads the final URL and relative links resolve correctly.
    main, final_url = await session.fetch(url, "GET", "document", "main")
    if main is None:
        reason = capture.requests[-1].reason if capture.requests else REASON_FAILED
        capture.errors.append(f"page not loaded: {reason}")
        capture.timing["total_ms"] = int((time.monotonic() - started) * 1000)
        return capture
    capture.final_url = sanitize_url(final_url)
    capture.status_code = main.status
    session.prefetched[_url_key(final_url)] = main

    user_agent = getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1")
    async with async_playwright() as pw:
        try:
            browser = await pw.chromium.launch(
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
        try:
            context = await browser.new_context(
                user_agent=user_agent, accept_downloads=False, service_workers="block",
                java_script_enabled=True, ignore_https_errors=False, bypass_csp=False,
                permissions=[], geolocation=None, locale="en-GB",
                timezone_id="Europe/London", viewport={"width": 1280, "height": 800},
            )
            page_ref: Dict[str, object] = {}

            async def on_route(route):
                await session.handle_route(route, page_ref.get("page"))

            await context.route("**/*", on_route)
            await context.route_web_socket(re.compile(r".*"), session.handle_websocket)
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
                await browser.close()
            except Exception:  # pragma: no cover - the driver exit kills it anyway
                pass
    capture.timing["total_ms"] = int((time.monotonic() - started) * 1000)
    return capture


def capture_page(url: str, *, fetcher: Optional[Fetcher] = None,
                 total_seconds: float = MAX_TOTAL_SECONDS,
                 max_requests: int = MAX_REQUESTS,
                 settle_seconds: float = SETTLE_SECONDS,
                 allowed_hosts: Optional[Iterable[str]] = None) -> PageCapture:
    """Load ``url`` once (no interaction) and return what the page requested.

    ``allowed_hosts`` (lab mode): only these hosts are fetched; every other
    request is recorded and aborted. Raises :class:`BrowserUnavailable` if
    Chromium cannot start with its sandbox. The browser is closed before this
    returns or raises.
    """
    allowed = None if allowed_hosts is None else frozenset(h.lower() for h in allowed_hosts)
    coroutine = _capture(url, fetcher=fetcher or fetch_once, total_seconds=total_seconds,
                         max_requests=max_requests, settle_seconds=settle_seconds,
                         allowed_hosts=allowed)
    # Hard stop a little after the budget: on expiry the coroutine is
    # cancelled, which still runs the browser.close() / driver shutdown above.
    hard_limit = total_seconds + settle_seconds + LAUNCH_TIMEOUT_SECONDS + 10
    try:
        return asyncio.run(asyncio.wait_for(coroutine, timeout=hard_limit))
    except asyncio.TimeoutError as exc:
        raise ScannerRunError(
            f"Browser capture did not finish within {hard_limit:.0f} s and was stopped."
        ) from exc
