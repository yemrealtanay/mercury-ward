"""Browser capture layer (S4-01): real Chromium, no internet.

The browser has no network of its own: every request is fetched by
``scanners.browser`` through a fetcher. These tests use

* a fake fetcher that serves pages from a dict, or
* the real ``netguard.safe_get`` with DNS (``resolve_host``) and HTTP
  (``_open``) replaced, so the SSRF rules are exercised for real, or
* a real local HTTP server on 127.0.0.1:80 (skipped if the port cannot be
  bound).

They need Chromium with its sandbox, which only the worker container has
(seccomp profile, docker-compose.yml). Elsewhere (the web container) they are
skipped with that reason. Run them with:

    docker compose exec -T worker python manage.py test tests.test_browser
"""

import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, override_settings
from urllib3 import HTTPHeaderDict

from scanners import browser, netguard
from scanners.base import ScannerValidationError
from scanners.browser import FetchedResource

HTML = [("Content-Type", "text/html; charset=utf-8")]
GIF = [("Content-Type", "image/gif")]
JS = [("Content-Type", "application/javascript")]
PIXEL = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"


def _browser_processes():
    """Command lines of running Chromium processes (Linux /proc)."""
    found = []
    for pid in os.listdir("/proc") if os.path.isdir("/proc") else []:
        if not pid.isdigit():
            continue
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
        except OSError:
            continue
        if "chrome-headless-shell" in cmd and "cmdline" not in cmd:
            found.append(cmd)
    return found


class FakeSite:
    """``fetcher`` serving fixed answers; records every URL it was asked for."""

    def __init__(self, pages, delay=None):
        self.pages = pages
        self.delay = delay or {}
        self.calls = []
        self.lock = threading.Lock()

    def __call__(self, url, timeout):
        with self.lock:
            self.calls.append(url)
        key = url.split("#", 1)[0]
        if key in self.delay:
            time.sleep(self.delay[key])
        answer = self.pages.get(key)
        if answer is None:
            return FetchedResource(404, list(HTML), b"not found")
        if isinstance(answer, Exception):
            raise answer
        status, headers, body = answer
        return FetchedResource(status, list(headers), body)

    def hosts(self):
        return {browser.url_host(u) for u in self.calls}


_AVAILABLE = None


def browser_available():
    global _AVAILABLE
    if _AVAILABLE is None:
        site = FakeSite({"http://probe.test/": (200, HTML, b"<p>ok</p>")})
        try:
            browser.capture_page("http://probe.test/", fetcher=site, total_seconds=15,
                                 settle_seconds=0.5)
            _AVAILABLE = ""
        except browser.BrowserUnavailable as exc:
            _AVAILABLE = str(exc)
    return _AVAILABLE


class BrowserTestCase(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        problem = browser_available()
        if problem:
            raise __import__("unittest").SkipTest(
                f"Chromium with sandbox not available here ({problem[:120]}); "
                "run in the worker container")

    def capture(self, url, site, **kwargs):
        kwargs.setdefault("total_seconds", 20)
        kwargs.setdefault("settle_seconds", 1.5)
        return browser.capture_page(url, fetcher=site, **kwargs)

    def by_url(self, capture, fragment):
        return [r for r in capture.requests if fragment in r.url]


class CaptureTests(BrowserTestCase):
    def test_requests_cookies_and_no_values(self):
        page = b"""<html><head>
          <script src="http://cdn.test/a.js?key=SECRETQUERY&amp;id=42"></script></head>
          <body><img src="http://img.test/p.gif">
          <iframe src="http://frame.test/f"></iframe>
          <script>document.cookie = "_ga=SCRIPTVALUE123; max-age=86400; path=/";</script>
          </body></html>"""
        site = FakeSite({
            "http://site.test/": (200, HTML + [
                ("Set-Cookie", "sid=HEADERVALUE456; Path=/; HttpOnly; SameSite=Lax"),
                ("Set-Cookie", "pref=OTHERVALUE789; Max-Age=3600; Path=/")], page),
            "http://cdn.test/a.js?key=SECRETQUERY&id=42": (200, JS, b"var x = 1;"),
            "http://img.test/p.gif": (200, GIF, PIXEL),
            "http://frame.test/f": (200, HTML, b"<img src='http://inner.test/i.gif'>"),
            "http://inner.test/i.gif": (200, GIF, PIXEL),
        })
        capture = self.capture("http://site.test/", site)

        self.assertEqual(capture.final_url, "http://site.test/")
        self.assertEqual(capture.status_code, 200)
        self.assertEqual(site.hosts(), {"site.test", "cdn.test", "img.test", "frame.test",
                                        "inner.test"})
        script = self.by_url(capture, "cdn.test")[0]
        self.assertEqual(script.url, "http://cdn.test/a.js?key&id")
        self.assertEqual(script.resource_type, "script")
        self.assertEqual(script.outcome, "fetched")
        # iframe content is routed and recorded as a sub-frame request
        inner = self.by_url(capture, "inner.test")[0]
        self.assertEqual((inner.outcome, inner.frame), ("fetched", "sub"))

        cookies = {c.name: c for c in capture.cookies}
        self.assertEqual(set(cookies), {"sid", "pref", "_ga"})
        self.assertTrue(cookies["sid"].http_only)
        self.assertTrue(cookies["sid"].session)
        self.assertEqual(cookies["sid"].set_by, "http-header")
        self.assertEqual(cookies["pref"].expires_days, 0)
        self.assertEqual(cookies["_ga"].set_by, "script")
        self.assertEqual(cookies["_ga"].expires_days, 1)

        dump = json.dumps(capture.to_dict())
        for secret in ("SECRETQUERY", "SCRIPTVALUE123", "HEADERVALUE456", "OTHERVALUE789"):
            self.assertNotIn(secret, dump)
        self.assertFalse(hasattr(cookies["sid"], "value"))

    def test_only_get_is_sent_and_websockets_are_not_opened(self):
        page = b"""<html><body><script>
          navigator.sendBeacon("http://collect.test/b", "data=PRIVATE");
          fetch("http://collect.test/p", {method: "POST", body: "x=1"}).catch(() => {});
          try { new WebSocket("ws://socket.test/live"); } catch (e) {}
          </script></body></html>"""
        site = FakeSite({"http://site.test/": (200, HTML, page)})
        capture = self.capture("http://site.test/", site)
        self.assertEqual(site.hosts(), {"site.test"})
        posts = [r for r in capture.requests if r.host == "collect.test"]
        self.assertEqual(len(posts), 2)
        self.assertTrue(all(r.outcome == "aborted" and r.reason == browser.REASON_METHOD
                            for r in posts), posts)
        sockets = [r for r in capture.requests if r.host == "socket.test"]
        self.assertEqual([r.reason for r in sockets], [browser.REASON_WEBSOCKET])

    def test_other_schemes_are_never_fetched(self):
        page = b"""<html><body><img src="file:///etc/passwd">
          <iframe src="file:///etc/hostname"></iframe>
          <img src="ftp://ftp.test/x.gif"><img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=">
          <script>fetch("file:///etc/passwd").catch(() => {});</script></body></html>"""
        site = FakeSite({"http://site.test/": (200, HTML, page)})
        capture = self.capture("http://site.test/", site)
        self.assertEqual(site.calls, ["http://site.test/"])
        self.assertFalse([r for r in capture.requests
                          if r.outcome == "fetched" and not r.url.startswith("http://site.test")])
        # A non-http start URL is refused before the browser starts.
        nothing = FakeSite({})
        refused = browser.capture_page("file:///etc/passwd", fetcher=nothing)
        self.assertEqual(refused.final_url, "")
        self.assertEqual(nothing.calls, [])
        self.assertIn(browser.REASON_SCHEME, refused.errors[0])

    def test_request_limit(self):
        images = "".join(f'<img src="http://img.test/{i}.gif">' for i in range(30))
        pages = {"http://site.test/": (200, HTML, f"<html><body>{images}</body></html>".encode())}
        pages.update({f"http://img.test/{i}.gif": (200, GIF, PIXEL) for i in range(30)})
        site = FakeSite(pages)
        capture = self.capture("http://site.test/", site, max_requests=10)
        self.assertEqual(len(site.calls), 10)
        self.assertIn(browser.LIMIT_REQUESTS, capture.limits_hit)
        limited = [r for r in capture.requests if r.reason == browser.REASON_REQUEST_LIMIT]
        self.assertEqual(len(limited), 21)

    def test_per_site_limit_through_the_browser(self):
        # W-05: one image host gets at most MAX_REQUESTS_PER_HOST requests;
        # the page itself and other hosts are counted separately.
        images = "".join(f'<img src="http://img.test/{i}.gif">' for i in range(12))
        pages = {"http://site.test/": (200, HTML, f"<html><body>{images}"
                                                  '<img src="http://cdn.test/x.gif">'
                                                  "</body></html>".encode()),
                 "http://cdn.test/x.gif": (200, GIF, PIXEL)}
        pages.update({f"http://img.test/{i}.gif": (200, GIF, PIXEL) for i in range(12)})
        site = FakeSite(pages)
        with mock.patch.object(browser, "MAX_REQUESTS_PER_HOST", 5):
            capture = self.capture("http://site.test/", site)
        self.assertEqual(len([u for u in site.calls if "img.test" in u]), 5)
        self.assertIn("http://cdn.test/x.gif", site.calls)
        self.assertIn(browser.LIMIT_HOST_REQUESTS, capture.limits_hit)
        limited = [r for r in capture.requests if r.reason == browser.REASON_HOST_LIMIT]
        self.assertEqual({r.host for r in limited}, {"img.test"})
        self.assertEqual(len(limited), 7)

    def test_time_limit(self):
        images = "".join(f'<img src="http://slow.test/{i}.gif">' for i in range(30))
        pages = {"http://site.test/": (200, HTML, f"<html><body>{images}</body></html>".encode())}
        pages.update({f"http://slow.test/{i}.gif": (200, GIF, PIXEL) for i in range(30)})
        site = FakeSite(pages, delay={f"http://slow.test/{i}.gif": 2.0 for i in range(30)})
        started = time.monotonic()
        capture = self.capture("http://site.test/", site, total_seconds=3, settle_seconds=1)
        self.assertLess(time.monotonic() - started, 25)
        self.assertIn(browser.LIMIT_TIME, capture.limits_hit)
        # Chromium asks for at most 6 at a time per host; once the time is
        # up the browser is closed and the remaining images are never fetched.
        self.assertLess(len(site.calls), 31)
        fetched = [r for r in capture.requests if r.host == "slow.test" and r.outcome == "fetched"]
        self.assertLess(len(fetched), 30)

    def test_lab_mode_contacts_only_the_lab_host(self):
        page = b"""<html><head>
          <script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>
          <script src="https://connect.facebook.net/en_US/fbevents.js"></script></head>
          <body><img src="https://www.facebook.com/tr?id=1">
          <img src="http://lab.test/own.gif">
          <iframe src="https://www.youtube.com/embed/x"></iframe></body></html>"""
        site = FakeSite({"http://lab.test/": (200, HTML, page),
                         "http://lab.test/own.gif": (200, GIF, PIXEL)})
        capture = self.capture("http://lab.test/", site, allowed_hosts=["lab.test"])
        self.assertTrue(capture.lab_mode)
        self.assertEqual(site.hosts(), {"lab.test"})
        others = [r for r in capture.requests if r.host != "lab.test"]
        self.assertEqual({r.host for r in others},
                         {"www.googletagmanager.com", "connect.facebook.net",
                          "www.facebook.com", "www.youtube.com"})
        self.assertTrue(all(r.outcome == "aborted" and r.reason == browser.REASON_LAB
                            for r in others))

    def test_lab_mode_refuses_redirect_to_other_host(self):
        site = FakeSite({
            "http://lab.test/": (200, HTML, b"<img src='http://lab.test/go'>"),
            "http://lab.test/go": (302, [("Location", "https://www.google-analytics.com/c")], b""),
        })
        capture = self.capture("http://lab.test/", site, allowed_hosts=["lab.test"])
        self.assertEqual(site.hosts(), {"lab.test"})
        hop = self.by_url(capture, "google-analytics")[0]
        self.assertEqual((hop.outcome, hop.reason), ("aborted", browser.REASON_LAB))

    def test_redirects_are_followed_by_us_and_recorded(self):
        site = FakeSite({
            "http://site.test/": (301, [("Location", "http://site.test/home")], b""),
            "http://site.test/home": (200, HTML, b"<img src='http://img.test/r'><a href='x'>x</a>"),
            "http://img.test/r": (302, [("Location", "/final.gif")], b""),
            "http://img.test/final.gif": (200, GIF, PIXEL),
        })
        capture = self.capture("http://site.test/", site)
        self.assertEqual(capture.final_url, "http://site.test/home")
        outcomes = [(r.url, r.outcome) for r in capture.requests]
        self.assertIn(("http://site.test/", "redirected"), outcomes)
        self.assertIn(("http://img.test/r", "redirected"), outcomes)
        self.assertIn(("http://img.test/final.gif", "fetched"), outcomes)
        self.assertEqual(site.calls.count("http://site.test/home"), 1)

    def test_browser_closed_after_errors(self):
        site = FakeSite({
            "http://site.test/": (200, HTML, b"<img src='http://boom.test/x.gif'>"),
            "http://boom.test/x.gif": RuntimeError("unexpected"),
        })
        capture = self.capture("http://site.test/", site)
        self.assertEqual(self.by_url(capture, "boom.test")[0].reason, browser.REASON_FAILED)
        self.assertEqual(_browser_processes(), [])
        # An error inside the capture after the browser started still closes it.
        with mock.patch.object(browser, "_cookie_from_browser", side_effect=RuntimeError("x")):
            site = FakeSite({"http://site.test/": (200, HTML,
                                                   b"<script>document.cookie='a=1'</script>")})
            with self.assertRaises(RuntimeError):
                self.capture("http://site.test/", site)
        time.sleep(0.5)
        self.assertEqual(_browser_processes(), [])

    def test_sandbox_stays_on(self):
        seen = []

        def spy(url, timeout):
            seen.extend(_browser_processes())
            return FetchedResource(200, list(GIF), PIXEL)

        page = FakeSite({"http://site.test/": (200, HTML, b"<img src='http://img.test/a.gif'>")})

        def fetcher(url, timeout):
            return spy(url, timeout) if "img.test" in url else page(url, timeout)

        self.capture("http://site.test/", fetcher)
        self.assertTrue(seen, "no Chromium process seen during the capture")
        self.assertFalse([cmd for cmd in seen if "--no-sandbox" in cmd])
        self.assertTrue([cmd for cmd in seen if "--host-resolver-rules=MAP * ~NOTFOUND" in cmd])


class EscapeTests(BrowserTestCase):
    def test_unrouted_requests_cannot_reach_the_network(self):
        """Defence in depth: with our flags Chromium cannot resolve or connect.

        No route is installed here on purpose. The targets are a reserved
        name and a TEST-NET address, so nothing real would be reached even if
        the flags stopped working.
        """
        import asyncio

        from playwright.async_api import Error, async_playwright

        async def attempt():
            errors = []
            async with async_playwright() as pw:
                b = await pw.chromium.launch(chromium_sandbox=True, args=list(browser.LAUNCH_ARGS),
                                             proxy=dict(browser.DEAD_PROXY))
                try:
                    page = await b.new_page()
                    for url in ("http://blocked.invalid/", "http://192.0.2.10/"):
                        try:
                            await page.goto(url, timeout=10000)
                            errors.append(None)
                        except Error as exc:
                            errors.append(str(exc).splitlines()[0])
                finally:
                    await b.close()
            return errors

        errors = asyncio.run(attempt())
        self.assertEqual(len(errors), 2)
        for error in errors:
            self.assertIsNotNone(error)
            self.assertTrue("ERR_NAME_NOT_RESOLVED" in error or "ERR_PROXY" in error, error)


class _FakeRaw:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = HTTPHeaderDict()
        for key, value in headers:
            self.headers.add(key, value)
        self._body = BytesIO(body)

    def read(self, n=-1):
        return self._body.read(n)

    def release_conn(self):
        pass


class _FakePool:
    def close(self):
        pass


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class NetguardRoutingTests(BrowserTestCase):
    """The default fetcher: real safe_get rules, DNS and HTTP replaced."""

    DNS = {"site.test": ["93.184.216.34"], "frame.test": ["93.184.216.35"],
           "internal.test": ["10.0.0.5"], "mixed.test": ["93.184.216.36", "192.168.1.9"]}

    def setUp(self):
        self.opened = []
        self.pages = {}
        resolve = mock.patch.object(netguard, "resolve_host", side_effect=self.resolve)
        opener = mock.patch.object(netguard, "_open", side_effect=self.open)
        resolve.start()
        opener.start()
        self.addCleanup(resolve.stop)
        self.addCleanup(opener.stop)

    def resolve(self, host):
        if host not in self.DNS:
            raise ScannerValidationError(f"Host {host!r} could not be resolved.")
        return list(self.DNS[host])

    def open(self, scheme, ip, host, port, path, **kwargs):
        self.opened.append((ip, host, port, path))
        status, headers, body = self.pages.get((host, path), (404, HTML, b"missing"))
        return _FakePool(), _FakeRaw(status, headers, body)

    def test_internal_addresses_ports_and_redirects_are_refused(self):
        page = b"""<html><body>
          <img src="http://internal.test/a.gif">
          <img src="http://127.0.0.1/b.gif">
          <img src="http://169.254.169.254/latest/meta-data/">
          <img src="http://[::1]/c.gif">
          <img src="http://mixed.test/d.gif">
          <img src="http://site.test:8080/e.gif">
          <img src="http://site.test/jump">
          <iframe src="http://frame.test/f"></iframe></body></html>"""
        self.pages = {
            ("site.test", "/"): (200, HTML + [("Set-Cookie", "a=1; Path=/"),
                                              ("Set-Cookie", "b=2; Path=/")], page),
            ("site.test", "/jump"): (302, [("Location", "http://10.1.1.1/x")], b""),
            ("frame.test", "/f"): (200, HTML, b"<img src='http://192.168.0.1/router.gif'>"),
        }
        capture = self.capture("http://site.test/", browser.fetch_once)

        for ip, _host, port, _path in self.opened:
            self.assertTrue(netguard.is_public_ip(ip), ip)
            self.assertIn(port, (80, 443))
        reasons = {r.url: r.reason for r in capture.requests if r.outcome == "aborted"}
        self.assertEqual(reasons["http://internal.test/a.gif"], browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://127.0.0.1/b.gif"], browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://169.254.169.254/latest/meta-data/"],
                         browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://[::1]/c.gif"], browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://mixed.test/d.gif"], browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://site.test:8080/e.gif"], browser.REASON_PORT)
        self.assertEqual(reasons["http://10.1.1.1/x"], browser.REASON_NOT_PUBLIC)
        self.assertEqual(reasons["http://192.168.0.1/router.gif"], browser.REASON_NOT_PUBLIC)
        frame_req = [r for r in capture.requests if r.host == "192.168.0.1"][0]
        self.assertEqual(frame_req.frame, "sub")
        # Both Set-Cookie lines reach the browser (netguard keeps duplicates).
        self.assertEqual({c.name for c in capture.cookies}, {"a", "b"})

    def test_internal_start_page_is_refused(self):
        capture = self.capture("http://internal.test/", browser.fetch_once)
        self.assertEqual(capture.final_url, "")
        self.assertIn(browser.REASON_NOT_PUBLIC, capture.errors[0])
        self.assertEqual(self.opened, [])


class _LabHandler(BaseHTTPRequestHandler):
    PAGE = b"""<html><head>
      <script src="https://www.googletagmanager.com/gtag/js?id=G-LAB"></script>
      <script src="https://connect.facebook.net/en_US/fbevents.js"></script></head>
      <body><img src="/own.gif">
      <script>document.cookie = "_fbp=fb.1.LABVALUE; max-age=86400; path=/";</script>
      </body></html>"""

    def do_GET(self):
        if self.path == "/":
            body, ctype = self.PAGE, "text/html"
        elif self.path == "/own.gif":
            body, ctype = PIXEL, "image/gif"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "lab_session=LABSESSION; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class LocalServerLabTests(BrowserTestCase):
    """End to end with a real HTTP server on 127.0.0.1:80 and real safe_get."""

    def setUp(self):
        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 80), _LabHandler)
        except OSError as exc:
            self.skipTest(f"cannot bind 127.0.0.1:80 here ({exc})")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        resolve = mock.patch.object(netguard, "resolve_host", side_effect=self.resolve)
        resolve.start()
        self.addCleanup(resolve.stop)
        real_open = netguard._open
        self.contacted = []

        def recording_open(scheme, ip, host, port, path, **kwargs):
            self.contacted.append(host)
            return real_open(scheme, ip, host, port, path, **kwargs)

        opener = mock.patch.object(netguard, "_open", side_effect=recording_open)
        opener.start()
        self.addCleanup(opener.stop)

    @staticmethod
    def resolve(host):
        if host == "privacy-lab":
            return ["127.0.0.1"]
        raise AssertionError(f"lab scan tried to resolve {host}")

    def test_scanner_in_lab_mode_only_contacts_the_lab_host(self):
        from apps.scans.models import Target
        from scanners.privacy_trackers import PrivacyTrackersScanner

        target = Target(kind=Target.Kind.URL, value="http://privacy-lab/")
        result = PrivacyTrackersScanner().run(target)
        self.assertEqual(set(self.contacted), {"privacy-lab"})
        self.assertTrue(result.metadata["lab_mode"])
        codes = {f.code for f in result.findings}
        self.assertIn("privacy-trackers.advertising-before-consent", codes)  # Meta Pixel
        self.assertIn("privacy-trackers.tag-manager-loaded", codes)  # gtag.js
        dump = json.dumps({"f": [f.evidence for f in result.findings], "m": result.metadata})
        self.assertNotIn("LABVALUE", dump)
        self.assertNotIn("LABSESSION", dump)
        skipped = {item["check"] for item in result.checks_skipped}
        self.assertIn("requests-not-sent", skipped)
