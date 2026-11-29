"""Consent clicks in a real browser (S4-02): click rules, limits, lab scenarios.

Same set-up as ``tests/test_browser.py``: Chromium with its sandbox (worker
container only; skipped elsewhere with the reason), no internet. Pages are
served by a fake fetcher or by a real local HTTP server on 127.0.0.1:80 that
serves ``lab/privacy-lab/site`` like the privacy-lab nginx does, with
``netguard`` doing the real checks (DNS replaced).

    docker compose exec -T worker python manage.py test tests.test_consent_browser
"""

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, override_settings

from scanners import browser, netguard
from scanners.consent_data import load_consent_data
from tests.test_browser import HTML, BrowserTestCase, FakeSite

RULES = None


def rules():
    global RULES
    if RULES is None:
        RULES = load_consent_data().browser_rules()
    return RULES


BANNER_STYLE = "position: fixed; bottom: 0; left: 0; right: 0; background: #eee; padding: 10px;"


def page(body: str) -> bytes:
    return f"<!doctype html><html><head><meta charset='utf-8'></head><body>{body}</body></html>".encode()


def ping(name: str) -> str:
    return f"new Image().src='http://site.test/clicked/{name}'"


class ConsentBrowserTestCase(BrowserTestCase):
    def runs(self, site, strategies=browser.STRATEGIES, **kwargs):
        kwargs.setdefault("settle_seconds", 1.0)
        kwargs.setdefault("total_seconds", 60)
        kwargs.setdefault("run_seconds", 20)
        return browser.capture_consent_runs("http://site.test/", rules(), fetcher=site,
                                            strategies=strategies, **kwargs)

    @staticmethod
    def clicked(site):
        return sorted(u.rsplit("/", 1)[-1] for u in site.calls if "/clicked/" in u)


class ClickRuleTests(ConsentBrowserTestCase):
    def test_only_consent_buttons_inside_the_banner_are_clicked(self):
        body = f"""
          <div class="product"><h2>Reject</h2>
            <button type="button" onclick="{ping('decoy-reject')}">Reject all</button>
            <button type="button" onclick="{ping('decoy-accept')}">Accept all</button></div>
          <div id="b" role="dialog" style="{BANNER_STYLE}">
            <p>We use cookies.</p>
            <a href="http://site.test/clicked/link">Reject all</a>
            <form action="http://site.test/clicked/form" method="get">
              <button>Reject all</button><input type="submit" value="Decline"></form>
            <div role="button"><a href="http://site.test/clicked/inner-link">Only necessary</a></div>
            <button type="button" disabled onclick="{ping('disabled')}">Deny all</button>
            <button type="button" style="display:none" onclick="{ping('hidden')}">Refuse all</button>
            <button type="button" onclick="{ping('accept')}">Accept all</button>
          </div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        first, reject, accept = self.runs(site)
        self.assertEqual(first.consent.first_layer.buttons, [{"role": "accept", "label": "accept all"}])
        self.assertEqual(first.consent.first_layer.detected_by, "heuristic")
        self.assertEqual(reject.consent.stopped, browser.STOP_NO_BUTTON)
        self.assertEqual(reject.consent.clicks, [])
        self.assertEqual([c["role"] for c in accept.consent.clicks], ["accept"])
        # Only the banner's Accept was ever clicked: no link, form, decoy,
        # disabled or hidden button.
        self.assertEqual(self.clicked(site), ["accept"])

    def test_container_without_cookie_words_is_not_a_banner(self):
        body = f"""<div role="dialog" style="{BANNER_STYLE}"><p>Join our newsletter!</p>
            <button type="button" onclick="{ping('newsletter')}">Accept</button>
            <button type="button" onclick="{ping('newsletter-no')}">No thanks</button></div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        [first] = self.runs(site, strategies=["none"])
        self.assertFalse(first.consent.first_layer.found)
        self.assertEqual(self.clicked(site), [])

    def test_cmp_catalogue_selectors_work_without_english_labels(self):
        body = f"""<div id="onetrust-banner-sdk"><p>Nous utilisons des traceurs.</p>
            <button id="onetrust-reject-all-handler" onclick="{ping('ot-reject')}">Tout refuser</button>
            <button id="onetrust-accept-btn-handler" onclick="{ping('ot-accept')}">Tout accepter</button>
          </div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        first, reject, accept = self.runs(site)
        self.assertEqual((first.consent.first_layer.cmp, first.consent.first_layer.detected_by),
                         ("OneTrust", "cmp-catalogue"))
        self.assertEqual({b["role"] for b in first.consent.first_layer.buttons}, {"reject", "accept"})
        self.assertEqual(reject.consent.clicks[0]["role"], "reject")
        self.assertTrue(reject.consent.decided)
        self.assertEqual(self.clicked(site), ["ot-accept", "ot-reject"])

    def test_at_most_two_clicks(self):
        body = f"""
          <div id="l1" role="dialog" style="{BANNER_STYLE}"><p>Cookies</p>
            <button type="button" onclick="{ping('accept')}">Accept all</button>
            <button type="button" onclick="document.getElementById('l1').style.display='none';
              document.getElementById('l2').style.display='block'">Manage settings</button></div>
          <div id="l2" role="dialog" style="{BANNER_STYLE} display:none"><p>Cookie settings</p>
            <button type="button" onclick="{ping('save')}; document.getElementById('l2').style.display='none';
              document.getElementById('l3').style.display='block'">Save choices</button></div>
          <div id="l3" role="dialog" style="{BANNER_STYLE} display:none"><p>Cookie settings</p>
            <button type="button" onclick="{ping('third')}">Reject all</button></div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        [reject] = self.runs(site, strategies=["reject"], skip_without_banner=False)
        self.assertEqual([(c["role"], c["layer"]) for c in reject.consent.clicks],
                         [("settings", "1"), ("save", "2")])
        self.assertTrue(reject.consent.decided)
        self.assertEqual(reject.consent.decision_phase, 2)
        self.assertEqual(self.clicked(site), ["save"])  # the third layer is never clicked
        self.assertLessEqual(browser.MAX_CLICKS, 2)

    def test_navigation_after_click_stops_the_run(self):
        body = f"""<div role="dialog" style="{BANNER_STYLE}"><p>We use cookies.</p>
            <button type="button" onclick="location.href='http://site.test/clicked/other-page'">Reject all</button>
            <button type="button" onclick="window.open('http://popup.test/'); {ping('accept')}">Accept all</button>
          </div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        first, reject, accept = self.runs(site)
        self.assertEqual(reject.consent.stopped, browser.STOP_NAVIGATION)
        self.assertIsNone(reject.consent.decision_phase)
        navigation = [r for r in reject.requests if r.reason == browser.REASON_NAVIGATION]
        self.assertEqual(len(navigation), 1)
        self.assertEqual(navigation[0].outcome, "aborted")
        # The other page and the popup are never fetched.
        self.assertNotIn("other-page", self.clicked(site))
        self.assertNotIn("popup.test", site.hosts())
        self.assertTrue(accept.consent.decided)

    def test_runs_use_separate_contexts(self):
        body = f"""<div role="dialog" style="{BANNER_STYLE}"><p>We use cookies.</p>
            <button type="button">Reject all</button><button type="button">Accept all</button></div>
          <script>
            if (document.cookie.indexOf('mw_seen=') >= 0 || localStorage.getItem('mw_seen')) {{
              {ping('carried-over')};
            }}
            document.cookie = 'mw_seen=1; path=/; max-age=9999';
            localStorage.setItem('mw_seen', '1');
          </script>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        captures = self.runs(site)
        self.assertEqual(len(captures), 3)
        self.assertEqual(site.calls.count("http://site.test/"), 3)
        self.assertNotIn("carried-over", self.clicked(site))
        for capture in captures:
            self.assertEqual([c.name for c in capture.cookies], ["mw_seen"])

    def test_no_banner_skips_the_click_runs(self):
        site = FakeSite({"http://site.test/": (200, HTML, page("<p>No banner here.</p>"))})
        first, reject, accept = self.runs(site)
        self.assertFalse(first.consent.first_layer.found)
        for capture in (reject, accept):
            self.assertEqual(capture.consent.stopped, browser.STOP_NO_BANNER)
            self.assertEqual(capture.requests, [])
        self.assertEqual(site.calls.count("http://site.test/"), 1)

    def test_total_time_budget_is_shared(self):
        body = f"""<div role="dialog" style="{BANNER_STYLE}"><p>We use cookies.</p>
            <button type="button">Reject all</button><button type="button">Accept all</button></div>
            <img src="http://slow.test/a.gif">"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))},
                        delay={"http://slow.test/a.gif": 4.0})
        started = time.monotonic()
        captures = self.runs(site, total_seconds=8, run_seconds=5, settle_seconds=1)
        self.assertLess(time.monotonic() - started, 8 + browser.LAUNCH_TIMEOUT_SECONDS + 15)
        stopped = [c.consent.stopped for c in captures]
        self.assertIn(browser.STOP_TIME, stopped)

    def test_values_never_reach_the_capture(self):
        body = f"""<div role="dialog" style="{BANNER_STYLE}"><p>We use cookies.</p>
            <button type="button" onclick="document.cookie='_fbp=SECRETCOOKIEVALUE; path=/'">Reject all</button>
            <button type="button">Accept all</button></div>"""
        site = FakeSite({"http://site.test/": (200, HTML, page(body))})
        captures = self.runs(site)
        dump = json.dumps([c.to_dict() for c in captures])
        self.assertNotIn("SECRETCOOKIEVALUE", dump)
        self.assertIn("_fbp", dump)


# ---------------------------------------------------------------------------
# Lab scenarios against a real local server (privacy-lab files)
# ---------------------------------------------------------------------------

SITE_DIR = Path(settings.BASE_DIR) / "lab" / "privacy-lab" / "site"
CONF = Path(settings.BASE_DIR) / "lab" / "privacy-lab" / "default.conf"


def _session_cookie_headers():
    """The Set-Cookie headers nginx adds for /session-cookie/ (read from default.conf)."""
    block = re.search(r"location /session-cookie/ \{(.*?)\}", CONF.read_text(), re.S).group(1)
    return re.findall(r'add_header Set-Cookie "([^"]+)"', block)


class _SiteHandler(BaseHTTPRequestHandler):
    TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript"}

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        target = (SITE_DIR / path.lstrip("/")).resolve()
        if path.endswith("/"):
            target = target / "index.html"
        if SITE_DIR.resolve() not in target.parents or not target.is_file():
            self.send_response(404)
            self.end_headers()
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", self.TYPES.get(target.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        if path.startswith("/session-cookie/"):
            for value in _session_cookie_headers():
                self.send_header("Set-Cookie", value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _LabServer:
    """Real HTTP server on 127.0.0.1:80 serving the privacy-lab files; DNS replaced."""

    EXPECTED = {
        "good": set(),
        "no-reject": {"privacy-consent.no-reject-first-layer"},
        "ignores-reject": {"privacy-consent.trackers-after-reject",
                           "privacy-consent.analytics-after-reject",
                           "privacy-consent.session-replay-in-use"},
        "no-banner": {"privacy-consent.trackers-without-banner"},
        "navigates": {"privacy-consent.consent-check-incomplete"},
        "session-cookie": set(),
    }

    def setUp(self):
        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 80), _SiteHandler)
        except OSError as exc:
            self.skipTest(f"cannot bind 127.0.0.1:80 here ({exc})")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.contacted = []
        resolve = mock.patch.object(netguard, "resolve_host", side_effect=self.resolve)
        resolve.start()
        self.addCleanup(resolve.stop)
        real_open = netguard._open

        def recording_open(scheme, ip, host, port, path, **kwargs):
            self.contacted.append((host, path))
            return real_open(scheme, ip, host, port, path, **kwargs)

        opener = mock.patch.object(netguard, "_open", side_effect=recording_open)
        opener.start()
        self.addCleanup(opener.stop)

    @staticmethod
    def resolve(host):
        if host == "privacy-lab":
            return ["127.0.0.1"]
        raise AssertionError(f"lab scan tried to resolve {host}")

    def scan(self, scanner_cls, path):
        from apps.scans.models import Target

        return scanner_cls().run(Target(kind=Target.Kind.URL, value=f"http://privacy-lab/{path}/"))


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class LabScenarioTests(_LabServer, BrowserTestCase):
    """Every privacy-lab scenario gives the expected codes; only the lab host is contacted."""

    def test_privacy_consent_scenarios(self):
        from scanners.privacy_consent import PrivacyConsentScanner

        for path, expected in self.EXPECTED.items():
            with self.subTest(path=path):
                result = self.scan(PrivacyConsentScanner, path)
                self.assertEqual({f.code for f in result.findings}, expected, path)
                self.assertTrue(result.metadata["lab_mode"])
        self.assertEqual({host for host, _ in self.contacted}, {"privacy-lab"})
        paths = {p for _, p in self.contacted}
        self.assertNotIn("/navigates/rejected.html", paths)   # navigation never loaded
        self.assertNotIn("/good/policy.html", paths)          # links never followed

    def test_ignores_reject_details(self):
        from scanners.privacy_consent import PrivacyConsentScanner

        result = self.scan(PrivacyConsentScanner, "ignores-reject")
        [high] = [f for f in result.findings if f.code == "privacy-consent.trackers-after-reject"]
        self.assertEqual({v["vendor"] for v in high.evidence["trackers"]}, {"Meta Pixel", "Hotjar"})
        self.assertEqual(high.evidence["clicks"], [{"role": "reject", "label": "reject all", "layer": "1"}])
        self.assertIn("_fbp", high.evidence["cookie_names_after_reject"])
        dump = json.dumps([f.evidence for f in result.findings] + [result.metadata])
        self.assertNotIn("fb.1.0000000000000", dump)  # cookie value from consent-lab.js

    def test_no_reject_second_layer(self):
        from scanners.privacy_consent import PrivacyConsentScanner

        result = self.scan(PrivacyConsentScanner, "no-reject")
        [finding] = result.findings
        self.assertEqual(finding.evidence["reject_in_settings"],
                         "no: the settings offer only to save choices")
        clicks = result.metadata["runs"]["after_reject"]["clicks"]
        self.assertEqual([c["role"] for c in clicks], ["settings", "save"])



@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class CookieFlagsLabTests(_LabServer, SimpleTestCase):
    """No browser needed: runs in the web container too."""

    def test_cookie_flags_session_cookie_scenario(self):
        from scanners.cookie_flags import CookieFlagsScanner

        result = self.scan(CookieFlagsScanner, "session-cookie")
        self.assertEqual({f.code for f in result.findings}, {
            "cookie-flags.session-cookie-without-httponly",
            "cookie-flags.samesite-none-without-secure",
            "cookie-flags.missing-samesite"})
        self.assertFalse(result.metadata["https"])
        dump = json.dumps([[f.description, f.evidence] for f in result.findings] + [result.metadata])
        for value in ("labsessionvalue", "labwidgetvalue", "labokvalue"):
            self.assertNotIn(value, dump)
