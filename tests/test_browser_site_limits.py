"""W-05: per-site request limits of the browser layer.

These drive ``scanners.browser._Session.fetch`` directly with a fake fetcher,
so they need no Chromium and no network and run in every container. The
end-to-end check through a real browser is in ``tests/test_browser.py``.
"""

import asyncio
import threading
import time
from collections import defaultdict
from unittest import mock

from django.test import SimpleTestCase

from scanners import browser
from scanners.browser import FetchedResource, PageCapture, _Session
from scanners.privacy_trackers import analyse
from scanners.tracker_data import load_tracker_data

PIXEL = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"


class RecordingFetcher:
    """Answers every URL with a pixel; records start times and concurrency per host."""

    def __init__(self, delay=0.0, redirects=None):
        self.delay = delay
        self.redirects = redirects or {}
        self.lock = threading.Lock()
        self.calls = []
        self.starts = defaultdict(list)
        self.active = defaultdict(int)
        self.peak = defaultdict(int)

    def __call__(self, url, timeout):
        host = browser.url_host(url)
        with self.lock:
            self.calls.append(url)
            self.starts[host].append(time.monotonic())
            self.active[host] += 1
            self.peak[host] = max(self.peak[host], self.active[host])
        try:
            if self.delay:
                time.sleep(self.delay)
            if url in self.redirects:
                return FetchedResource(302, [("Location", self.redirects[url])])
            return FetchedResource(200, [("Content-Type", "image/gif")], PIXEL)
        finally:
            with self.lock:
                self.active[host] -= 1


def run_fetches(urls, fetcher, *, seconds=30.0, max_requests=1000):
    capture = PageCapture(requested_url="http://site.test/")

    async def go():
        session = _Session(capture, fetcher=fetcher, deadline=time.monotonic() + seconds,
                           max_requests=max_requests, allowed_hosts=None)
        await asyncio.gather(*(session.fetch(u, "GET", "image", "main") for u in urls))

    asyncio.run(go())
    return capture


class PerSiteCountTests(SimpleTestCase):
    def test_one_host_gets_at_most_the_limit(self):
        fetcher = RecordingFetcher()
        urls = [f"http://img.test/{i}.gif" for i in range(8)] + ["http://cdn.test/a.gif"]
        with mock.patch.object(browser, "MAX_REQUESTS_PER_HOST", 5), \
                mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 0):
            capture = run_fetches(urls, fetcher)
        self.assertEqual(len(fetcher.starts["img.test"]), 5)
        self.assertEqual(len(fetcher.starts["cdn.test"]), 1)  # other sites are not affected
        limited = [r for r in capture.requests if r.reason == browser.REASON_HOST_LIMIT]
        self.assertEqual(len(limited), 3)
        self.assertTrue(all(r.host == "img.test" and r.outcome == "aborted" for r in limited))
        self.assertIn(browser.LIMIT_HOST_REQUESTS, capture.limits_hit)
        self.assertNotIn(browser.LIMIT_REQUESTS, capture.limits_hit)

    def test_redirect_hops_count(self):
        redirects = {f"http://img.test/{i}": f"http://img.test/{i}/final" for i in range(3)}
        fetcher = RecordingFetcher(redirects=redirects)
        with mock.patch.object(browser, "MAX_REQUESTS_PER_HOST", 4), \
                mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 0):
            capture = run_fetches(list(redirects), fetcher)
        self.assertEqual(len(fetcher.calls), 4)
        self.assertIn(browser.LIMIT_HOST_REQUESTS, capture.limits_hit)

    def test_defaults_are_sane(self):
        self.assertLess(browser.MAX_REQUESTS_PER_HOST, browser.MAX_REQUESTS)
        self.assertLessEqual(browser.MAX_CONCURRENT_PER_HOST, browser.MAX_CONCURRENT_FETCHES)
        self.assertGreater(browser.MIN_INTERVAL_PER_HOST, 0)


class PerSiteConcurrencyAndPaceTests(SimpleTestCase):
    def test_concurrency_per_host(self):
        fetcher = RecordingFetcher(delay=0.15)
        urls = ([f"http://slow.test/{i}" for i in range(6)]
                + [f"http://other.test/{i}" for i in range(2)])
        with mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 0):
            run_fetches(urls, fetcher)
        self.assertEqual(fetcher.peak["slow.test"], browser.MAX_CONCURRENT_PER_HOST)
        self.assertEqual(fetcher.peak["other.test"], 2)  # not blocked by slow.test

    def test_starts_to_one_host_are_paced(self):
        fetcher = RecordingFetcher()
        with mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 0.05):
            run_fetches([f"http://site.test/{i}" for i in range(6)], fetcher)
        starts = sorted(fetcher.starts["site.test"])
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        self.assertEqual(len(starts), 6)
        self.assertTrue(all(gap >= 0.04 for gap in gaps), gaps)

    def test_pace_never_waits_past_the_deadline(self):
        fetcher = RecordingFetcher()
        started = time.monotonic()
        with mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 5):
            capture = run_fetches([f"http://site.test/{i}" for i in range(4)], fetcher,
                                  seconds=1.0)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertIn(browser.LIMIT_TIME, capture.limits_hit)


class CoverageTests(SimpleTestCase):
    def test_trackers_report_the_per_site_limit(self):
        capture = run_capture_with_limit()
        outcome = analyse(capture, load_tracker_data(), site_host="site.test")
        skipped = {item["check"]: item["reason"] for item in outcome["checks_skipped"]}
        self.assertIn("all-requests:per-site", skipped)
        self.assertIn("img.test", skipped["all-requests:per-site"])
        # Not listed a second time under the generic "requests-not-sent".
        self.assertNotIn(browser.REASON_HOST_LIMIT, skipped.get("requests-not-sent", ""))


def run_capture_with_limit():
    fetcher = RecordingFetcher()
    with mock.patch.object(browser, "MAX_REQUESTS_PER_HOST", 2), \
            mock.patch.object(browser, "MIN_INTERVAL_PER_HOST", 0):
        capture = run_fetches([f"http://img.test/{i}.gif" for i in range(4)], fetcher)
    capture.final_url = "http://site.test/"
    capture.status_code = 200
    capture.network_idle = True
    return capture
