"""Size limits of the browser layer: the page itself may be larger than its resources.

Found on a real site: without compression (netguard never asks for it) its home
page was 3.4 MB of HTML, above the 3 MB per-resource limit, so the browser
checks stopped with "page not loaded: response larger than the size limit".
The top-level document now has MAX_DOCUMENT_BYTES; every other response keeps
MAX_RESOURCE_BYTES. No browser and no network: the session's fetch is driven
directly with fake fetchers.
"""

import asyncio
import time
from unittest import mock

from django.test import SimpleTestCase

from scanners import browser


def page(body=b"<p>hi</p>", truncated=False):
    return browser.FetchedResource(status=200, headers=[("content-type", "text/html")],
                                   body=body, truncated=truncated)


class SizedFetcher:
    """Records the limit of every request; answers truncated above ``size``."""

    def __init__(self, size=0):
        self.size = size
        self.calls = []

    def __call__(self, url, timeout, max_bytes=browser.MAX_RESOURCE_BYTES):
        self.calls.append((url, max_bytes))
        return page(b"x" * min(self.size, max_bytes), truncated=self.size > max_bytes)


def session(fetcher):
    return browser._Session(browser.PageCapture(requested_url="https://example.com/"),
                            fetcher=fetcher, deadline=time.monotonic() + 30,
                            max_requests=50, allowed_hosts=None)


class LimitTests(SimpleTestCase):
    def test_only_the_top_level_document_gets_the_larger_limit(self):
        self.assertGreater(browser.MAX_DOCUMENT_BYTES, browser.MAX_RESOURCE_BYTES)
        self.assertLess(browser.MAX_DOCUMENT_BYTES, browser.MAX_TOTAL_BYTES)
        self.assertEqual(browser.size_limit("document", "main"), browser.MAX_DOCUMENT_BYTES)
        for resource_type, frame in (("document", "sub"), ("script", "main"), ("image", "sub")):
            self.assertEqual(browser.size_limit(resource_type, frame), browser.MAX_RESOURCE_BYTES)

    def test_which_fetchers_get_the_limit(self):
        self.assertTrue(browser._takes_max_bytes(browser.fetch_once))
        self.assertTrue(browser._takes_max_bytes(SizedFetcher()))
        self.assertFalse(browser._takes_max_bytes(lambda url, timeout: page()))

    def test_a_large_page_loads_and_its_resources_keep_the_small_limit(self):
        fetcher = SizedFetcher(size=3_500_000)  # the real case: 3.4 MB of HTML
        s = session(fetcher)

        async def both():
            return (await s.fetch("https://example.com/", "GET", "document", "main"),
                    await s.fetch("https://example.com/app.js", "GET", "script", "main"))

        (document, _), (script, _) = asyncio.run(both())
        self.assertIsNotNone(document)
        self.assertEqual(len(document.body), 3_500_000)
        self.assertIsNone(script)
        self.assertEqual(s.capture.requests[-1].reason, browser.REASON_TOO_LARGE)
        self.assertEqual([limit for _, limit in fetcher.calls],
                         [browser.MAX_DOCUMENT_BYTES, browser.MAX_RESOURCE_BYTES])

    def test_a_page_above_the_document_limit_is_still_refused(self):
        s = session(SizedFetcher(size=browser.MAX_DOCUMENT_BYTES + 1))
        resource, _ = asyncio.run(s.fetch("https://example.com/", "GET", "document", "main"))
        self.assertIsNone(resource)
        self.assertEqual(s.capture.requests[-1].reason, browser.REASON_TOO_LARGE)

    def test_fetchers_without_max_bytes_are_called_as_before(self):
        calls = []

        def plain(url, timeout):
            calls.append(url)
            return page()

        resource, _ = asyncio.run(session(plain).fetch("https://example.com/", "GET",
                                                        "document", "main"))
        self.assertIsNotNone(resource)
        self.assertEqual(calls, ["https://example.com/"])

    def test_default_fetcher_passes_the_limit_to_netguard(self):
        response = mock.Mock(status_code=200, header_items=[("content-type", "text/html")],
                             content=b"", truncated=False)
        with mock.patch("scanners.netguard.safe_get", return_value=response) as safe_get:
            browser.fetch_once("https://example.com/", 5.0, max_bytes=browser.MAX_DOCUMENT_BYTES)
            browser.fetch_once("https://example.com/a.js", 5.0)
        self.assertEqual([c.kwargs["max_bytes"] for c in safe_get.call_args_list],
                         [browser.MAX_DOCUMENT_BYTES, browser.MAX_RESOURCE_BYTES])
