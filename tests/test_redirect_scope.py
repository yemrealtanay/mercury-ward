"""S2-01 abuse tests: active scanners never follow redirects to another host.

The policy gate verifies only the target's exact hostname, so a verified site
that redirects elsewhere must not lead an active scanner to probe an
unverified host. No network: DNS (``resolve_host``) and HTTP (``_open``) are
mocked.
"""

from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, override_settings

from scanners import netguard
from scanners.base import BaseScanner, ScannerRunError, ScannerValidationError, ScanResult

DNS = {
    "example.com": ["93.184.216.34"],
    "evil.example.net": ["1.1.1.1"],
    "shop.example.com": ["93.184.216.35"],
}


def _raw(status, headers=None, body=b""):
    raw = MagicMock()
    raw.status = status
    raw.headers.items.return_value = list((headers or {}).items())
    raw.read.side_effect = [body, b""] if body else [b""]
    return raw


class _Net:
    """Fake DNS + HTTP. ``routes`` maps (scheme, host, path) -> raw response."""

    def __init__(self, routes, dns=None):
        self.routes = routes
        self.dns = dict(DNS if dns is None else dns)
        self.resolved = []
        self.requests = []

    def resolve(self, host):
        self.resolved.append(host)
        return list(self.dns[host])

    def open(self, scheme, ip, host, port, path, **kwargs):
        self.requests.append((scheme, host, path))
        return MagicMock(), self.routes[(scheme, host, path)]

    def patch(self):
        return (patch("scanners.netguard.resolve_host", side_effect=self.resolve),
                patch("scanners.netguard._open", side_effect=self.open))


class ActiveFetchScanner(BaseScanner):
    """Active scanner that uses the BaseScanner.fetch helper."""

    slug = "test-active-fetch"
    target_kinds = ("url",)
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None, **fetch_kwargs):
        resp = self.fetch(target, max_bytes=0, **fetch_kwargs)
        return ScanResult(metadata={"url": resp.url, "history": resp.history})


class ActiveRawScanner(BaseScanner):
    """Active scanner that (wrongly) calls netguard.safe_get directly."""

    slug = "test-active-raw"
    target_kinds = ("url",)
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None, **safe_get_kwargs):
        resp = netguard.safe_get(target, max_bytes=0, **safe_get_kwargs)
        return ScanResult(metadata={"url": resp.url})


class PassiveScanner(BaseScanner):
    slug = "test-passive-redirects"
    target_kinds = ("url",)

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        resp = self.fetch(target, max_bytes=0)
        direct = netguard.safe_get(target, max_bytes=0)
        return ScanResult(metadata={"url": resp.url, "direct_url": direct.url})


def _run(net, scanner, url, **kwargs):
    p_resolve, p_open = net.patch()
    with p_resolve, p_open:
        return scanner.run(url, **kwargs)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class CrossHostRedirectTests(SimpleTestCase):
    def _evil_redirect(self):
        return _Net({
            ("https", "example.com", "/"): _raw(302, {"Location": "https://evil.example.net/admin"}),
            ("https", "evil.example.net", "/admin"): _raw(200),
        })

    def test_active_fetch_does_not_follow_redirect_to_other_host(self):
        net = self._evil_redirect()
        with self.assertRaises(ScannerRunError) as ctx:
            _run(net, ActiveFetchScanner(), "https://example.com/")
        self.assertIn("evil.example.net", str(ctx.exception))
        self.assertEqual(net.requests, [("https", "example.com", "/")])
        self.assertNotIn("evil.example.net", net.resolved)  # not even resolved

    def test_active_scanner_calling_safe_get_directly_is_also_restricted(self):
        net = self._evil_redirect()
        with self.assertRaises(ScannerRunError):
            _run(net, ActiveRawScanner(), "https://example.com/")
        self.assertEqual(net.requests, [("https", "example.com", "/")])

    def test_active_scanner_cannot_opt_out(self):
        for scanner in (ActiveFetchScanner(), ActiveRawScanner()):
            net = self._evil_redirect()
            with self.subTest(scanner=scanner.slug), self.assertRaises(ScannerRunError):
                _run(net, scanner, "https://example.com/", same_host_only=False)
            self.assertEqual(net.requests, [])  # refused before any request

    def test_subdomain_redirect_is_rejected(self):
        net = _Net({
            ("https", "example.com", "/"): _raw(301, {"Location": "https://shop.example.com/"}),
            ("https", "shop.example.com", "/"): _raw(200),
        })
        with self.assertRaises(ScannerRunError):
            _run(net, ActiveFetchScanner(), "https://example.com/")
        self.assertEqual(net.requests, [("https", "example.com", "/")])

    def test_redirect_to_other_host_later_in_the_chain_is_rejected(self):
        net = _Net({
            ("http", "example.com", "/"): _raw(301, {"Location": "https://example.com/"}),
            ("https", "example.com", "/"): _raw(302, {"Location": "//evil.example.net/"}),
        })
        with self.assertRaises(ScannerRunError):
            _run(net, ActiveFetchScanner(), "http://example.com/")
        self.assertEqual([r[1] for r in net.requests], ["example.com", "example.com"])

    def test_same_host_scheme_and_path_changes_are_followed(self):
        net = _Net({
            ("http", "example.com", "/"): _raw(301, {"Location": "https://example.com/"}),
            ("https", "example.com", "/"): _raw(302, {"Location": "/login?next=%2F"}),
            ("https", "example.com", "/login?next=%2F"): _raw(302, {"Location": "https://EXAMPLE.com./home"}),
            ("https", "example.com", "/home"): _raw(200),
        })
        result = _run(net, ActiveFetchScanner(), "http://example.com/")
        self.assertEqual(result.metadata["url"], "https://EXAMPLE.com./home")
        self.assertEqual(len(result.metadata["history"]), 3)

    def test_safe_get_same_host_only_flag_outside_a_scanner(self):
        net = self._evil_redirect()
        p_resolve, p_open = net.patch()
        with p_resolve, p_open, self.assertRaises(ScannerRunError):
            netguard.safe_get("https://example.com/", same_host_only=True)
        self.assertEqual(len(net.requests), 1)

    def test_passive_scanner_still_follows_redirect_to_other_host(self):
        net = self._evil_redirect()
        result = _run(net, PassiveScanner(), "https://example.com/")
        self.assertEqual(result.metadata["url"], "https://evil.example.net/admin")
        self.assertEqual(result.metadata["direct_url"], "https://evil.example.net/admin")

    def test_default_safe_get_still_follows_redirect_to_other_host(self):
        net = self._evil_redirect()
        p_resolve, p_open = net.patch()
        with p_resolve, p_open:
            resp = netguard.safe_get("https://example.com/")
        self.assertEqual(resp.url, "https://evil.example.net/admin")

    def test_scope_ends_when_an_active_run_ends(self):
        net = self._evil_redirect()
        with self.assertRaises(ScannerRunError):
            _run(net, ActiveFetchScanner(), "https://example.com/")
        self.assertFalse(netguard.in_active_scan_scope())
        result = _run(self._evil_redirect(), PassiveScanner(), "https://example.com/")
        self.assertEqual(result.metadata["url"], "https://evil.example.net/admin")

    def test_inherited_run_of_active_subclass_is_scoped(self):
        class Base(BaseScanner):
            slug = "test-inherit-base"

            def validate(self, target):
                return None

            def run(self, target, *, scan=None):
                return netguard.in_active_scan_scope()

        class Child(Base):
            slug = "test-inherit-child"
            is_active = True

        self.assertFalse(Base().run("x"))
        self.assertTrue(Child().run("x"))


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class InternalRedirectStillBlockedTests(SimpleTestCase):
    def test_passive_redirect_to_metadata_ip_is_blocked(self):
        net = _Net({("https", "example.com", "/"): _raw(302, {"Location": "http://169.254.169.254/"})})
        with self.assertRaises(ScannerValidationError):
            _run(net, PassiveScanner(), "https://example.com/")
        self.assertEqual(len(net.requests), 1)

    def test_passive_redirect_to_host_resolving_internal_is_blocked(self):
        net = _Net(
            {("https", "example.com", "/"): _raw(302, {"Location": "https://intra.example.net/"})},
            dns={**DNS, "intra.example.net": ["10.0.0.5"]},
        )
        with self.assertRaises(ScannerValidationError):
            _run(net, PassiveScanner(), "https://example.com/")
        self.assertEqual(len(net.requests), 1)

    def test_active_redirect_to_internal_address_is_blocked(self):
        net = _Net({("https", "example.com", "/"): _raw(302, {"Location": "http://127.0.0.1/"})})
        with self.assertRaises((ScannerRunError, ScannerValidationError)):
            _run(net, ActiveFetchScanner(), "https://example.com/")
        self.assertEqual(len(net.requests), 1)

    def test_active_same_host_hop_that_rebinds_to_internal_is_blocked(self):
        net = _Net({
            ("http", "example.com", "/"): _raw(301, {"Location": "https://example.com/"}),
        })
        answers = [["93.184.216.34"], ["10.0.0.5"]]
        net.resolve = lambda host: net.resolved.append(host) or answers.pop(0)
        with self.assertRaises(ScannerValidationError):
            _run(net, ActiveFetchScanner(), "http://example.com/")
        self.assertEqual(len(net.requests), 1)
