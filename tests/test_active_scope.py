"""S2-01 abuse tests: an active scan is bound to its verified target host.

The policy gate verifies ownership of the target's exact hostname only. Inside
an active scanner's ``run()`` every HTTP request (not just redirects) and every
raw-socket address lookup must stay on that host. No network: DNS and HTTP are
mocked.
"""

from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, override_settings

from apps.scans.models import Target
from scanners import netguard
from scanners.base import BaseScanner, ScannerRunError, ScanResult, scan_target_host

DNS = {
    "example.com": ["93.184.216.34"],
    "evil.example.net": ["1.1.1.1"],
    "shop.example.com": ["93.184.216.35"],
}


class _Net:
    def __init__(self):
        self.resolved = []
        self.requests = []

    def resolve(self, host):
        self.resolved.append(host)
        return list(DNS[host])

    def open(self, scheme, ip, host, port, path, **kwargs):
        self.requests.append((host, ip, path))
        raw = MagicMock()
        raw.status = 200
        raw.headers.items.return_value = []
        raw.read.side_effect = [b""]
        return MagicMock(), raw


def _patched(net):
    return (patch("scanners.netguard.resolve_host", side_effect=net.resolve),
            patch("scanners.netguard._open", side_effect=net.open))


class ActiveHttpScanner(BaseScanner):
    """Active scanner that requests whatever URL the test hands it."""

    slug = "test-scope-http"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None, url=None, direct=False):
        if direct:
            resp = netguard.safe_get(url, max_bytes=0)
        else:
            resp = self.fetch(url, max_bytes=0)
        return ScanResult(metadata={"url": resp.url, "ip": resp.ip})


class ActiveSocketScanner(BaseScanner):
    """Active scanner that opens raw sockets the way CLAUDE.md prescribes."""

    slug = "test-scope-socket"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None, host=None, addresses=None):
        if addresses is None:
            addresses = netguard.public_addresses(host)
        return ScanResult(metadata={"order": netguard.connect_order(addresses)})


class PassiveAnyHostScanner(BaseScanner):
    slug = "test-scope-passive"
    target_kinds = ("domain", "url")

    def validate(self, target):
        return None

    def run(self, target, *, scan=None, url=None, host=None):
        meta = {}
        if url:
            meta["url"] = self.fetch(url, max_bytes=0).url
        if host:
            meta["order"] = netguard.connect_order(netguard.public_addresses(host))
        return ScanResult(metadata=meta)


def _url_target(value="https://example.com/"):
    return Target(kind=Target.Kind.URL, value=value)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ActiveHttpScopeTests(SimpleTestCase):
    def _run(self, scanner, target, **kwargs):
        net = _Net()
        p_resolve, p_open = _patched(net)
        with p_resolve, p_open:
            try:
                return net, scanner.run(target, **kwargs)
            except ScannerRunError as exc:
                return net, exc

    def test_request_to_other_host_is_refused_before_dns(self):
        for direct in (False, True):
            with self.subTest(direct=direct):
                net, result = self._run(ActiveHttpScanner(), _url_target(),
                                        url="https://evil.example.net/", direct=direct)
                self.assertIsInstance(result, ScannerRunError)
                self.assertIn("evil.example.net", str(result))
                self.assertEqual(net.resolved, [])
                self.assertEqual(net.requests, [])

    def test_request_to_subdomain_is_refused(self):
        net, result = self._run(ActiveHttpScanner(), _url_target(),
                                url="https://shop.example.com/")
        self.assertIsInstance(result, ScannerRunError)
        self.assertEqual(net.resolved, [])
        self.assertEqual(net.requests, [])

    def test_request_to_parent_domain_of_a_subdomain_target_is_refused(self):
        net, result = self._run(ActiveHttpScanner(), _url_target("https://shop.example.com/"),
                                url="https://example.com/")
        self.assertIsInstance(result, ScannerRunError)
        self.assertEqual(net.requests, [])

    def test_request_to_the_target_itself_works(self):
        targets = [
            _url_target(),
            _url_target("https://EXAMPLE.com.:443/"),
            Target(kind=Target.Kind.DOMAIN, value="example.com"),
        ]
        for target in targets:
            for url in ("https://example.com/", "http://example.com/robots.txt",
                        "https://Example.COM./.well-known/security.txt"):
                with self.subTest(target=target.value, url=url):
                    net, result = self._run(ActiveHttpScanner(), target, url=url)
                    self.assertIsInstance(result, ScanResult)
                    self.assertEqual(net.resolved, ["example.com"])
                    self.assertEqual(net.requests[0][0], "example.com")

    def test_target_without_hostname_refuses_all_network_access(self):
        target = Target(kind=Target.Kind.IP, value="93.184.216.34")
        self.assertEqual(scan_target_host(target), "")
        net, result = self._run(ActiveHttpScanner(), target, url="https://93.184.216.34/")
        self.assertIsInstance(result, ScannerRunError)
        self.assertEqual(net.requests, [])

    def test_scope_closes_when_run_ends(self):
        self._run(ActiveHttpScanner(), _url_target(), url="https://example.com/")
        self.assertFalse(netguard.in_active_scan_scope())
        _net, result = self._run(ActiveHttpScanner(), _url_target(), url="https://evil.example.net/")
        self.assertIsInstance(result, ScannerRunError)
        self.assertFalse(netguard.in_active_scan_scope())
        self.assertIsNone(netguard.active_scan_host())
        # Outside any scan the same request goes through.
        net = _Net()
        p_resolve, p_open = _patched(net)
        with p_resolve, p_open:
            resp = netguard.safe_get("https://evil.example.net/", max_bytes=0)
        self.assertEqual(resp.url, "https://evil.example.net/")

    def test_scope_exposes_the_target_host_during_run(self):
        class Probe(BaseScanner):
            slug = "test-scope-probe"
            is_active = True

            def validate(self, target):
                return None

            def run(self, target, *, scan=None):
                return netguard.active_scan_host()

        self.assertEqual(Probe().run(_url_target("https://Shop.Example.com./x")),
                         "shop.example.com")


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ActiveSocketScopeTests(SimpleTestCase):
    def _run(self, **kwargs):
        net = _Net()
        with patch("scanners.netguard.resolve_host", side_effect=net.resolve):
            try:
                return net, ActiveSocketScanner().run(_url_target(), **kwargs)
            except ScannerRunError as exc:
                return net, exc

    def test_public_addresses_for_other_host_is_refused_before_dns(self):
        for host in ("evil.example.net", "shop.example.com", "1.1.1.1"):
            with self.subTest(host=host):
                net, result = self._run(host=host)
                self.assertIsInstance(result, ScannerRunError)
                self.assertEqual(net.resolved, [])

    def test_connect_order_with_unresolved_addresses_is_refused(self):
        _net, result = self._run(addresses=["1.1.1.1"])
        self.assertIsInstance(result, ScannerRunError)

    def test_target_host_addresses_are_accepted(self):
        net, result = self._run(host="example.com")
        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.metadata["order"], ["93.184.216.34"])
        self.assertEqual(net.resolved, ["example.com"])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class PassiveScannersUnaffectedTests(SimpleTestCase):
    def test_passive_scanner_may_contact_other_hosts(self):
        net = _Net()
        p_resolve, p_open = _patched(net)
        with p_resolve, p_open:
            result = PassiveAnyHostScanner().run(
                _url_target(), url="https://evil.example.net/", host="shop.example.com")
        self.assertEqual(result.metadata["url"], "https://evil.example.net/")
        self.assertEqual(result.metadata["order"], ["93.184.216.35"])
        self.assertFalse(netguard.in_active_scan_scope())

    def test_connect_order_outside_scope_is_unchanged(self):
        self.assertEqual(netguard.connect_order(["2001:db8::1", "1.1.1.1"]),
                         ["1.1.1.1", "2001:db8::1"])
