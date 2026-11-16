"""Tests for passive asset discovery (no internet)."""

import json
from unittest.mock import MagicMock, patch

from django.test import TestCase

from apps.scans.models import DiscoveredAsset, Scan, Target
from apps.scans.tasks import run_scan
from scanners.asset_discovery import (
    MAX_HOSTNAMES,
    AssetDiscoveryScanner,
    parse_ct_entries,
)
from scanners.base import ScannerRunError, ScannerValidationError
from scanners.registry import scanners


class ParseCtEntriesTests(TestCase):
    def test_wildcards_duplicates_and_other_domains(self):
        entries = [
            {"name_value": "*.example.com"},
            {"name_value": "www.example.com\napi.example.com"},
            {"name_value": "example.com"},
            {"name_value": "other.example.org"},
            {"name_value": "  WWW.EXAMPLE.COM  "},
            {"name_value": "*.sub.example.com"},
            {"name_value": "not a host"},
            {"name_value": ""},
        ]
        result = parse_ct_entries(entries, "example.com")
        self.assertEqual(
            result,
            [
                "api.example.com",
                "example.com",
                "sub.example.com",
                "www.example.com",
            ],
        )

    def test_multiline_name_value(self):
        entries = [{"name_value": "a.example.com\nb.example.com\n*.c.example.com"}]
        self.assertEqual(
            parse_ct_entries(entries, "example.com"),
            ["a.example.com", "b.example.com", "c.example.com"],
        )

    def test_empty_and_none(self):
        self.assertEqual(parse_ct_entries([], "example.com"), [])
        self.assertEqual(parse_ct_entries(None, "example.com"), [])
        self.assertEqual(parse_ct_entries([{"name_value": "x"}], ""), [])


class AssetDiscoveryScannerTests(TestCase):
    def setUp(self):
        self.scanner = AssetDiscoveryScanner()

    def test_registered(self):
        self.assertEqual(self.scanner.slug, "asset-discovery")
        self.assertFalse(self.scanner.is_active)
        self.assertIn("domain", self.scanner.target_kinds)

    @patch("scanners.netguard.resolve_host", return_value=["10.0.0.1"])
    def test_validate_rejects_private(self, _resolve):
        class T:
            value = "internal.local"

        with self.assertRaises(ScannerValidationError):
            self.scanner.validate(T())

    def test_cap_at_500(self):
        entries = [{"name_value": f"h{i}.example.com"} for i in range(MAX_HOSTNAMES + 10)]
        hostnames = parse_ct_entries(entries, "example.com")
        self.assertGreater(len(hostnames), MAX_HOSTNAMES)
        self.assertEqual(len(hostnames[:MAX_HOSTNAMES]), MAX_HOSTNAMES)

    def test_scanner_module_does_not_import_requests(self):
        import scanners.asset_discovery as mod

        source = open(mod.__file__).read()
        self.assertNotIn("requests.get", source)
        self.assertIn("safe_get", source)


class WorkerAssetPersistenceTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from scanners import asset_discovery  # noqa: F401

    def test_worker_saves_discovered_assets(self):
        target = Target.objects.create(kind="domain", value="example.com", name="Example")
        scan = Scan.objects.create(target=target, scanner="asset-discovery")

        fake_result = MagicMock()
        fake_result.findings = []
        fake_result.coverage = {"checks_run": ["certificate-transparency"], "checks_skipped": []}
        fake_result.checks_run = ["certificate-transparency"]
        fake_result.metadata = {"hostname_count": 1}
        fake_result.assets = [
            {
                "hostname": "www.example.com",
                "ip_addresses": ["93.184.216.34"],
                "is_public": True,
                "source": "crt.sh",
            }
        ]

        with patch("apps.scans.tasks.scanners.get") as get_cls:
            scanner = MagicMock()
            scanner.is_active = False
            scanner.validate.return_value = None
            scanner.run.return_value = fake_result
            get_cls.return_value = lambda: scanner
            run_scan(str(scan.id))

        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.SUCCEEDED)
        assets = list(DiscoveredAsset.objects.filter(scan=scan))
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].hostname, "www.example.com")
        self.assertEqual(assets[0].ip_addresses, ["93.184.216.34"])
        self.assertTrue(assets[0].is_public)


class NonProdMatchingTests(TestCase):
    def test_matches_whole_tokens(self):
        from scanners.asset_discovery import _is_non_prod
        for host in ["dev.example.com", "dev2.example.com", "api-dev.example.com",
                     "test-api.example.com", "staging.example.com", "old.example.com",
                     "uat_1.example.com", "admin.example.com"]:
            with self.subTest(host=host):
                self.assertTrue(_is_non_prod(host))

    def test_no_substring_false_positives(self):
        from scanners.asset_discovery import _is_non_prod
        for host in ["device.example.com", "latest.example.com", "gold.example.com",
                     "backstage.example.com", "www.example.com", "developer.example.com",
                     "contest.example.com"]:
            with self.subTest(host=host):
                self.assertFalse(_is_non_prod(host))


def _resp(status, payload=None, truncated=False):
    r = MagicMock()
    r.status_code = status
    r.truncated = truncated
    r.json.return_value = payload if payload is not None else []
    return r


class _T:
    value = "example.com"


@patch("scanners.asset_discovery.time.sleep")
@patch("scanners.asset_discovery.resolve_host", return_value=["93.184.216.34"])
class AssetDiscoveryRunTests(TestCase):
    @patch("scanners.asset_discovery.fetch_certspotter", return_value=["api.example.com", "www.example.com"])
    @patch("scanners.asset_discovery.fetch_crtsh", return_value=["dev.example.com", "example.com", "www.example.com"])
    def test_merges_sources_and_reports_findings(self, _crt, _cs, _resolve, _sleep):
        result = AssetDiscoveryScanner().run(_T())
        self.assertEqual(result.checks_run, ["certificate-transparency", "dns-resolution"])
        self.assertEqual([s["check"] for s in result.checks_skipped], ["subdomain-bruteforce"])
        by_host = {a["hostname"]: a["source"] for a in result.assets}
        self.assertEqual(sorted(by_host), ["api.example.com", "dev.example.com", "example.com", "www.example.com"])
        self.assertEqual(by_host["www.example.com"], "crt.sh,certspotter")
        self.assertEqual(by_host["api.example.com"], "certspotter")
        titles = [f.title for f in result.findings]
        self.assertTrue(titles[0].startswith("Discovered 4 hostname(s)"))
        self.assertIn("Possible non-production host exposed: dev.example.com", titles)

    @patch("scanners.asset_discovery.fetch_certspotter", return_value=["www.example.com"])
    @patch("scanners.asset_discovery.fetch_crtsh", side_effect=ScannerRunError("crt.sh returned HTTP 502 after 3 attempt(s)."))
    def test_one_source_failing_is_reported_in_coverage(self, _crt, _cs, _resolve, _sleep):
        result = AssetDiscoveryScanner().run(_T())
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("certificate-transparency:crt.sh", skipped)
        self.assertIn("502", skipped["certificate-transparency:crt.sh"])
        self.assertEqual([a["hostname"] for a in result.assets], ["www.example.com"])
        self.assertTrue(result.metadata["sources"]["crt.sh"].startswith("failed"))

    @patch("scanners.asset_discovery.fetch_certspotter", side_effect=ScannerRunError("down"))
    @patch("scanners.asset_discovery.fetch_crtsh", side_effect=ScannerRunError("down"))
    def test_all_sources_failing_fails_the_scan(self, _crt, _cs, _resolve, _sleep):
        with self.assertRaises(ScannerRunError) as ctx:
            AssetDiscoveryScanner().run(_T())
        self.assertIn("All certificate transparency sources failed", str(ctx.exception))

    @patch("scanners.asset_discovery.fetch_certspotter", return_value=[])
    @patch("scanners.asset_discovery.fetch_crtsh", return_value=["gone.example.com"])
    def test_unresolvable_kept_with_empty_ips(self, _crt, _cs, resolve, _sleep):
        resolve.side_effect = Exception("nxdomain")
        result = AssetDiscoveryScanner().run(_T())
        self.assertEqual(result.assets[0]["ip_addresses"], [])
        self.assertFalse(result.assets[0]["is_public"])

    @patch("scanners.asset_discovery.fetch_certspotter", return_value=[])
    def test_cap_adds_skipped_check(self, _cs, _resolve, _sleep):
        many = [f"h{i}.example.com" for i in range(MAX_HOSTNAMES + 5)]
        with patch("scanners.asset_discovery.fetch_crtsh", return_value=many):
            result = AssetDiscoveryScanner().run(_T())
        self.assertEqual(len(result.assets), MAX_HOSTNAMES)
        self.assertIn("asset-discovery-complete", [s["check"] for s in result.checks_skipped])


@patch("scanners.asset_discovery.time.sleep")
class FetchTests(TestCase):
    @patch("scanners.asset_discovery.safe_get")
    def test_crtsh_uses_safe_get_and_parses(self, get, _sleep):
        get.return_value = _resp(200, [{"name_value": "*.example.com\nwww.example.com"}])
        from scanners.asset_discovery import fetch_crtsh
        self.assertEqual(fetch_crtsh("example.com"), ["example.com", "www.example.com"])
        self.assertIn("crt.sh", get.call_args.args[0])

    @patch("scanners.asset_discovery.safe_get")
    def test_retries_transient_502_then_succeeds(self, get, sleep):
        get.side_effect = [_resp(502), _resp(200, [{"name_value": "www.example.com"}])]
        from scanners.asset_discovery import fetch_crtsh
        self.assertEqual(fetch_crtsh("example.com"), ["www.example.com"])
        self.assertEqual(get.call_count, 2)
        sleep.assert_called_once()

    @patch("scanners.asset_discovery.safe_get")
    def test_gives_up_after_three_attempts(self, get, _sleep):
        get.return_value = _resp(503)
        from scanners.asset_discovery import fetch_crtsh
        with self.assertRaises(ScannerRunError) as ctx:
            fetch_crtsh("example.com")
        self.assertEqual(get.call_count, 3)
        self.assertIn("503", str(ctx.exception))

    @patch("scanners.asset_discovery.safe_get")
    def test_does_not_retry_client_errors(self, get, sleep):
        get.return_value = _resp(404)
        from scanners.asset_discovery import fetch_crtsh
        with self.assertRaises(ScannerRunError):
            fetch_crtsh("example.com")
        self.assertEqual(get.call_count, 1)
        sleep.assert_not_called()

    @patch("scanners.asset_discovery.safe_get")
    def test_truncated_answer_fails_the_source(self, get, _sleep):
        get.return_value = _resp(200, [{"name_value": "www.example.com"}], truncated=True)
        from scanners.asset_discovery import fetch_crtsh
        with self.assertRaises(ScannerRunError) as ctx:
            fetch_crtsh("example.com")
        self.assertIn("not parsed partially", str(ctx.exception))

    @patch("scanners.asset_discovery.safe_get")
    def test_fetch_uses_large_cap_and_deadline(self, get, _sleep):
        get.return_value = _resp(200, [])
        from scanners.asset_discovery import CT_MAX_BYTES, fetch_crtsh
        fetch_crtsh("example.com")
        self.assertEqual(get.call_args.kwargs["max_bytes"], CT_MAX_BYTES)
        self.assertEqual(get.call_args.kwargs["total_seconds"], 60)

    @patch("scanners.asset_discovery.safe_get")
    def test_certspotter_paginates_and_filters(self, get, _sleep):
        page1 = [{"id": "1", "dns_names": ["example.com", "www.example.com"]},
                 {"id": "2", "dns_names": ["*.api.example.com", "evil.org"]}]
        get.side_effect = [_resp(200, page1), _resp(200, [])]
        from scanners.asset_discovery import fetch_certspotter
        self.assertEqual(fetch_certspotter("example.com"),
                         ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(get.call_count, 2)
        self.assertIn("after=2", get.call_args_list[1].args[0])
        self.assertIn("api.certspotter.com", get.call_args_list[0].args[0])
