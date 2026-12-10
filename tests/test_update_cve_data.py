"""S3-03: update_cve_data management command (NVD 2.0 + CISA KEV), HTTP mocked."""

import json
import tempfile
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase

from apps.scans.management.commands import update_cve_data as cmd
from scanners import cve_data
from scanners.software_versions import PRODUCTS

NGINX = "cpe:2.3:a:f5:nginx"


def _cve(cve_id, matches, *, metrics=None, status="Analyzed"):
    return {"cve": {
        "id": cve_id, "vulnStatus": status,
        "metrics": metrics if metrics is not None else {
            "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0}},
                              {"type": "Primary", "cvssData": {"baseScore": 7.7}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}],
    }}


def _page(items, total=None, per_page=None):
    return {"resultsPerPage": per_page if per_page is not None else len(items),
            "startIndex": 0, "totalResults": total if total is not None else len(items),
            "vulnerabilities": items}


RANGE = {"vulnerable": True, "criteria": NGINX + ":*:*:*:*:*:*:*:*",
         "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}


class ParseTests(SimpleTestCase):
    def test_parse_kev(self):
        data = {"vulnerabilities": [{"cveID": "CVE-2021-41773"}, {"cveID": "bad"}, "x", {}]}
        self.assertEqual(cmd.parse_kev(data), {"CVE-2021-41773"})
        with self.assertRaises(cmd.FetchError):
            cmd.parse_kev({"oops": []})

    def test_range_exact_and_cvss(self):
        page = _page([
            _cve("CVE-2021-23017", [RANGE]),
            _cve("CVE-2099-0002", [{"vulnerable": True, "criteria": NGINX + ":1.3.9:*:*:*:*:*:*:*"},
                                   {"vulnerable": True, "criteria": NGINX + ":1.4.0:rc1:*:*:*:*:*:*"}],
                 metrics={"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 10.0}}]}),
        ])
        entries, skipped = cmd.parse_nvd_page(page, NGINX, {"CVE-2021-23017"})
        self.assertEqual(skipped, 0)
        self.assertEqual(entries[0], {
            "cve": "CVE-2021-23017", "cvss": 7.7, "cvss_version": "3.1", "kev": True,
            "affected": [{"start_including": "0.6.18", "end_excluding": "1.20.1"}]})
        self.assertEqual(entries[1]["affected"], [{"exact": "1.3.9"}, {"exact": "1.4.0-rc1"}])
        self.assertEqual((entries[1]["cvss"], entries[1]["cvss_version"]), (10.0, "2.0"))
        self.assertFalse(entries[1]["kev"])

    def test_unusable_entries_are_skipped(self):
        page = _page([
            _cve("CVE-2099-0003", [RANGE], status="Rejected"),
            # every version, no bounds: too broad
            _cve("CVE-2099-0004", [{"vulnerable": True, "criteria": NGINX + ":*:*:*:*:*:*:*:*"}]),
            # platform only / other product / unreadable version
            _cve("CVE-2099-0005", [{"vulnerable": False, "criteria": NGINX + ":1.2.3:*:*:*:*:*:*:*"},
                                   {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx_plus:r30:*:*:*:*:*:*:*"},
                                   {"vulnerable": True, "criteria": NGINX + ":*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "1.x"}]),
            {"cve": {"id": "not-a-cve"}},
            "junk",
        ])
        entries, skipped = cmd.parse_nvd_page(page, NGINX, set())
        self.assertEqual(entries, [])
        self.assertEqual(skipped, 5)
        with self.assertRaises(cmd.FetchError):
            cmd.parse_nvd_page({"message": "error"}, NGINX, set())

    def test_no_cvss_is_null(self):
        [entry], _ = cmd.parse_nvd_page(_page([_cve("CVE-2099-0006", [RANGE], metrics={})]),
                                        NGINX, set())
        self.assertIsNone(entry["cvss"])
        self.assertIsNone(entry["cvss_version"])

    def test_merge_joins_ranges_of_one_cve(self):
        a = {"cve": "CVE-2099-0001", "cvss": 5.0, "cvss_version": "3.1", "kev": False,
             "affected": [{"exact": "1.0"}]}
        b = dict(a, affected=[{"exact": "1.0"}, {"exact": "2.0"}])
        c = dict(a, cve="CVE-2000-0001")
        merged = cmd.merge_entries([a, b, c])
        self.assertEqual([m["cve"] for m in merged], ["CVE-2000-0001", "CVE-2099-0001"])
        self.assertEqual(merged[1]["affected"], [{"exact": "1.0"}, {"exact": "2.0"}])

    def test_many_exact_versions_are_kept_not_cut(self):
        # CVE-2009-3896 lists 282 exact nginx versions under f5:nginx and one
        # more under nginx:nginx; every one of them must stay in the data.
        matches = [{"vulnerable": True, "criteria": f"{NGINX}:0.{i // 50}.{i % 50}:*:*:*:*:*:*:*"}
                   for i in range(282)]
        [entry], _ = cmd.parse_nvd_page(_page([_cve("CVE-2009-3896", matches)]), NGINX, set())
        self.assertEqual(len(entry["affected"]), 282)
        other = dict(entry, affected=[{"exact": "9.9.9"}])
        [merged] = cmd.merge_entries([entry, other])
        self.assertEqual(len(merged["affected"]), 283)
        cve_data.parse_cve_data({"schema_version": 1, "generated_at": "2026-12-10",
                                 "seed_data": False, "sources": [],
                                 "products": {"nginx": {"vulnerabilities": [merged]}}})

    def test_too_many_ranges_fail_instead_of_being_cut(self):
        limit = cve_data.MAX_RANGES_PER_VULN
        matches = [{"vulnerable": True, "criteria": f"{NGINX}:1.{i}.0:*:*:*:*:*:*:*"}
                   for i in range(limit + 1)]
        with self.assertRaises(cmd.FetchError):
            cmd.parse_nvd_page(_page([_cve("CVE-2099-0007", matches)]), NGINX, set())
        half = {"cve": "CVE-2099-0007", "cvss": None, "cvss_version": None, "kev": False,
                "affected": [{"exact": f"1.{i}.0"} for i in range(limit)]}
        with self.assertRaises(cmd.FetchError):
            cmd.merge_entries([half, dict(half, affected=[{"exact": "9.0.0"}])])


class _Response:
    def __init__(self, status, payload=b""):
        self.status_code = status
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.closed = False

    def iter_content(self, chunk_size):
        for i in range(0, len(self.payload), chunk_size):
            yield self.payload[i:i + chunk_size]

    def close(self):
        self.closed = True


class _Session:
    """Answers by (host, product CPE, startIndex); records every request."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def get(self, url, params=None, headers=None, **kwargs):
        self.calls.append({"url": url, "params": dict(params or {}),
                           "headers": dict(headers or {}), **kwargs})
        key = (url, (params or {}).get("virtualMatchString"), (params or {}).get("startIndex"))
        answer = self.answers.get(key, self.answers.get((url, None, None)))
        if callable(answer):
            return answer()
        if isinstance(answer, list):
            return answer.pop(0)
        return answer or _Response(200, _page([]))


KEV = {"vulnerabilities": [{"cveID": "CVE-2021-23017"}]}


class CommandTests(SimpleTestCase):
    def setUp(self):
        cve_data.clear_cache()
        self.addCleanup(cve_data.clear_cache)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.output = Path(self.dir.name) / "cve-data.json"
        self.sleeps = []
        p = patch.object(cmd.time, "sleep", side_effect=self.sleeps.append)
        p.start()
        self.addCleanup(p.stop)

    def run_command(self, session, *args, api_key=""):
        out = StringIO()
        with patch.object(cmd, "make_session", return_value=session), \
                patch.dict("os.environ", {"NVD_API_KEY": api_key}):
            call_command("update_cve_data", "--output", str(self.output), *args, stdout=out)
        return out.getvalue()

    def test_full_run_writes_valid_data_with_kev_and_paging(self):
        second = _cve("CVE-2099-0007", [dict(RANGE, versionStartIncluding="1.0.0",
                                             versionEndExcluding="1.2.0")])
        session = _Session({
            (cmd.KEV_URL, None, None): _Response(200, KEV),
            (cmd.NVD_URL, NGINX, 0): _Response(200, _page([_cve("CVE-2021-23017", [RANGE])],
                                                          total=2, per_page=1)),
            (cmd.NVD_URL, NGINX, 1): _Response(200, _page([second], total=2, per_page=1)),
        })
        # previous file: keeps hand-made unsupported branches
        previous = json.loads(cve_data.DEFAULT_PATH.read_text(encoding="utf-8"))
        self.output.write_text(json.dumps(previous), encoding="utf-8")

        out = self.run_command(session)
        self.assertIn("NVD API key: not set", out)
        data = cve_data.load_cve_data(self.output)
        self.assertFalse(data.seed_data)
        nginx = data.product("nginx").vulnerabilities
        self.assertEqual([v.cve for v in nginx], ["CVE-2021-23017", "CVE-2099-0007"])
        self.assertTrue(nginx[0].kev)
        self.assertEqual(len(data.product("php").unsupported_branches), 4)
        self.assertEqual(data.product("php").vulnerabilities, [])  # nothing returned

        urls = {c["url"] for c in session.calls}
        self.assertEqual(urls, {cmd.KEV_URL, cmd.NVD_URL})
        nvd = [c for c in session.calls if c["url"] == cmd.NVD_URL]
        expected = [cpe for p in PRODUCTS.values() for cpe in p.cpes]
        self.assertEqual(sorted({c["params"]["virtualMatchString"] for c in nvd}), sorted(expected))
        for call in session.calls:
            self.assertEqual(call["timeout"], cmd.TIMEOUT_SECONDS)
            self.assertFalse(call["allow_redirects"])
            self.assertNotIn("apiKey", call["headers"])
            # Only product CPEs and paging are sent, nothing about any scan.
            self.assertLessEqual(set(call["params"]),
                                 {"virtualMatchString", "resultsPerPage", "startIndex"})
        # Rate limit without a key: waits between NVD requests.
        self.assertTrue(self.sleeps)
        self.assertTrue(all(s <= cmd.DELAY_NO_KEY for s in self.sleeps))

    def test_api_key_header_and_shorter_delay(self):
        session = _Session({(cmd.KEV_URL, None, None): _Response(200, KEV)})
        out = self.run_command(session, "--product", "nginx", api_key="k-123")
        self.assertIn("NVD API key: set", out)
        self.assertNotIn("k-123", out)
        nvd = [c for c in session.calls if c["url"] == cmd.NVD_URL]
        self.assertEqual(len(nvd), 2)  # two nginx CPEs
        self.assertTrue(all(c["headers"]["apiKey"] == "k-123" for c in nvd))
        kev = [c for c in session.calls if c["url"] == cmd.KEV_URL]
        self.assertNotIn("apiKey", kev[0]["headers"])
        self.assertTrue(all(s <= cmd.DELAY_WITH_KEY for s in self.sleeps))

    def test_partial_refresh_keeps_seed_flag_and_other_products(self):
        seed = json.loads(cve_data.DEFAULT_PATH.read_text(encoding="utf-8"))
        seed["seed_data"] = True
        self.output.write_text(json.dumps(seed), encoding="utf-8")
        session = _Session({(cmd.KEV_URL, None, None): _Response(200, KEV)})
        self.run_command(session, "--product", "jquery")
        data = cve_data.load_cve_data(self.output)
        self.assertTrue(data.seed_data)
        self.assertEqual(data.product("jquery").vulnerabilities, [])
        self.assertTrue(data.product("nginx").vulnerabilities)

    def test_partial_refresh_of_full_data_stays_full(self):
        self.output.write_text(cve_data.DEFAULT_PATH.read_text(encoding="utf-8"), encoding="utf-8")
        session = _Session({(cmd.KEV_URL, None, None): _Response(200, KEV)})
        self.run_command(session, "--product", "jquery")
        self.assertFalse(cve_data.load_cve_data(self.output).seed_data)

    def test_excluded_cves_are_left_out(self):
        iis = PRODUCTS["microsoft-iis"].cpes[0]
        ftp = _cve("CVE-2010-3972", [{"vulnerable": True, "criteria": iis + ":7.5:*:*:*:*:*:*:*"}])
        web = _cve("CVE-2017-7269", [{"vulnerable": True, "criteria": iis + ":6.0:*:*:*:*:*:*:*"}])
        session = _Session({(cmd.KEV_URL, None, None): _Response(200, KEV),
                            (cmd.NVD_URL, iis, 0): _Response(200, _page([ftp, web]))})
        self.run_command(session, "--product", "microsoft-iis")
        ids = {v.cve for v in cve_data.load_cve_data(self.output)
               .product("microsoft-iis").vulnerabilities}
        self.assertEqual(ids, {"CVE-2017-7269"})

    def test_retry_on_rate_limit(self):
        session = _Session({
            (cmd.KEV_URL, None, None): _Response(200, KEV),
            (cmd.NVD_URL, NGINX, 0): [_Response(429), _Response(503), _Response(200, _page([]))],
        })
        self.run_command(session, "--product", "nginx")
        self.assertIn(30, self.sleeps)
        self.assertTrue(self.output.exists())

    def test_failures_leave_the_file_unchanged(self):
        original = cve_data.DEFAULT_PATH.read_text(encoding="utf-8")
        cases = {
            "http error": {(cmd.KEV_URL, None, None): _Response(404)},
            "not json": {(cmd.KEV_URL, None, None): _Response(200, b"<html>")},
            "too large": {(cmd.KEV_URL, None, None): _Response(200, b"x" * 2000)},
            "always 429": {(cmd.KEV_URL, None, None): _Response(200, KEV),
                           (cmd.NVD_URL, NGINX, 0): [_Response(429)] * (cmd.RETRIES + 1)},
            "network": {(cmd.KEV_URL, None, None): lambda: (_ for _ in ()).throw(OSError("down"))},
            "bad total": {(cmd.KEV_URL, None, None): _Response(200, KEV),
                          (cmd.NVD_URL, NGINX, 0): _Response(200, {"vulnerabilities": []})},
        }
        for name, answers in cases.items():
            with self.subTest(name):
                self.output.write_text(original, encoding="utf-8")
                with patch.object(cmd, "MAX_RESPONSE_BYTES", 1000), \
                        self.assertRaises(CommandError) as ctx:
                    self.run_command(_Session(answers), "--product", "nginx")
                self.assertIn("data file unchanged", str(ctx.exception))
                self.assertEqual(self.output.read_text(encoding="utf-8"), original)

    def test_invalid_result_is_not_written(self):
        original = cve_data.DEFAULT_PATH.read_text(encoding="utf-8")
        self.output.write_text(original, encoding="utf-8")
        session = _Session({(cmd.KEV_URL, None, None): _Response(200, KEV)})
        with patch.object(cmd, "merge_entries", return_value=[{"cve": "bad"}]), \
                self.assertRaises(CommandError):
            self.run_command(session, "--product", "nginx")
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual([p.name for p in self.output.parent.iterdir()], ["cve-data.json"])

    def test_only_allowed_hosts(self):
        fetcher = cmd.Fetcher(_Session({}))
        for url in ("http://services.nvd.nist.gov/rest/json/cves/2.0",
                    "https://example.com/feed.json", "https://nvd.nist.gov.evil.test/x"):
            with self.assertRaises(cmd.FetchError):
                fetcher.get_json(url, nvd=False)

    def test_scanner_code_never_calls_the_command(self):
        root = Path(cmd.__file__).resolve().parents[4]
        for path in list((root / "scanners").glob("*.py")) + [root / "apps" / "scans" / "tasks.py"]:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("import update_cve_data", text, path)
            self.assertNotIn("commands.update_cve_data", text, path)
            self.assertNotIn("call_command(\"update_cve_data\"", text, path)
