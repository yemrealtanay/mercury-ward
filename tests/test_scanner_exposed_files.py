"""S2-03: the exposed-files active scanner (no network: DNS and HTTP mocked).

Covers: a real .env is found but its contents appear nowhere; soft-404 /
catch-all pages give no false alarm; an unverified target is never contacted;
redirects to another host are not followed; the request cap and time budget
hold; every format check recognises its file and rejects HTML pages.
"""

import io
import json
import logging
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import AuditLog, Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners import exposed_files
from scanners.exposed_files import (
    FINDING_CODES,
    MAX_BODY_BYTES,
    MAX_REQUESTS,
    PROBES,
    ROOT_PROBE,
    ExposedFilesScanner,
    classify,
)

SECRET = "s3cr3t-Value-9f8e7d"
ENV_BODY = (
    "# production settings\n"
    "APP_ENV=production\n"
    f"DB_PASSWORD={SECRET}\n"
    f"export STRIPE_KEY=sk_live_{SECRET}\n"
).encode()
SPA_HTML = (
    b"<!DOCTYPE html><html><head><title>Shop</title></head>"
    b"<body><app-root></app-root><script src=main.js></script></body></html>"
)
DNS = {
    "example.com": ["93.184.216.34"],
    "evil.example.net": ["1.1.1.1"],
    "juice-shop": ["172.20.0.5"],
}


def _raw(status, headers=None, body=b""):
    raw = MagicMock()
    raw.status = status
    raw.headers.items.return_value = list((headers or {}).items())
    raw.read.side_effect = [body, b""] if body else [b""]
    return raw


class FakeSite:
    """Fake DNS + HTTP. ``routes`` maps path -> (status, headers, body) for any
    scheme/host; ``host_routes`` maps (scheme, host, path) for specific ones.
    Unknown paths get ``default``."""

    def __init__(self, routes=None, default=(404, {}, b"Not Found"), host_routes=None):
        self.routes = routes or {}
        self.host_routes = host_routes or {}
        self.default = default
        self.requests = []
        self.resolved = []

    def resolve(self, host):
        self.resolved.append(host)
        if host not in DNS:
            from scanners.base import ScannerValidationError
            raise ScannerValidationError(f"Host {host!r} could not be resolved.")
        return list(DNS[host])

    def open(self, scheme, ip, host, port, path, **kwargs):
        self.requests.append((scheme, host, path))
        key = (scheme, host, path)
        if key in self.host_routes:
            status, headers, body = self.host_routes[key]
        else:
            status, headers, body = self.routes.get(path, self.default)
        return MagicMock(), _raw(status, headers, body)

    def __enter__(self):
        self._patches = [
            patch("scanners.netguard.resolve_host", side_effect=self.resolve),
            patch("scanners.netguard._open", side_effect=self.open),
            patch.object(ExposedFilesScanner, "_sleep", lambda self_, s: None),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()


def _scan(site, target="example.com"):
    with site:
        return ExposedFilesScanner().run(target)


def _dump(result):
    return json.dumps({
        "findings": [f.__dict__ for f in result.findings],
        "metadata": result.metadata,
        "coverage": result.coverage,
    }, default=str)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ExposedEnvTests(SimpleTestCase):
    def test_env_file_found_but_contents_never_appear(self):
        site = FakeSite({"/.env": (200, {"Content-Length": str(len(ENV_BODY))}, ENV_BODY)})
        logs = io.StringIO()
        handler = logging.StreamHandler(logs)
        root = logging.getLogger()
        root.addHandler(handler)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        try:
            result = _scan(site)
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)

        [finding] = result.findings
        self.assertEqual(finding.code, "exposed-files.env-file")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.location, "https://example.com/.env")
        self.assertEqual(finding.evidence, {
            "path": "/.env", "status_code": 200, "size_bytes": len(ENV_BODY),
            "size_source": "content-length",
            "reason": "KEY=VALUE lines (environment file format)",
        })
        dumped = _dump(result) + logs.getvalue()
        for leaked in (SECRET, "DB_PASSWORD", "STRIPE_KEY", "APP_ENV", "production settings"):
            self.assertNotIn(leaked, dumped)
        self.assertIn("/.env", result.checks_run)
        self.assertEqual(result.checks_skipped, [])

    def test_body_read_is_capped(self):
        big = b"KEY=value\n" * 5000
        site = FakeSite({"/.env": (200, {}, big)})
        result = _scan(site)
        [finding] = result.findings
        self.assertEqual(finding.evidence["size_bytes"], MAX_BODY_BYTES)
        self.assertEqual(finding.evidence["size_source"], "at-least (read limit)")

    def test_clean_site_reports_every_path_checked(self):
        result = _scan(FakeSite())
        self.assertEqual(result.findings, [])
        self.assertEqual(set(result.checks_run), {"/"} | {p.path for p in PROBES})
        self.assertEqual(result.checks_skipped, [])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class SoftNotFoundTests(SimpleTestCase):
    def test_single_page_app_answering_200_everywhere_gives_no_finding(self):
        result = _scan(FakeSite(default=(200, {}, SPA_HTML)))
        self.assertEqual(result.findings, [])
        self.assertTrue(result.metadata["catch_all_detected"])
        self.assertEqual(len(result.checks_run), len(PROBES) + 1)

    def test_catch_all_echoing_the_path_gives_no_finding(self):
        site = FakeSite()
        def open_(scheme, ip, host, port, path, **kw):
            site.requests.append((scheme, host, path))
            body = f"KEY=value\nREQUESTED={path}\n".encode()
            return MagicMock(), _raw(200, {}, body)
        with site, patch("scanners.netguard._open", side_effect=open_):
            result = ExposedFilesScanner().run("example.com")
        self.assertEqual(result.findings, [])

    def test_real_file_next_to_catch_all_is_still_found(self):
        head = b"ref: refs/heads/main\n"
        result = _scan(FakeSite({"/.git/HEAD": (200, {}, head)}, default=(200, {}, SPA_HTML)))
        self.assertEqual([f.code for f in result.findings], ["exposed-files.git-repository"])

    def test_html_error_pages_with_200_are_not_files(self):
        pages = {p.path: (200, {}, b"<html><body><h1>Page not found</h1>"
                          b"<p>KEY=value ref: refs/heads/main CREATE TABLE</p></body></html>")
                 for p in PROBES}
        self.assertEqual(_scan(FakeSite(pages)).findings, [])

    def test_soft_404_reference_failure_is_reported(self):
        site = FakeSite()
        real_open = site.open
        def open_(scheme, ip, host, port, path, **kw):
            if "-not-found" in path:
                import urllib3
                raise urllib3.exceptions.ProtocolError("connection reset")
            return real_open(scheme, ip, host, port, path, **kw)
        with site, patch("scanners.netguard._open", side_effect=open_):
            result = ExposedFilesScanner().run("example.com")
        self.assertIn("soft-404-reference", [s["check"] for s in result.checks_skipped])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class RedirectTests(SimpleTestCase):
    def test_root_redirect_to_other_host_is_not_followed(self):
        site = FakeSite(host_routes={
            ("https", "example.com", "/"): (301, {"Location": "https://evil.example.net/"}, b""),
        })
        result = _scan(site)
        self.assertNotIn("evil.example.net", site.resolved)
        self.assertTrue(all(host == "example.com" for _s, host, _p in site.requests))
        self.assertEqual([s["check"] for s in result.checks_skipped], ["/"])
        self.assertIn("evil.example.net refused", result.checks_skipped[0]["reason"])
        # The paths were still checked on the verified host itself.
        self.assertEqual(set(result.checks_run), {p.path for p in PROBES})

    def test_probe_redirects_are_never_followed(self):
        site = FakeSite({
            "/.env": (302, {"Location": "https://evil.example.net/.env"}, b""),
            "/.git/HEAD": (302, {"Location": "/login"}, b""),
        })
        result = _scan(site)
        self.assertEqual(result.findings, [])
        self.assertNotIn("evil.example.net", site.resolved)
        self.assertNotIn(("https", "example.com", "/login"), site.requests)
        self.assertEqual(result.metadata["status_codes"]["/.env"], 302)

    def test_root_same_host_redirect_to_https_sets_the_base(self):
        site = FakeSite(
            {"/.env": (200, {}, ENV_BODY)},
            host_routes={("http", "example.com", "/"): (301, {"Location": "https://example.com/"}, b"")},
        )
        result = _scan(site, "http://example.com/")
        self.assertEqual(result.metadata["base_url"], "https://example.com")
        self.assertEqual([r[0] for r in site.requests[1:]], ["https"] * (len(site.requests) - 1))
        self.assertEqual(len(result.findings), 1)

    def test_target_host_only(self):
        site = FakeSite()
        _scan(site)
        self.assertEqual({host for _s, host, _p in site.requests}, {"example.com"})


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class BudgetTests(SimpleTestCase):
    def test_request_count_never_exceeds_cap_even_with_root_redirect_chain(self):
        chain = {("https", "example.com", "/"): (302, {"Location": "/a1"}, b"")}
        for i in range(1, 5):
            chain[("https", "example.com", f"/a{i}")] = (302, {"Location": f"/a{i + 1}"}, b"")
        site = FakeSite(host_routes=chain, default=(200, {}, SPA_HTML))
        result = _scan(site)
        self.assertLessEqual(len(site.requests), MAX_REQUESTS)
        self.assertEqual(result.metadata["requests_made"], len(site.requests))
        self.assertEqual(MAX_REQUESTS, 20)

    def test_requests_are_sequential_with_a_pause(self):
        site = FakeSite()
        sleeps = []
        with site, patch.object(ExposedFilesScanner, "_sleep",
                                lambda self_, s: sleeps.append(s)):
            ExposedFilesScanner().run("example.com")
        self.assertEqual(len(sleeps), len(site.requests) - 1)
        self.assertTrue(all(s == exposed_files.DELAY_SECONDS for s in sleeps))
        self.assertEqual(len(site.requests), len(PROBES) + 2)

    def test_time_budget_skips_remaining_paths(self):
        ticks = iter(range(0, 10_000, 30))  # every clock read = 30 s later
        site = FakeSite()
        with site, patch.object(ExposedFilesScanner, "_clock", lambda self_: next(ticks)):
            result = ExposedFilesScanner().run("example.com")
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertTrue(skipped)
        self.assertTrue(all("time budget" in r for r in skipped.values()))
        # Nothing silently dropped: every path is either checked or skipped.
        self.assertLessEqual({p.path for p in PROBES}, set(result.checks_run) | set(skipped))
        self.assertLess(len(site.requests), len(PROBES) + 2)

    def test_rate_limit_stops_the_scan(self):
        site = FakeSite({"/.git/HEAD": (429, {}, b"")})
        result = _scan(site)
        paths = [p.path for p in PROBES]
        after = paths[paths.index("/.git/HEAD") + 1:]
        skipped = [s["check"] for s in result.checks_skipped]
        self.assertEqual(skipped, ["/.git/HEAD"] + after)
        self.assertFalse(any(path in after for _s, _h, path in site.requests))

    def test_server_errors_are_skipped_not_clean(self):
        result = _scan(FakeSite({"/.env": (503, {}, b"")}))
        self.assertNotIn("/.env", result.checks_run)
        self.assertEqual(result.checks_skipped[0]["check"], "/.env")


class FormatCheckTests(SimpleTestCase):
    POSITIVE = {
        "/.env": b"APP_KEY=base64:abc\nDB_HOST=127.0.0.1\n",
        "/.git/HEAD": b"ref: refs/heads/master\n",
        "/.git/config": b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        "/.svn/entries": b"12\n",
        "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00",
        "/backup.zip": b"PK\x03\x04\x14\x00\x00\x00",
        "/backup.sql": b"-- MySQL dump 10.13\n--\nCREATE TABLE `users` (\n",
        "/db.sql": b"--\n-- PostgreSQL database dump\n--\n",
        "/wp-config.php.bak": b"<?php\ndefine('DB_NAME', 'wp');\n",
        "/config.php.bak": b"\xef\xbb\xbf<?php\n$db = 'x';\n",
        "/.htpasswd": b"admin:$apr1$abc$def\nbob:{SHA}xyz=\n",
        "/server-status": b"<html><head><title>Apache Status</title></head><body>"
                          b"<h1>Apache Server Status for example.com</h1></body></html>",
        "/ftp/": b"<!DOCTYPE html><html><head><title>listing directory /ftp/</title>",
    }

    def test_every_probe_recognises_its_format(self):
        self.assertEqual(set(self.POSITIVE), {p.path for p in PROBES})
        for probe in PROBES:
            with self.subTest(probe=probe.path):
                f = classify(probe, 200, {}, self.POSITIVE[probe.path], url="u")
                self.assertIsNotNone(f)
                self.assertEqual(f.code, f"exposed-files.{probe.code}")
                self.assertEqual(set(f.evidence),
                                 {"path", "status_code", "size_bytes", "size_source", "reason"})
                self.assertEqual(f.evidence["reason"], probe.reason)

    def test_root_listing(self):
        body = b"<html><head><title>Index of /</title></head><body><h1>Index of /</h1>"
        self.assertIsNotNone(classify(ROOT_PROBE, 200, {}, body))
        self.assertIsNone(classify(ROOT_PROBE, 200, {}, SPA_HTML))

    def test_non_200_and_html_are_rejected(self):
        for probe in PROBES:
            with self.subTest(probe=probe.path):
                self.assertIsNone(classify(probe, 403, {}, self.POSITIVE[probe.path]))
                self.assertIsNone(classify(probe, 200, {}, SPA_HTML))
                self.assertIsNone(classify(probe, 200, {}, b""))

    def test_matching_soft_404_fingerprint_is_rejected(self):
        probe = PROBES[0]
        body = self.POSITIVE[probe.path]
        ref = exposed_files._fingerprint(body)
        self.assertIsNone(classify(probe, 200, {}, body, soft404=ref))

    def test_finding_codes_cover_all_probes(self):
        self.assertEqual(set(FINDING_CODES),
                         {f"exposed-files.{p.code}" for p in PROBES + (ROOT_PROBE,)})


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ReadCapTests(SimpleTestCase):
    """The body cap holds at socket level: never more than max_bytes + 1 asked."""

    def test_socket_reads_stop_at_the_cap(self):
        from scanners import netguard

        stream = io.BytesIO(b"x" * 50_000)
        asked = []

        def read(amt=None):
            asked.append(amt)
            return stream.read(amt)

        raw = _raw(200)
        raw.read.side_effect = read
        with patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"]), \
                patch("scanners.netguard._open", return_value=(MagicMock(), raw)):
            resp = netguard.safe_get("https://example.com/", max_bytes=MAX_BODY_BYTES)
        self.assertEqual(len(resp.content), MAX_BODY_BYTES)
        self.assertTrue(resp.truncated)
        self.assertLessEqual(sum(asked), MAX_BODY_BYTES + 1)
        self.assertEqual(stream.tell(), MAX_BODY_BYTES + 1)


LAB_ON = dict(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
              LAB_TARGETS=("juice-shop",))


class PolicyAndPersistenceTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="test-pass-1")

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_unverified_target_is_never_contacted(self):
        site = FakeSite({"/.env": (200, {}, ENV_BODY)})
        with site, self.assertRaises(CommandError) as ctx:
            call_command("scan", "example.com", "--scanner", "exposed-files",
                         "--user", "alice", stdout=io.StringIO())
        self.assertIn("verified ownership", str(ctx.exception))
        self.assertEqual(site.requests, [])
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED).exists())

    @override_settings(ACTIVE_SCANS_ENABLED=False, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_when_active_scans_disabled(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="exposed-files", user=self.user)
        site = FakeSite({"/.env": (200, {}, ENV_BODY)})
        with site:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(site.requests, [])

    @override_settings(**LAB_ON)
    def test_lab_scan_stores_no_contents_anywhere(self):
        target = Target.objects.create(kind="url", value="http://juice-shop/", name="lab")
        scan = Scan.objects.create(target=target, scanner="exposed-files", user=self.user)
        site = FakeSite({"/.env": (200, {}, ENV_BODY),
                         "/ftp/": (200, {}, b"<html><head><title>listing directory /ftp/"
                                            b"</title></head><body>acquisitions.md "
                                            + SECRET.encode() + b".bak</body></html>")})
        with site:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "succeeded", outcome)
        codes = set(Finding.objects.filter(scan=scan).values_list("code", flat=True))
        self.assertEqual(codes, {"exposed-files.env-file", "exposed-files.directory-listing"})
        scan.refresh_from_db()
        stored = json.dumps([
            list(Finding.objects.filter(scan=scan).values()),
            scan.metadata, scan.coverage, scan.error,
            list(AuditLog.objects.values()),
        ], default=str)
        for leaked in (SECRET, "DB_PASSWORD", "acquisitions"):
            self.assertNotIn(leaked, stored)
        self.assertEqual({h for _s, h, _p in site.requests}, {"juice-shop"})
