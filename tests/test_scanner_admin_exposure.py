"""admin-exposure: public admin and login pages (no network: DNS and HTTP mocked).

Covers: real login panels are found and nothing of the page is kept; sites
that answer 200 for every address give no false alarm; pages without a
password form are not reported; only GET requests, never a form submission;
the path list, request cap and time budget hold; unverified targets are never
contacted; redirects are not followed.
"""

import io
import json
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners import admin_exposure
from scanners.admin_exposure import (
    FINDING_CODES,
    MAX_BODY_BYTES,
    MAX_PATHS,
    MAX_REQUESTS,
    PANELS,
    PROBES,
    AdminExposureScanner,
    classify,
    fingerprint,
)
from scanners.registry import scanners
from tests.test_scanner_exposed_files import FakeSite as _BaseFakeSite

SITE_NAME = "Acme Widgets Private Name"
CSRF = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"


def login_page(title, markers="", csrf=CSRF):
    return (
        f"<!DOCTYPE html><html><head><title>{title}</title></head><body>"
        f"<h1>{SITE_NAME}</h1>{markers}"
        f"<form method=post action=/login><input type=hidden name=csrf value={csrf}>"
        f"<input type=text name=log><input type=\"password\" name=pwd>"
        f"<input type=submit></form></body></html>"
    ).encode()


WP_LOGIN = login_page("Log In &lsaquo; Acme", '<div id="login"><form id="loginform" '
                      'action="https://example.com/wp-login.php"></form></div>')
JOOMLA = login_page("Administration", '<input type=hidden name=option value=com_login>')
DRUPAL = login_page("Log in | Acme", '<form class="user-login-form"></form>')
DJANGO = login_page("Log in | Django site admin", '<form id="login-form"></form>')
PMA = login_page("phpMyAdmin", '<input name="pma_username">')
ADMINER = login_page("Login - Adminer", '<input name="auth[driver]">')
CPANEL = login_page("cPanel Login", "")
GENERIC = login_page("Admin login", "")
SPA_HTML = (b"<!DOCTYPE html><html><head><title>Shop</title></head>"
            b"<body><app-root></app-root><script src=main.js></script></body></html>")


class FakeSite(_BaseFakeSite):
    def __enter__(self):
        super().__enter__()
        self._extra = patch.object(AdminExposureScanner, "_sleep", lambda self_, s: None)
        self._extra.start()
        return self

    def __exit__(self, *exc):
        self._extra.stop()
        super().__exit__(*exc)


def _scan(site, target="example.com"):
    with site:
        return AdminExposureScanner().run(target)


def _dump(result):
    return json.dumps({"findings": [f.__dict__ for f in result.findings],
                       "metadata": result.metadata, "coverage": result.coverage},
                      default=str)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class FindsPanelsTests(SimpleTestCase):
    def test_wordpress_login_found_and_page_contents_not_kept(self):
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN)})
        result = _scan(site)
        self.assertEqual([f.code for f in result.findings], ["admin-exposure.wordpress-login"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.location, "https://example.com/wp-login.php")
        self.assertEqual(set(finding.evidence), {"path", "status_code", "reason"})
        dumped = _dump(result)
        for marker in (SITE_NAME, CSRF, "pwd", "loginform"):
            self.assertNotIn(marker, dumped)

    def test_each_panel_kind(self):
        cases = {
            "/administrator/": (JOOMLA, "joomla-admin"),
            "/user/login": (DRUPAL, "drupal-login"),
            "/admin/login/": (DJANGO, "django-admin"),
            "/phpmyadmin/": (PMA, "database-admin"),
            "/adminer.php": (ADMINER, "database-admin"),
            "/cpanel": (CPANEL, "hosting-panel"),
            "/admin/": (GENERIC, "generic-admin-login"),
        }
        for path, (body, code) in cases.items():
            probe = next(p for p in PROBES if p.path == path)
            finding = classify(probe, 200, body, url="https://example.com" + path)
            self.assertIsNotNone(finding, path)
            self.assertEqual(finding.code, f"admin-exposure.{code}", path)
            self.assertIn(finding.severity, ("low", "medium"))

    def test_one_finding_per_panel_kind(self):
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN), "/wp-admin/": (200, {}, WP_LOGIN),
                         "/phpmyadmin/": (200, {}, PMA), "/adminer.php": (200, {}, ADMINER)})
        result = _scan(site)
        self.assertEqual(sorted(f.code for f in result.findings),
                         ["admin-exposure.database-admin", "admin-exposure.wordpress-login"])

    def test_clean_site_reports_every_path_checked(self):
        result = _scan(FakeSite())
        self.assertEqual(result.findings, [])
        self.assertEqual(result.checks_run, [p.path for p in PROBES])
        self.assertEqual(result.checks_skipped, [])


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class FalsePositiveTests(SimpleTestCase):
    def test_site_answering_200_everywhere_gives_no_finding(self):
        result = _scan(FakeSite(default=(200, {}, SPA_HTML)))
        self.assertEqual(result.findings, [])
        self.assertTrue(result.metadata["catch_all_detected"])

    def test_catch_all_login_page_with_changing_token_gives_no_finding(self):
        # Every unknown address shows the same login page with a fresh token.
        class Rotating(FakeSite):
            counter = 0

            def open(self, scheme, ip, host, port, path, **kwargs):
                Rotating.counter += 1
                token = f"Tok{Rotating.counter:04d}ZZZZZZZZZZZZZZZZZZZZ"
                self.default = (200, {}, login_page("Admin login", "", csrf=token))
                return super().open(scheme, ip, host, port, path, **kwargs)

        self.assertEqual(_scan(Rotating()).findings, [])

    def test_real_panel_next_to_catch_all_is_still_found(self):
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN)}, default=(200, {}, SPA_HTML))
        self.assertEqual([f.code for f in _scan(site).findings],
                         ["admin-exposure.wordpress-login"])

    def test_page_without_password_field_is_not_reported(self):
        no_password = WP_LOGIN.replace(b'type="password"', b'type="text"')
        probe = PROBES[0]
        self.assertIsNone(classify(probe, 200, no_password))
        self.assertIsNone(classify(probe, 200, b"<title>wp-login.php</title><p>Welcome</p>"))

    def test_password_field_without_panel_markers_is_not_reported(self):
        shop_login = login_page("My account", "")
        for probe in PROBES:
            if "generic-admin-login" in probe.panels:
                continue
            self.assertIsNone(classify(probe, 200, shop_login), probe.path)

    def test_non_200_is_never_a_finding(self):
        for status in (301, 302, 401, 403, 404):
            self.assertIsNone(classify(PROBES[0], status, WP_LOGIN))

    def test_fingerprint_ignores_tokens_digits_and_path(self):
        a = login_page("Admin", "", csrf="Aa11111111111111111111") + b"/x 2026"
        b = login_page("Admin", "", csrf="Bb22222222222222222222") + b"/y 2027"
        self.assertEqual(fingerprint(a, "/x"), fingerprint(b, "/y"))
        self.assertNotEqual(fingerprint(WP_LOGIN), fingerprint(SPA_HTML))


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class TrafficTests(SimpleTestCase):
    def test_path_list_is_short_and_fixed(self):
        self.assertLessEqual(len(PROBES), MAX_PATHS)
        self.assertLessEqual(MAX_PATHS, 12)
        self.assertEqual(len({p.path for p in PROBES}), len(PROBES))

    def test_only_get_through_netguard_no_form_submission(self):
        # Every request goes through netguard (which only sends GET without a
        # body); the module has no other way to reach the network.
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN)})
        result = _scan(site)
        self.assertEqual(result.metadata["requests_made"], len(site.requests))
        self.assertEqual(len(site.requests), len(PROBES) + 2)
        source = Path(admin_exposure.__file__).read_text(encoding="utf-8")
        for word in ("import requests", "import urllib", "import socket", "import http",
                     '"POST"', "'POST'", "method="):
            self.assertNotIn(word, source)

    def test_requests_stay_on_the_host_and_within_the_cap(self):
        site = FakeSite({"/": (301, {"Location": "https://evil.example.net/"}, b"")})
        result = _scan(site)
        self.assertTrue(all(host == "example.com" for _, host, _ in site.requests))
        self.assertLessEqual(len(site.requests), MAX_REQUESTS)
        self.assertLessEqual(result.metadata["requests_made"], MAX_REQUESTS)

    def test_probe_redirects_are_not_followed(self):
        site = FakeSite({"/wp-admin/": (302, {"Location": "/wp-login.php?redirect_to=x"}, b"")})
        _scan(site)
        paths = [p for _, _, p in site.requests]
        self.assertEqual(paths.count("/wp-login.php"), 1)  # only its own probe

    def test_body_read_is_capped(self):
        self.assertLessEqual(MAX_BODY_BYTES, 64 * 1024)

    def test_rate_limit_stops_the_scan(self):
        site = FakeSite({"/wp-login.php": (429, {}, b"")})
        result = _scan(site)
        skipped = [s["check"] for s in result.checks_skipped]
        self.assertEqual(skipped, [p.path for p in PROBES])
        self.assertEqual(result.checks_run, [])

    def test_time_budget_skips_remaining_paths(self):
        clock = iter(range(0, 10_000, 30))
        with patch.object(AdminExposureScanner, "_clock", lambda self_: next(clock)):
            result = _scan(FakeSite())
        self.assertTrue(any("time budget" in s["reason"] for s in result.checks_skipped))
        self.assertLess(len(result.checks_run), len(PROBES))


class RegistrationTests(SimpleTestCase):
    def test_registered_as_active(self):
        cls = scanners.get("admin-exposure")
        self.assertIs(cls, AdminExposureScanner)
        self.assertTrue(cls.is_active)
        # Same class as exposed-files (task rule).
        self.assertEqual(cls.is_active, scanners.get("exposed-files").is_active)

    def test_finding_codes_match_panels(self):
        self.assertEqual(FINDING_CODES, sorted(f"admin-exposure.{c}" for c in PANELS))
        for panel in PANELS.values():
            self.assertIn(panel.severity, ("low", "medium"))


class PolicyTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="test-pass-1")

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_unverified_target_is_never_contacted(self):
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN)})
        with site, self.assertRaises(CommandError) as ctx:
            call_command("scan", "example.com", "--scanner", "admin-exposure",
                         "--user", "alice", stdout=io.StringIO())
        self.assertIn("verified ownership", str(ctx.exception))
        self.assertEqual(site.requests, [])
        self.assertFalse(Scan.objects.exists())

    @override_settings(ACTIVE_SCANS_ENABLED=False, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_when_active_scans_disabled(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="admin-exposure", user=self.user)
        site = FakeSite({"/wp-login.php": (200, {}, WP_LOGIN)})
        with site:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(site.requests, [])
        self.assertFalse(Finding.objects.filter(scan=scan).exists())

    def test_public_check_does_not_run_it(self):
        from apps.public import service

        self.assertNotIn("admin-exposure", service.passive_slugs())
        self.assertIn("tls-certificate", service.passive_slugs())
