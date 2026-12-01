"""Production branches of mercuryward/settings.py (DEBUG False).

Each case imports the settings in a fresh Python process with an exact
environment, so a value from the developer's shell or .env cannot leak in
(python-dotenv never overrides a variable that is set, even to "").
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parent.parent

GOOD_KEY = "k" * 20 + "Zq8-Rt2_Lm5xPw7Ny4Vb1Hc3Jd6Fg9Ks0Ae" + "x" * 10  # 65 chars, varied
assert len(GOOD_KEY) >= 50

# Every variable the settings read for these decisions; unset ones are "".
BASE_ENV = {
    "SECRET_KEY": "", "DEBUG": "", "ALLOWED_HOSTS": "", "WEB_CSRF_TRUSTED_ORIGINS": "",
    "ACTIVE_SCANS_ENABLED": "", "WEB_BEHIND_TLS_PROXY": "", "WEB_SSL_REDIRECT": "",
    "WEB_HSTS_INCLUDE_SUBDOMAINS": "", "WEB_SECURE_COOKIES": "",
    "WEB_EMAIL_BACKEND": "", "SENDGRID_API_KEY": "", "SENDGRID_API_URL": "", "MAIL_FROM": "",
    "WEB_DEFAULT_FROM_EMAIL": "", "DIAG_CLIENT_IP_ENABLED": "", "DATABASE_URL": "",
    "REDIS_URL": "", "WEB_CACHE_URL": "", "MW_IMAGE_VARIANT": "",
    "PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION": "", "BROWSER_SCANS": "", "BROWSER_REMOTE_URL": "",
    "BROWSER_REMOTE_TOKEN": "", "MW_ROLE": "",
}

PRODUCTION = {
    "DEBUG": "False",
    "SECRET_KEY": GOOD_KEY,
    "ALLOWED_HOSTS": "app.example.com",
    "WEB_CSRF_TRUSTED_ORIGINS": "https://app.example.com",
    "WEB_BEHIND_TLS_PROXY": "True",
    "WEB_SSL_REDIRECT": "True",
    "WEB_HSTS_INCLUDE_SUBDOMAINS": "True",
    "DATABASE_URL": "postgres://u:p@db.invalid:5432/mw",
    "REDIS_URL": "redis://redis.invalid:6379/0",
}

PRINT_SETTINGS = """
import json, django
django.setup()
from django.conf import settings as s
print(json.dumps({
    "debug": s.DEBUG,
    "allowed_hosts": s.ALLOWED_HOSTS,
    "csrf": s.CSRF_TRUSTED_ORIGINS,
    "active": s.ACTIVE_SCANS_ENABLED,
    "middleware": s.MIDDLEWARE,
    "staticfiles": s.STORAGES["staticfiles"]["BACKEND"],
    "email_backend": s.EMAIL_BACKEND,
    "from": s.DEFAULT_FROM_EMAIL,
    "diag": s.DIAG_CLIENT_IP_ENABLED,
    "ssl_redirect": s.SECURE_SSL_REDIRECT,
    "proxy_header": list(s.SECURE_PROXY_SSL_HEADER or []),
    "browser_scans": s.BROWSER_SCANS,
    "browser_remote_url": s.BROWSER_REMOTE_URL,
    "root_urlconf": s.ROOT_URLCONF,
}))
"""


def run_python(env_overrides, *args):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),
           "PYTHONDONTWRITEBYTECODE": "1", "DJANGO_SETTINGS_MODULE": "mercuryward.settings",
           **BASE_ENV, **env_overrides}
    return subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True,
                          text=True, timeout=120)


class ProductionSettingsTests(SimpleTestCase):
    def load(self, **overrides):
        result = run_python(overrides, "-c", PRINT_SETTINGS)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return json.loads(result.stdout.strip().splitlines()[-1])

    def assert_refused(self, message, **overrides):
        result = run_python(overrides, "-c", PRINT_SETTINGS)
        self.assertNotEqual(result.returncode, 0, "settings loaded but should be refused")
        self.assertIn("ImproperlyConfigured", result.stderr)
        self.assertIn(message, result.stderr)

    # --- start-up refusals ---------------------------------------------------

    def test_production_settings_load(self):
        loaded = self.load(**PRODUCTION)
        self.assertFalse(loaded["debug"])
        self.assertEqual(loaded["allowed_hosts"], ["app.example.com"])
        self.assertEqual(loaded["csrf"], ["https://app.example.com"])
        self.assertTrue(loaded["ssl_redirect"])
        self.assertEqual(loaded["proxy_header"], ["HTTP_X_FORWARDED_PROTO", "https"])

    def test_browser_scans_default_follows_the_image(self):
        # The browser-free image (Railway) offers no browser checks; the full image runs
        # them in the normal worker.
        self.assertEqual(self.load(**PRODUCTION, MW_IMAGE_VARIANT="app")["browser_scans"], "off")
        self.assertEqual(self.load(**PRODUCTION, MW_IMAGE_VARIANT="full")["browser_scans"], "local")
        self.assertEqual(self.load(**PRODUCTION)["browser_scans"], "local")

    def test_browser_scans_remote_mode(self):
        loaded = self.load(**PRODUCTION, MW_IMAGE_VARIANT="app", BROWSER_SCANS="Remote",
                           BROWSER_REMOTE_URL="https://browser.example.com/",
                           BROWSER_REMOTE_TOKEN="r" * 40)
        self.assertEqual(loaded["browser_scans"], "remote")
        self.assertEqual(loaded["browser_remote_url"], "https://browser.example.com")
        self.assertEqual(loaded["root_urlconf"], "mercuryward.urls")

    def test_browser_remote_url_must_be_https_and_token_long(self):
        self.assert_refused("BROWSER_REMOTE_URL must start with https://",
                            **PRODUCTION, BROWSER_REMOTE_URL="http://browser.example.com")
        self.assert_refused("BROWSER_REMOTE_TOKEN must be at least 32 characters",
                            **PRODUCTION, BROWSER_REMOTE_TOKEN="short")

    def test_unknown_browser_scans_value_is_refused(self):
        self.assert_refused('BROWSER_SCANS must be "local", "remote" or "off"',
                            **PRODUCTION, BROWSER_SCANS="queue")

    def test_browser_service_role_serves_only_its_urls(self):
        self.assert_refused("the browser service needs BROWSER_REMOTE_TOKEN",
                            **PRODUCTION, MW_ROLE="browser-service")
        loaded = self.load(**PRODUCTION, MW_ROLE="browser-service",
                           BROWSER_REMOTE_TOKEN="r" * 40, MW_IMAGE_VARIANT="full")
        self.assertEqual(loaded["root_urlconf"], "apps.browserd.urls")
        self.assertEqual(loaded["browser_scans"], "local")

    def test_missing_secret_key_is_refused(self):
        self.assert_refused("SECRET_KEY must be set", **{**PRODUCTION, "SECRET_KEY": ""})

    def test_development_keys_are_refused(self):
        for key in ("dev-secret-key-change-me-in-production",
                    "change-me-to-a-long-random-string",
                    "insecure-dev-key-do-not-use-in-production"):
            with self.subTest(key=key):
                self.assert_refused("development placeholder", **{**PRODUCTION, "SECRET_KEY": key})

    def test_weak_keys_are_refused(self):
        for key in ("short-key", "a" * 60, "django-insecure-" + GOOD_KEY):
            with self.subTest(key=key[:20]):
                self.assert_refused("too weak", **{**PRODUCTION, "SECRET_KEY": key})

    def test_missing_allowed_hosts_is_refused(self):
        self.assert_refused("ALLOWED_HOSTS must be set", **{**PRODUCTION, "ALLOWED_HOSTS": ""})
        self.assert_refused("ALLOWED_HOSTS must be set", **{**PRODUCTION, "ALLOWED_HOSTS": " , "})

    def test_wildcard_allowed_hosts_is_refused(self):
        self.assert_refused('must not contain "*"', **{**PRODUCTION, "ALLOWED_HOSTS": "*"})
        self.assert_refused('must not contain "*"',
                            **{**PRODUCTION, "ALLOWED_HOSTS": "app.example.com,*.example.com"})

    def test_missing_csrf_origins_is_refused(self):
        self.assert_refused("WEB_CSRF_TRUSTED_ORIGINS must be set",
                            **{**PRODUCTION, "WEB_CSRF_TRUSTED_ORIGINS": ""})

    def test_non_https_csrf_origin_is_refused(self):
        self.assert_refused("must start with https://",
                            **{**PRODUCTION, "WEB_CSRF_TRUSTED_ORIGINS": "http://app.example.com"})

    # --- production defaults -------------------------------------------------

    def test_active_scans_and_diag_page_are_off_by_default(self):
        loaded = self.load(**PRODUCTION)
        self.assertFalse(loaded["active"])
        self.assertFalse(loaded["diag"])

    def test_static_files_are_served_by_whitenoise(self):
        loaded = self.load(**PRODUCTION)
        middleware = loaded["middleware"]
        self.assertEqual(middleware[0], "apps.core.middleware.HealthzMiddleware")
        self.assertEqual(
            middleware.index("whitenoise.middleware.WhiteNoiseMiddleware"),
            middleware.index("django.middleware.security.SecurityMiddleware") + 1)
        self.assertEqual(loaded["staticfiles"],
                         "whitenoise.storage.CompressedManifestStaticFilesStorage")

    def test_email_uses_sendgrid_when_a_key_is_set(self):
        loaded = self.load(**PRODUCTION, SENDGRID_API_KEY="SG.placeholder",
                           MAIL_FROM="Mercury Ward <no-reply@example.com>")
        self.assertEqual(loaded["email_backend"], "apps.core.sendgrid.SendGridBackend")
        self.assertEqual(loaded["from"], "Mercury Ward <no-reply@example.com>")

    def test_email_falls_back_to_smtp_without_a_key(self):
        loaded = self.load(**PRODUCTION)
        self.assertEqual(loaded["email_backend"], "django.core.mail.backends.smtp.EmailBackend")

    def test_sendgrid_url_must_be_https(self):
        self.assert_refused("SENDGRID_API_URL must start with https://",
                            **{**PRODUCTION, "SENDGRID_API_URL": "http://api.sendgrid.com/v3/mail/send"})

    # --- development is unchanged --------------------------------------------

    def test_development_defaults_are_unchanged(self):
        loaded = self.load(DEBUG="True")
        self.assertTrue(loaded["debug"])
        self.assertEqual(loaded["allowed_hosts"], ["localhost", "127.0.0.1"])
        self.assertEqual(loaded["csrf"], [])
        self.assertNotIn("whitenoise.middleware.WhiteNoiseMiddleware", loaded["middleware"])
        self.assertEqual(loaded["staticfiles"],
                         "django.contrib.staticfiles.storage.StaticFilesStorage")
        self.assertEqual(loaded["email_backend"],
                         "django.core.mail.backends.filebased.EmailBackend")
        self.assertFalse(loaded["ssl_redirect"])

    def test_development_wildcard_host_still_allowed(self):
        loaded = self.load(DEBUG="True", ALLOWED_HOSTS="*")
        self.assertEqual(loaded["allowed_hosts"], ["*"])

    # --- Django's deploy check -----------------------------------------------

    def test_check_deploy_passes_without_warnings(self):
        result = run_python(PRODUCTION, "manage.py", "check", "--deploy", "--fail-level", "WARNING")
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        self.assertIn("no issues", result.stdout)

    def test_check_deploy_fails_when_email_confirmation_is_off(self):
        result = run_python({**PRODUCTION, "PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION": "False"},
                            "manage.py", "check", "--deploy", "--fail-level", "WARNING")
        self.assertNotEqual(result.returncode, 0, result.stdout[-2000:])
        self.assertIn("public.E001", result.stderr)
