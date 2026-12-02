"""W-01: web skeleton, login/logout and our own security headers.

No network access: the http-headers scanner's pure analysis function is run
on the responses of our own pages.
"""

import re

from django.contrib.auth import SESSION_KEY, get_user_model
from django.contrib.staticfiles import finders
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from apps.web import throttle
from apps.web.middleware import CONTENT_SECURITY_POLICY
from scanners.http_headers import check_headers

PASSWORD = "correct horse battery staple 42"
MENU_PAGES = ["web:domains", "web:checks", "web:reports", "web:scans", "web:audit"]


class WebTestCase(TestCase):
    def setUp(self):
        cache.clear()
        self.user = get_user_model().objects.create_user("alice", password=PASSWORD)

    def tearDown(self):
        cache.clear()

    def login_post(self, client=None, username="alice", password=PASSWORD, **extra):
        client = client or self.client
        data = {"username": username, "password": password, **extra}
        return client.post(reverse("web:login"), data)


class OwnHeadersPassOwnScannerTests(WebTestCase):
    """Our pages must produce no finding from our own http-headers checks."""

    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def assert_clean(self, path):
        response = self.client.get(path, secure=True)
        self.assertLess(response.status_code, 400, path)
        findings = check_headers(dict(response.headers.items()), url=f"https://testserver{path}")
        self.assertEqual([f.code for f in findings], [], path)
        return response

    def test_login_page_is_clean(self):
        self.assert_clean(reverse("web:login"))

    def test_logged_in_pages_are_clean(self):
        self.client.force_login(self.user)
        for name in ["web:home", *MENU_PAGES]:
            self.assert_clean(reverse(name))

    def test_redirect_and_healthz_and_api_are_clean(self):
        self.assert_clean(reverse("web:home"))  # 302 to the public check
        self.assert_clean("/healthz")

    def test_expected_header_values(self):
        with override_settings(SECURE_HSTS_SECONDS=31536000):
            response = self.client.get(reverse("web:login"), secure=True)
        self.assertEqual(response.headers["Content-Security-Policy"], CONTENT_SECURITY_POLICY)
        self.assertIn("frame-ancestors 'none'", CONTENT_SECURITY_POLICY)
        self.assertIn("object-src 'none'", CONTENT_SECURITY_POLICY)
        self.assertNotIn("unsafe-inline", CONTENT_SECURITY_POLICY)
        self.assertNotIn("unsafe-eval", CONTENT_SECURITY_POLICY)
        self.assertEqual(response.headers["Strict-Transport-Security"], "max-age=31536000")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")
        self.assertIn("Permissions-Policy", response.headers)

    def test_hsts_only_on_https(self):
        with override_settings(SECURE_HSTS_SECONDS=31536000):
            response = self.client.get(reverse("web:login"))
        self.assertNotIn("Strict-Transport-Security", response.headers)

    def test_hsts_default_is_one_year_outside_debug(self):
        # Pure function: the test runner forces settings.DEBUG off, but the
        # setting itself was computed at import time from the DEBUG env var.
        from mercuryward.settings import _hsts_default

        self.assertEqual(_hsts_default(False), 31536000)
        self.assertEqual(_hsts_default(True), 0)

    def test_view_can_keep_its_own_policy(self):
        from django.http import HttpResponse

        from apps.web.middleware import SecurityHeadersMiddleware

        def view(request):
            response = HttpResponse("ok")
            response.headers["Content-Security-Policy"] = "default-src 'none'"
            return response

        response = SecurityHeadersMiddleware(view)(None)
        self.assertEqual(response.headers["Content-Security-Policy"], "default-src 'none'")


class NoInlineCodeTests(WebTestCase):
    """The CSP blocks inline script and style, so pages must not rely on them."""

    INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I)
    STYLE_ATTR = re.compile(r"\sstyle\s*=", re.I)
    STYLE_TAG = re.compile(r"<style\b", re.I)
    HANDLER_ATTR = re.compile(r"\son[a-z]+\s*=", re.I)
    # Resources only (src=, <link href=); a plain <a href> to a reference page is fine.
    EXTERNAL = re.compile(
        r"""(?:\bsrc\s*=\s*["'](?:https?:)?//|<link\b[^>]*\bhref\s*=\s*["'](?:https?:)?//)""",
        re.I)

    def check_page(self, html, name):
        self.assertIsNone(self.INLINE_SCRIPT.search(html), name)
        self.assertIsNone(self.STYLE_ATTR.search(html), name)
        self.assertIsNone(self.STYLE_TAG.search(html), name)
        self.assertIsNone(self.HANDLER_ATTR.search(html), name)
        self.assertIsNone(self.EXTERNAL.search(html), f"{name}: third-party resource")

    def test_pages_have_no_inline_code_or_third_party_resources(self):
        self.check_page(self.client.get(reverse("web:login")).content.decode(), "login")
        self.client.force_login(self.user)
        for name in ["web:home", *MENU_PAGES]:
            self.check_page(self.client.get(reverse(name)).content.decode(), name)

    def test_css_loads_no_third_party_resources(self):
        path = finders.find("web/css/app.css")
        self.assertIsNotNone(path)
        with open(path, encoding="utf-8") as fh:
            css = fh.read()
        self.assertNotRegex(css, r"url\(\s*[\"']?(?:https?:)?//")
        self.assertNotIn("@import", css)

    def test_self_hosted_fonts_and_licences_exist(self):
        for name in [
            "inter-latin-400-normal.woff2",
            "inter-latin-500-normal.woff2",
            "inter-latin-600-normal.woff2",
            "poppins-latin-500-normal.woff2",
            "poppins-latin-600-normal.woff2",
            "poppins-latin-700-normal.woff2",
            "LICENSE.Inter.txt",
            "LICENSE.Poppins.txt",
        ]:
            self.assertIsNotNone(finders.find(f"web/fonts/{name}"), name)


class AccessTests(WebTestCase):
    def test_anonymous_users_are_sent_to_login(self):
        for name in MENU_PAGES:
            url = reverse(name)
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, name)
            self.assertEqual(response["Location"], f"{reverse('web:login')}?next={url}")

    def test_anonymous_home_goes_to_the_public_check(self):
        # / is the address people type: visitors get the public check, not a sign-in form.
        response = self.client.get(reverse("web:home"))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("public:check"))

    def test_menu_is_shown_with_active_page(self):
        self.client.force_login(self.user)
        # W-08: three plain menu items; the technical lists are footer links.
        html = self.client.get(reverse("web:checks")).content.decode()
        for label in ["My websites", "Results", "Reports", "Activity log", "Single checks"]:
            self.assertIn(f">{label}</a>", html)
        for label in ["Domains", "Scans", "Audit log"]:
            self.assertNotIn(f">{label}</a>", html)
        self.assertIn(f'href="{reverse("web:checks")}" aria-current="page"', html)
        html = self.client.get(reverse("web:scans")).content.decode()
        self.assertIn(f'href="{reverse("web:scans")}" aria-current="page"', html)

    def test_menu_is_hidden_on_login_page(self):
        html = self.client.get(reverse("web:login")).content.decode()
        self.assertNotIn(">Activity log</a>", html)
        self.assertNotIn(">My websites</a>", html)

    def test_home_sends_signed_in_users_to_their_websites(self):
        from apps.web.models import Domain

        bob = get_user_model().objects.create_user("bob", password=PASSWORD)
        Domain.objects.create(user=bob, hostname="example.com")
        self.client.force_login(self.user)
        response = self.client.get(reverse("web:home"))
        self.assertRedirects(response, reverse("web:domains"))
        self.assertNotContains(self.client.get(reverse("web:domains")), "example.com")

    def test_brand_name_is_two_words(self):
        # The brand is "Mercury Ward" (two words), the same spelling as the reports
        # and Iceberg's repo; the old one-word spelling must not come back.
        pages = [self.client.get(reverse("web:login"))]
        self.client.force_login(self.user)
        pages += [self.client.get(reverse(name)) for name in MENU_PAGES]
        for response in pages:
            name = response.request["PATH_INFO"]
            self.assertEqual(response.status_code, 200, name)
            html = response.content.decode()
            self.assertIn("Mercury Ward", html, name)
            self.assertNotIn("Mercuryward", html, name)

    def test_static_files_are_served_in_development(self):
        # runserver serves static files with DEBUG on; this only checks the finder.
        self.assertIsNotNone(finders.find("web/img/mark.svg"))


class LoginTests(WebTestCase):
    def test_login_page_has_csrf_token(self):
        html = self.client.get(reverse("web:login")).content.decode()
        self.assertIn('name="csrfmiddlewaretoken"', html)

    def test_login_without_csrf_token_is_refused(self):
        client = Client(enforce_csrf_checks=True)
        response = self.login_post(client)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(SESSION_KEY, client.session)

    def test_successful_login_redirects_to_dashboard(self):
        response = self.login_post()
        self.assertRedirects(response, reverse("web:domains"))
        self.assertEqual(int(self.client.session[SESSION_KEY]), self.user.pk)

    def test_session_key_is_rotated_on_login(self):
        self.client.get(reverse("web:login"))
        session = self.client.session
        session["probe"] = "1"
        session.save()
        before = session.session_key
        self.login_post()
        self.assertNotEqual(self.client.session.session_key, before)

    def test_wrong_password_gives_generic_error(self):
        response = self.login_post(password="wrong")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(SESSION_KEY, self.client.session)
        self.assertContains(response, "Please enter a correct username and password")
        unknown = self.login_post(username="nobody", password="wrong")
        self.assertContains(unknown, "Please enter a correct username and password")

    def test_inactive_user_cannot_log_in(self):
        self.user.is_active = False
        self.user.save()
        self.login_post()
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_next_on_this_site_is_followed(self):
        response = self.login_post(next=reverse("web:scans"))
        self.assertRedirects(response, reverse("web:scans"))

    def test_next_to_another_site_is_ignored(self):
        for target in [
            "https://evil.example/",
            "//evil.example/",
            "/\\evil.example/",
            "https:evil.example",
            "javascript:alert(1)",
        ]:
            self.client.logout()
            response = self.login_post(next=target)
            self.assertEqual(response.status_code, 302, target)
            self.assertEqual(response["Location"], reverse("web:domains"), target)

    def test_logged_in_user_visiting_login_is_redirected(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("web:login"))
        self.assertRedirects(response, reverse("web:domains"))

    def test_password_is_never_logged(self):
        with self.assertLogs("apps.web.auth", level="INFO") as logs:
            self.login_post(password="wrong-Secret-123")
            self.login_post()
        output = "\n".join(logs.output)
        self.assertNotIn("wrong-Secret-123", output)
        self.assertNotIn(PASSWORD, output)

    def test_session_cookie_flags(self):
        with override_settings(SESSION_COOKIE_SECURE=True):
            response = self.login_post()
        cookie = response.cookies["sessionid"]
        self.assertTrue(cookie["httponly"])
        self.assertTrue(cookie["secure"])
        self.assertEqual(cookie["samesite"], "Lax")


class LogoutTests(WebTestCase):
    def test_logout_by_get_is_not_allowed(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("web:logout"))
        self.assertEqual(response.status_code, 405)
        self.assertIn(SESSION_KEY, self.client.session)

    def test_logout_without_csrf_token_is_refused(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        response = client.post(reverse("web:logout"))
        self.assertEqual(response.status_code, 403)
        self.assertIn(SESSION_KEY, client.session)

    def test_logout_by_post_with_token(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        page = client.get(reverse("web:domains"))
        token = page.context["csrf_token"]
        response = client.post(reverse("web:logout"), {"csrfmiddlewaretoken": str(token)})
        self.assertRedirects(response, reverse("web:login"), fetch_redirect_response=False)
        self.assertNotIn(SESSION_KEY, client.session)
        self.assertEqual(client.get(reverse("web:home")).status_code, 302)


@override_settings(WEB_LOGIN_MAX_FAILURES=3, WEB_LOGIN_LOCKOUT_SECONDS=900)
class LoginThrottleTests(WebTestCase):
    def fail(self, n, username="alice"):
        for _ in range(n):
            self.login_post(username=username, password="wrong")

    def test_locked_after_max_failures_even_with_right_password(self):
        self.fail(3)
        response = self.login_post()
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "Too many failed attempts", status_code=429)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_below_limit_right_password_works_and_resets(self):
        self.fail(2)
        self.login_post()
        self.assertIn(SESSION_KEY, self.client.session)
        self.assertEqual(throttle.failures("alice"), 0)

    def test_lock_is_per_username_and_case_insensitive(self):
        get_user_model().objects.create_user("bob", password=PASSWORD)
        self.fail(3, username="Alice ")
        self.assertTrue(throttle.is_locked("alice"))
        self.login_post(username="bob")
        self.assertIn(SESSION_KEY, self.client.session)

    def test_unknown_usernames_are_limited_too(self):
        self.fail(3, username="nobody")
        response = self.login_post(username="nobody", password="wrong")
        self.assertEqual(response.status_code, 429)

    def test_lock_ends_when_window_expires(self):
        self.fail(3)
        cache.clear()  # what the cache timeout does after WEB_LOGIN_LOCKOUT_SECONDS
        self.login_post()
        self.assertIn(SESSION_KEY, self.client.session)

    def test_locked_attempt_does_not_check_the_password(self):
        from unittest import mock

        self.fail(3)
        with mock.patch("django.contrib.auth.forms.authenticate") as auth:
            self.login_post()
        auth.assert_not_called()

    def test_cache_key_does_not_contain_the_username(self):
        self.assertNotIn("alice", throttle._key("alice"))
