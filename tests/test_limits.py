"""W-05: shared request limits, the client address and the login limits.

No network and no Redis: the test runner's cache is local memory
(``settings.TESTING``); a Redis outage is simulated by patching the cache.
"""

import json
import os
from unittest import mock

import dns.resolver
from django.conf import settings
from django.contrib.auth import SESSION_KEY, get_user_model
from django.core.cache import cache
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import resolve, reverse

from apps.core import clientip, ratelimit
from apps.scans.models import AuditLog, Scan
from apps.web import throttle, views
from apps.web.models import Domain
from mercuryward.settings import _cache_url

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"
PUBLIC_IP = "93.184.216.34"


def broken_cache():
    """Patch the cache so every call fails like an unreachable Redis."""
    from redis.exceptions import ConnectionError as RedisConnectionError

    error = RedisConnectionError("Connection refused")
    patcher = mock.patch.multiple(
        cache, add=mock.Mock(side_effect=error), incr=mock.Mock(side_effect=error),
        get=mock.Mock(side_effect=error), get_many=mock.Mock(side_effect=error),
        delete=mock.Mock(side_effect=error))
    return patcher


class CacheSettingsTests(SimpleTestCase):
    def test_tests_use_local_memory(self):
        self.assertTrue(settings.TESTING)
        self.assertEqual(settings.CACHES["default"]["BACKEND"],
                         "django.core.cache.backends.locmem.LocMemCache")

    def test_cache_uses_database_1_of_the_broker_server(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WEB_CACHE_URL", None)
            self.assertEqual(_cache_url("redis://redis:6379/0"), "redis://redis:6379/1")
            self.assertEqual(_cache_url("rediss://default:pw@host.example:6380"),
                             "rediss://default:pw@host.example:6380/1")

    def test_explicit_cache_url_wins(self):
        with mock.patch.dict(os.environ, {"WEB_CACHE_URL": "redis://cache:6379/4"}):
            self.assertEqual(_cache_url("redis://redis:6379/0"), "redis://cache:6379/4")


class RateLimitTests(SimpleTestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_hit_counts_up_to_the_limit(self):
        results = [ratelimit.hit("t", "a", limit=3, window=60) for _ in range(5)]
        self.assertEqual(results, [True, True, True, False, False])
        # Refused uses are taken back, so the count stays at the limit.
        self.assertEqual(ratelimit.current("t", "a"), 3)

    def test_amount_counts_several_uses_at_once(self):
        self.assertTrue(ratelimit.hit("t", "a", limit=10, window=60, amount=7))
        self.assertFalse(ratelimit.hit("t", "a", limit=10, window=60, amount=4))
        self.assertTrue(ratelimit.hit("t", "a", limit=10, window=60, amount=3))

    def test_consume_is_all_or_nothing(self):
        rules = [ratelimit.Rule("first", ("x",), 10, 60), ratelimit.Rule("second", ("y",), 1, 60)]
        self.assertIsNone(ratelimit.consume(rules))
        self.assertEqual(ratelimit.consume(rules), "second")
        self.assertEqual(ratelimit.current("first", "x"), 1)  # the refused use was given back

    def test_keys_hold_no_plain_values(self):
        key = ratelimit.key("scan-ip", "203.0.113.7", "alice@example.com")
        self.assertNotIn("203.0.113.7", key)
        self.assertNotIn("alice", key)
        self.assertEqual(key, ratelimit.key("scan-ip", " 203.0.113.7 ", "ALICE@example.com"))

    def test_store_down_refuses(self):
        with broken_cache(), self.assertLogs("apps.core.ratelimit", "WARNING"):
            self.assertFalse(ratelimit.hit("t", "a", limit=3, window=60))
            self.assertEqual(ratelimit.allow_scans(user_id=1, hostname=HOST, ip="203.0.113.7"),
                             ratelimit.UNAVAILABLE)


class ClientIpTests(SimpleTestCase):
    def request(self, remote="198.51.100.10", forwarded=None):
        meta = {"REMOTE_ADDR": remote}
        if forwarded is not None:
            meta["HTTP_X_FORWARDED_FOR"] = forwarded
        return RequestFactory().get("/", **meta)

    def test_header_ignored_without_trusted_proxies(self):
        with override_settings(WEB_TRUSTED_PROXY_HOPS=0):
            self.assertEqual(clientip.client_ip(self.request(forwarded="1.2.3.4")),
                             "198.51.100.10")

    @override_settings(WEB_TRUSTED_PROXY_HOPS=1)
    def test_one_proxy_takes_the_rightmost_entry(self):
        # The client wrote "1.2.3.4"; our proxy appended the real address.
        request = self.request(forwarded="1.2.3.4, 203.0.113.7")
        self.assertEqual(clientip.client_ip(request), "203.0.113.7")

    @override_settings(WEB_TRUSTED_PROXY_HOPS=2)
    def test_two_proxies(self):
        request = self.request(forwarded="1.2.3.4, 203.0.113.7, 10.0.0.2")
        self.assertEqual(clientip.client_ip(request), "203.0.113.7")

    @override_settings(WEB_TRUSTED_PROXY_HOPS=2)
    def test_too_few_entries_falls_back_to_remote_addr(self):
        self.assertEqual(clientip.client_ip(self.request(forwarded="203.0.113.7")),
                         "198.51.100.10")

    @override_settings(WEB_TRUSTED_PROXY_HOPS=1)
    def test_garbage_falls_back_to_remote_addr(self):
        for value in ["not-an-ip", "", " , ", "203.0.113.7.1"]:
            self.assertEqual(clientip.client_ip(self.request(forwarded=value)),
                             "198.51.100.10", value)

    @override_settings(WEB_TRUSTED_PROXY_HOPS=1)
    def test_ports_and_ipv6(self):
        self.assertEqual(clientip.client_ip(self.request(forwarded="203.0.113.7:5123")),
                         "203.0.113.7")
        self.assertEqual(clientip.client_ip(self.request(forwarded="[2001:db8:1:2::5]:443")),
                         "2001:db8:1:2::/64")
        self.assertEqual(clientip.client_ip(self.request(forwarded="::ffff:203.0.113.7")),
                         "203.0.113.7")

    def test_ipv6_counted_per_64(self):
        a = clientip.client_ip(self.request(remote="2001:db8:1:2::5"))
        b = clientip.client_ip(self.request(remote="2001:db8:1:2:ffff::9"))
        self.assertEqual(a, b)

    def test_no_address(self):
        self.assertEqual(clientip.client_ip(self.request(remote="")), clientip.UNKNOWN)


class ScanLimitWebTests(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        for user in (self.alice, self.bob):
            Domain.objects.create(user=user, hostname=HOST)
        patches = [
            mock.patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP]),
            mock.patch("apps.web.domains.enqueue_scan"),
            mock.patch("apps.web.domains._lookup_zone_ns", return_value=(HOST, [])),
            mock.patch("apps.scans.verification._lookup_txt",
                       side_effect=dns.resolver.NXDOMAIN()),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        cache.clear()

    def client_for(self, user, ip="198.51.100.10"):
        client = self.client_class(REMOTE_ADDR=ip)
        client.force_login(user)
        return client

    def start(self, client, slug):
        return client.post(reverse("web:domain-check-start", args=[HOST, slug]), follow=True)

    @override_settings(SCAN_LIMIT_PER_TARGET=2)
    def test_per_target_limit_spans_accounts(self):
        alice, bob = self.client_for(self.alice), self.client_for(self.bob, ip="203.0.113.9")
        self.start(alice, "http-headers")
        self.start(bob, "http-headers")
        response = self.start(bob, "cookie-flags")
        self.assertContains(response, "checked many times in the last hour")
        self.assertEqual(Scan.objects.count(), 2)

    @override_settings(SCAN_LIMIT_PER_IP=1)
    def test_per_ip_limit_spans_accounts(self):
        self.start(self.client_for(self.alice), "http-headers")
        response = self.start(self.client_for(self.bob), "http-headers")
        self.assertContains(response, "from your network")
        self.assertEqual(Scan.objects.count(), 1)

    @override_settings(SCAN_LIMIT_PER_USER=1)
    def test_per_user_limit(self):
        alice = self.client_for(self.alice)
        self.start(alice, "http-headers")
        response = self.start(alice, "cookie-flags")
        self.assertContains(response, "maximum number of checks for this hour")
        self.assertEqual(Scan.objects.count(), 1)

    @override_settings(SCAN_LIMIT_PER_USER=5)
    def test_quick_check_counts_every_scan(self):
        alice = self.client_for(self.alice)
        response = alice.post(reverse("web:domain-quick-check", args=[HOST]), follow=True)
        self.assertContains(response, "maximum number of checks for this hour")
        self.assertEqual(Scan.objects.count(), 0)
        # Nothing was used up by the refused quick check.
        self.assertEqual(ratelimit.current("scan-user", self.alice.pk), 0)

    def test_store_down_refuses_scans(self):
        alice = self.client_for(self.alice)
        with broken_cache(), self.assertLogs("apps.core.ratelimit", "WARNING"):
            response = alice.post(reverse("web:domain-check-start", args=[HOST, "http-headers"]))
        self.assertEqual(Scan.objects.count(), 0)
        self.assertEqual(response.status_code, 302)


@override_settings(SCAN_API_REQUIRE_AUTH=True, SCAN_LIMIT_PER_TARGET=1)
class ScanLimitApiTests(TestCase):
    def setUp(self):
        cache.clear()
        self.alice = get_user_model().objects.create_user("alice", password=PASSWORD)
        self.client.force_login(self.alice)
        patcher = mock.patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP])
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        cache.clear()

    def post(self):
        with mock.patch("apps.scans.tasks.run_scan.delay"), \
                self.captureOnCommitCallbacks(execute=True):
            return self.client.post(
                "/api/scans/", content_type="application/json",
                data=json.dumps({"scanner": "http-headers",
                                 "target": {"kind": "domain", "value": HOST}}))

    def test_api_shares_the_limit_and_answers_429(self):
        self.assertEqual(self.post().status_code, 202)
        response = self.post()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(Scan.objects.count(), 1)
        rejected = AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED).get()
        self.assertIn("HTTP 429", rejected.detail)
        self.assertEqual(rejected.target_value, HOST)

    def test_url_and_domain_count_as_one_target(self):
        self.assertEqual(self.post().status_code, 202)
        with mock.patch("apps.scans.tasks.run_scan.delay"):
            response = self.client.post(
                "/api/scans/", content_type="application/json",
                data=json.dumps({"scanner": "http-headers",
                                 "target": {"kind": "url", "value": f"https://{HOST}/about"}}))
        self.assertEqual(response.status_code, 429)


class LoginTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.staff = User.objects.create_user("root", password=PASSWORD, is_staff=True,
                                              is_superuser=True)

    def tearDown(self):
        cache.clear()

    def web_login(self, username="alice", password=PASSWORD, ip="198.51.100.10", **extra):
        client = self.client_class(REMOTE_ADDR=ip, **extra)
        response = client.post(reverse("web:login"),
                               {"username": username, "password": password})
        return client, response

    def admin_login(self, username="root", password=PASSWORD, ip="198.51.100.10", client=None):
        client = client or self.client_class(REMOTE_ADDR=ip)
        response = client.post(reverse("admin:login"),
                               {"username": username, "password": password,
                                "next": reverse("admin:index")})
        return client, response


@override_settings(WEB_LOGIN_MAX_FAILURES=50, WEB_LOGIN_MAX_FAILURES_PER_IP=3)
class LoginIpLimitTests(LoginTestCase):
    def test_failures_on_many_accounts_lock_the_address(self):
        for name in ["a1", "a2", "a3"]:
            self.web_login(username=name, password="wrong")
        client, response = self.web_login()
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "from your network", status_code=429)
        self.assertNotIn(SESSION_KEY, client.session)

    def test_other_address_still_works(self):
        for name in ["a1", "a2", "a3"]:
            self.web_login(username=name, password="wrong")
        client, _ = self.web_login(ip="203.0.113.9")
        self.assertIn(SESSION_KEY, client.session)

    def test_spoofed_header_is_ignored_without_trusted_proxy(self):
        for i in range(3):
            self.web_login(username=f"a{i}", password="wrong",
                           HTTP_X_FORWARDED_FOR=f"10.9.9.{i}")
        _, response = self.web_login(HTTP_X_FORWARDED_FOR="10.9.9.200")
        self.assertEqual(response.status_code, 429)

    def test_success_does_not_clear_the_address_count(self):
        for name in ["a1", "a2"]:
            self.web_login(username=name, password="wrong")
        self.web_login()
        self.assertEqual(throttle.ip_failures("198.51.100.10"), 2)


@override_settings(WEB_LOGIN_MAX_FAILURES=3)
class AdminLoginLimitTests(LoginTestCase):
    def test_admin_login_url_is_ours(self):
        self.assertIs(resolve(reverse("admin:login")).func.view_class, views.AdminLoginView)

    def test_admin_page_renders_and_staff_can_log_in(self):
        response = self.client.get(reverse("admin:login"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "admin/login.html")
        client, response = self.admin_login()
        self.assertRedirects(response, reverse("admin:index"), fetch_redirect_response=False)
        self.assertIn(SESSION_KEY, client.session)
        # Logged-in staff visiting the login page go to the index.
        self.assertRedirects(client.get(reverse("admin:login")), reverse("admin:index"),
                             fetch_redirect_response=False)

    def test_non_staff_cannot_log_in_to_admin(self):
        client, response = self.admin_login(username="alice")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(SESSION_KEY, client.session)
        self.assertEqual(throttle.failures("alice"), 1)

    def test_locked_after_max_failures_even_with_right_password(self):
        for _ in range(3):
            self.admin_login(password="wrong")
        client, response = self.admin_login()
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "Too many failed attempts", status_code=429)
        self.assertNotIn(SESSION_KEY, client.session)

    def test_web_and_admin_share_the_username_counter(self):
        self.web_login(username="root", password="wrong")
        self.web_login(username="root", password="wrong")
        self.admin_login(password="wrong")
        _, response = self.admin_login()
        self.assertEqual(response.status_code, 429)
        _, response = self.web_login(username="root")
        self.assertEqual(response.status_code, 429)

    def test_locked_attempt_does_not_check_the_password(self):
        for _ in range(3):
            self.admin_login(password="wrong")
        with mock.patch("django.contrib.auth.forms.authenticate") as auth:
            self.admin_login()
        auth.assert_not_called()

    def test_store_down_refuses_login(self):
        with broken_cache(), self.assertLogs("apps.web.auth", "WARNING"):
            client, response = self.admin_login()
            self.assertEqual(response.status_code, 503)
            self.assertContains(response, "temporarily unavailable", status_code=503)
            client, response = self.web_login()
            self.assertEqual(response.status_code, 503)
        self.assertNotIn(SESSION_KEY, client.session)

    def test_failures_are_not_logged_with_password(self):
        with self.assertLogs("apps.web.auth", "INFO") as logs:
            self.admin_login(password="s3cret-guess")
        self.assertNotIn("s3cret-guess", "\n".join(logs.output))
