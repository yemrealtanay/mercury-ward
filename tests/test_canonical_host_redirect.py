"""www. and the bare domain are sent to PUBLIC_SITE_URL before the host check."""

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings

from apps.core.middleware import canonical_redirect

SITE = "https://app.mercuryward.co.uk"

PRODUCTION_LIKE = dict(
    ALLOWED_HOSTS=["app.mercuryward.co.uk"],
    PUBLIC_SITE_URL=SITE,
    WEB_REDIRECT_HOSTS=[],
    SECURE_SSL_REDIRECT=True,
    SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"),
    DEBUG=False,
)


class MiddlewareOrderTest(SimpleTestCase):
    def test_redirect_runs_before_security_middleware(self):
        order = list(settings.MIDDLEWARE)
        self.assertEqual(order[0], "apps.core.middleware.CanonicalHostRedirectMiddleware")
        self.assertLess(order.index("apps.core.middleware.CanonicalHostRedirectMiddleware"),
                        order.index("django.middleware.security.SecurityMiddleware"))


@override_settings(**PRODUCTION_LIKE)
class CanonicalHostRedirectTest(TestCase):
    def test_www_is_redirected_with_path_and_query(self):
        response = self.client.get("/check/?a=1&b=two", HTTP_HOST="www.mercuryward.co.uk",
                                   secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/check/?a=1&b=two")

    def test_bare_domain_is_redirected(self):
        response = self.client.get("/", HTTP_HOST="mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/")

    def test_host_with_port_and_upper_case(self):
        response = self.client.get("/login/", HTTP_HOST="WWW.Mercuryward.co.uk:443",
                                   secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/login/")

    def test_trailing_dot(self):
        response = self.client.get("/", HTTP_HOST="www.mercuryward.co.uk.", secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/")

    def test_plain_http_goes_straight_to_the_https_site(self):
        # Without the redirect SecurityMiddleware would answer this one 400
        # (its SSL redirect calls get_host()).
        response = self.client.get("/privacy/?x=1", HTTP_HOST="www.mercuryward.co.uk")
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/privacy/?x=1")

    def test_post_is_redirected_too(self):
        response = self.client.post("/check/", HTTP_HOST="mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/check/")

    def test_target_never_comes_from_the_request(self):
        response = self.client.get("/x", HTTP_HOST="www.mercuryward.co.uk",
                                   HTTP_X_FORWARDED_HOST="evil.example", secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/x")

    def test_own_host_is_served_normally(self):
        response = self.client.get("/healthz", HTTP_HOST="app.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 200)
        response = self.client.get("/login/", HTTP_HOST="app.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 200)

    def test_own_host_over_http_still_gets_the_ssl_redirect(self):
        response = self.client.get("/login/", HTTP_HOST="app.mercuryward.co.uk")
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/login/")

    def test_unknown_hosts_still_get_400(self):
        for host in ("evil.example", "other.mercuryward.co.uk", "wwwmercuryward.co.uk",
                     "mercuryward.co.uk.evil.example", "www.mercuryward.co.uk@evil.example"):
            with self.subTest(host=host):
                response = self.client.get("/login/", HTTP_HOST=host, secure=True)
                self.assertEqual(response.status_code, 400)

    def test_unknown_host_over_http_still_gets_400(self):
        response = self.client.get("/login/", HTTP_HOST="evil.example")
        self.assertEqual(response.status_code, 400)

    def test_missing_host_header_is_not_redirected(self):
        response = self.client.get("/login/", HTTP_HOST="", secure=True)
        self.assertEqual(response.status_code, 400)

    def test_railway_health_check_is_unaffected(self):
        response = self.client.get("/healthz", HTTP_HOST="healthcheck.railway.app")
        self.assertEqual(response.status_code, 200)

    @override_settings(WEB_REDIRECT_HOSTS=["old.example.com", "APP.mercuryward.co.uk"])
    def test_explicit_list_replaces_the_default(self):
        response = self.client.get("/a", HTTP_HOST="old.example.com", secure=True)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], SITE + "/a")
        # Not listed any more: back to the host check.
        response = self.client.get("/login/", HTTP_HOST="www.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 400)
        # The target's own host is dropped from the list: no loop.
        response = self.client.get("/login/", HTTP_HOST="app.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 200)

    @override_settings(PUBLIC_SITE_URL="https://mercuryward-web.up.railway.app")
    def test_no_redirect_for_a_railway_app_site(self):
        response = self.client.get("/login/", HTTP_HOST="www.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 400)

    @override_settings(PUBLIC_SITE_URL="")
    def test_no_redirect_without_public_site_url(self):
        response = self.client.get("/login/", HTTP_HOST="www.mercuryward.co.uk", secure=True)
        self.assertEqual(response.status_code, 400)


@override_settings(WEB_REDIRECT_HOSTS=[], DEBUG=False)
class RedirectHostsTest(SimpleTestCase):
    def hosts(self, site, configured=None):
        with override_settings(PUBLIC_SITE_URL=site, WEB_REDIRECT_HOSTS=configured or []):
            return canonical_redirect()

    def test_default_from_the_root_domain(self):
        self.assertEqual(self.hosts(SITE),
                         (SITE, frozenset({"mercuryward.co.uk", "www.mercuryward.co.uk"})))

    def test_default_for_a_com_site(self):
        self.assertEqual(self.hosts("https://app.example.com")[1],
                         frozenset({"example.com", "www.example.com"}))

    def test_own_host_is_never_listed(self):
        self.assertEqual(self.hosts("https://www.example.com")[1], frozenset({"example.com"}))
        self.assertEqual(self.hosts("https://example.com")[1], frozenset({"www.example.com"}))
        self.assertEqual(self.hosts(SITE, ["app.mercuryward.co.uk:443"])[1], frozenset())

    def test_explicit_entries_are_normalised(self):
        self.assertEqual(self.hosts(SITE, [" WWW.Example.org. ", "*.example.org", "x:8080"])[1],
                         frozenset({"www.example.org", "x"}))

    def test_off_for_shared_missing_or_plain_http_site(self):
        for site in ("", "https://web.up.railway.app", "https://x.railway.app",
                     "http://app.mercuryward.co.uk", "https://app.mercuryward.co.uk/path"):
            with self.subTest(site=site):
                self.assertEqual(self.hosts(site), ("", frozenset()))

    @override_settings(DEBUG=True)
    def test_local_development_site_has_no_redirect_hosts(self):
        self.assertEqual(self.hosts("http://localhost:8000")[1], frozenset())
        self.assertEqual(self.hosts("http://127.0.0.1:8000")[1], frozenset())
