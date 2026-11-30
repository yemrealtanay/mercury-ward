from django.test import TestCase, override_settings


class HealthzTest(TestCase):
    def test_healthz_returns_ok(self):
        response = self.client.get('/healthz')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        self.assertEqual(response["Cache-Control"], "no-store")

    def test_head_is_answered(self):
        self.assertEqual(self.client.head('/healthz').status_code, 200)


@override_settings(ALLOWED_HOSTS=["app.example.com"], SECURE_SSL_REDIRECT=True,
                   SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"))
class HealthzBehindRailwayTest(TestCase):
    """Railway's health check uses its own host name over plain HTTP."""

    def test_health_check_host_needs_no_allowed_hosts_entry(self):
        response = self.client.get('/healthz', HTTP_HOST='healthcheck.railway.app')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_plain_http_is_not_redirected(self):
        response = self.client.get('/healthz', HTTP_HOST='app.example.com')
        self.assertEqual(response.status_code, 200)

    def test_other_pages_still_check_the_host(self):
        response = self.client.get('/login/', HTTP_HOST='healthcheck.railway.app')
        self.assertEqual(response.status_code, 400)

    def test_other_pages_are_still_redirected_to_https(self):
        response = self.client.get('/login/', HTTP_HOST='app.example.com')
        self.assertEqual(response.status_code, 301)
        self.assertTrue(response["Location"].startswith("https://app.example.com/"))

    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def test_early_answer_keeps_the_security_headers(self):
        response = self.client.get('/healthz', HTTP_HOST='healthcheck.railway.app', secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Strict-Transport-Security"], "max-age=31536000")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", response["Content-Security-Policy"])

    def test_only_the_exact_path_is_answered_early(self):
        response = self.client.get('/healthz/extra', HTTP_HOST='healthcheck.railway.app')
        self.assertEqual(response.status_code, 400)

    def test_post_is_not_answered_early(self):
        response = self.client.post('/healthz', HTTP_HOST='healthcheck.railway.app')
        self.assertEqual(response.status_code, 400)
