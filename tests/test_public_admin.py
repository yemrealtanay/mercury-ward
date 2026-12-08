"""Admin list of free check requests and the admin behind a TLS proxy.

No network: records are created directly, nothing is scanned or sent.
"""

import re

from django.contrib import admin
from django.contrib.auth import SESSION_KEY, get_user_model
from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.public.admin import NO_CONSENT_WARNING
from apps.public.models import PublicLead, PublicScanRequest
from apps.scans.models import Finding, Scan, Target

TOKEN_HASH = "e3" * 32
DEMO = "demo@showcase.example.co.uk"
QUIET = "quiet@other.example.co.uk"
PASSWORD = "admin-test-password-0f3a9c"


def make_request(email, hostname, *, consent, company="", full_name="", **extra):
    now = timezone.now()
    values = dict(email=email, hostname=hostname, company=company, full_name=full_name,
                  consent_version="2026-12", authorised_at=now, contact_consent=consent,
                  contact_consent_at=now if consent else None)
    values.update(extra)
    return PublicScanRequest.objects.create(**values)


class RequestAdminTests(TestCase):
    def setUp(self):
        cache.clear()
        users = get_user_model()
        self.superuser = users.objects.create_superuser("iceberg", password=PASSWORD)
        self.member = users.objects.create_user("member", password=PASSWORD)
        now = timezone.now()
        self.demo = make_request(
            DEMO, "showcase.example.co.uk", consent=True, company="Showcase Ltd",
            full_name="Demo Person", status=PublicScanRequest.Status.REPORTED, light="amber",
            confirmed_at=now, finished_at=now)
        self.quiet = make_request(
            QUIET, "other.example.co.uk", consent=False, company="Quiet Ltd",
            full_name="Quiet Person", confirm_token_hash=TOKEN_HASH, confirm_expires_at=now)
        target = Target.objects.create(name="showcase", value="https://showcase.example.co.uk")
        scan = Scan.objects.create(target=target, scanner="http-headers",
                                   status=Scan.Status.SUCCEEDED)
        Finding.objects.create(scan=scan, severity="medium", code="http-headers.csp-missing",
                               title="FINDING-TITLE-MARKER", evidence={"v": "EVIDENCE-MARKER"})
        self.demo.scans.add(scan)
        self.quiet.scans.add(scan)
        PublicLead.objects.create(
            request=self.demo, email=DEMO, full_name="Demo Person", company="Showcase Ltd",
            hostname="showcase.example.co.uk", consent_version="2026-12", consented_at=now,
            confirmed_at=now, light="amber")
        self.list_url = reverse("admin:public_publicscanrequest_changelist")

    def detail_url(self, obj):
        return reverse("admin:public_publicscanrequest_change", args=[obj.pk])

    def test_anonymous_is_sent_to_login(self):
        for url in (self.list_url, self.detail_url(self.demo)):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302)
            self.assertTrue(response["Location"].startswith(reverse("admin:login")))

    def test_non_staff_cannot_see_the_list(self):
        self.client.force_login(self.member)
        response = self.client.get(self.list_url)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith(reverse("admin:login")))
        self.assertNotContains(self.client.get(self.list_url, follow=True), DEMO)

    def test_staff_without_view_permission_is_refused(self):
        self.member.is_staff = True
        self.member.save()
        self.client.force_login(self.member)
        self.assertEqual(self.client.get(self.list_url).status_code, 403)
        self.member.user_permissions.add(
            Permission.objects.get(codename="view_publicscanrequest"))
        self.assertContains(self.client.get(self.list_url), DEMO)

    def test_superuser_opens_list_and_detail(self):
        self.client.force_login(self.superuser)
        response = self.client.get(self.list_url)
        self.assertEqual(response.status_code, 200)
        for text in (DEMO, QUIET, "Showcase Ltd", "showcase.example.co.uk",
                     "Result e-mail sent", "amber"):
            self.assertContains(response, text)
        response = self.client.get(self.detail_url(self.demo))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, DEMO)
        self.assertContains(response, "Demo Person")

    def test_detail_hides_token_and_report(self):
        self.client.force_login(self.superuser)
        for obj in (self.demo, self.quiet):
            body = self.client.get(self.detail_url(obj)).content.decode()
            for hidden in (TOKEN_HASH, "confirm_token_hash", "Confirm token", "Confirm expires",
                           "FINDING-TITLE-MARKER", "EVIDENCE-MARKER", "csp-missing",
                           'name="scans"', "id_scans", "Scans:", "/reports/", ".pdf"):
                self.assertNotIn(hidden, body, f"{hidden!r} shown for {obj.email}")
        body = self.client.get(self.list_url).content.decode()
        for hidden in (TOKEN_HASH, "FINDING-TITLE-MARKER", "EVIDENCE-MARKER"):
            self.assertNotIn(hidden, body)

    def test_list_never_loads_the_token_hash(self):
        from apps.public.admin import PublicScanRequestAdmin

        model_admin = PublicScanRequestAdmin(PublicScanRequest, admin.site)
        request = self.client.request().wsgi_request
        request.user = self.superuser
        deferred = model_admin.get_queryset(request).get(pk=self.quiet.pk).get_deferred_fields()
        self.assertIn("confirm_token_hash", deferred)
        self.assertIn("confirm_expires_at", deferred)

    def test_add_change_and_delete_are_refused(self):
        self.client.force_login(self.superuser)
        response = self.client.get(self.list_url)
        self.assertNotContains(response, reverse("admin:public_publicscanrequest_add"))
        self.assertNotContains(response, 'name="action"')
        self.assertEqual(
            self.client.get(reverse("admin:public_publicscanrequest_add")).status_code, 403)
        response = self.client.get(self.detail_url(self.demo))
        self.assertNotContains(response, 'name="_save"')
        self.assertNotContains(response, "deletelink")
        response = self.client.post(self.detail_url(self.demo), {
            "email": "changed@example.co.uk", "_save": "Save"})
        self.assertEqual(response.status_code, 403)
        delete_url = reverse("admin:public_publicscanrequest_delete", args=[self.demo.pk])
        self.assertEqual(self.client.get(delete_url).status_code, 403)
        self.assertEqual(self.client.post(delete_url, {"post": "yes"}).status_code, 403)
        self.demo.refresh_from_db()
        self.assertEqual(self.demo.email, DEMO)
        self.assertEqual(PublicScanRequest.objects.count(), 2)

    def test_no_consent_warning_in_list_and_detail(self):
        self.client.force_login(self.superuser)
        response = self.client.get(self.list_url)
        self.assertContains(response, NO_CONSENT_WARNING, count=1)
        self.assertContains(self.client.get(self.detail_url(self.quiet)), NO_CONSENT_WARNING)
        self.assertNotContains(self.client.get(self.detail_url(self.demo)), NO_CONSENT_WARNING)

    def test_consent_column_says_yes_or_no(self):
        self.client.force_login(self.superuser)
        body = self.client.get(self.list_url).content.decode()
        cells = re.findall(r'<td class="field-contact_consent_label">([^<]*)</td>', body)
        self.assertCountEqual(cells, ["Yes", f"No. {NO_CONSENT_WARNING}"])

    def test_requests_without_consent_never_reach_a_csv(self):
        self.client.force_login(self.superuser)
        # The request list has no actions, so no CSV of requests at all.
        response = self.client.post(self.list_url, {
            "action": "export_csv",
            "_selected_action": [str(self.demo.pk), str(self.quiet.pk)]})
        self.assertNotEqual(response.get("Content-Type", ""), "text/csv; charset=utf-8")
        # The lead CSV (unchanged) has only the request with contact consent.
        response = self.client.post(reverse("admin:public_publiclead_changelist"), {
            "action": "export_csv",
            "_selected_action": list(PublicLead.objects.values_list("pk", flat=True))})
        self.assertEqual(response["Content-Type"], "text/csv; charset=utf-8")
        body = response.content.decode("utf-8-sig")
        self.assertIn(DEMO, body)
        self.assertNotIn(QUIET, body)
        self.assertNotIn("Quiet Person", body)

    def test_search_by_email_shows_only_that_request(self):
        self.client.force_login(self.superuser)
        response = self.client.get(self.list_url, {"q": DEMO})
        self.assertContains(response, DEMO)
        self.assertNotContains(response, QUIET)
        self.assertNotContains(response, "Quiet Ltd")
        for query, expected in (("other.example.co.uk", QUIET), ("Quiet Ltd", QUIET)):
            response = self.client.get(self.list_url, {"q": query})
            self.assertContains(response, expected)
            self.assertNotContains(response, DEMO)

    def test_filters_and_date_hierarchy(self):
        self.client.force_login(self.superuser)
        response = self.client.get(self.list_url, {"contact_consent__exact": "0"})
        self.assertContains(response, QUIET)
        self.assertNotContains(response, DEMO)
        response = self.client.get(self.list_url, {"status__exact": "reported"})
        self.assertContains(response, DEMO)
        self.assertNotContains(response, QUIET)
        response = self.client.get(self.list_url, {"light__exact": "amber"})
        self.assertContains(response, DEMO)
        self.assertNotContains(response, QUIET)
        year = self.demo.created_at.year
        self.assertContains(self.client.get(self.list_url, {"created_at__year": year}), DEMO)

    def test_admin_index_names(self):
        self.client.force_login(self.superuser)
        response = self.client.get(reverse("admin:index"))
        self.assertContains(response, "Free check requests")
        self.assertContains(response, "Leads (contact consent)")


class PrivacyTextTests(TestCase):
    def test_privacy_says_staff_see_contact_details_not_report(self):
        response = self.client.get(reverse("public:privacy"))
        self.assertContains(response, "Iceberg staff can see the details of each request")
        self.assertContains(response, "but not the contents of the report")
        self.assertNotContains(response, "see your details only if you agreed")
        self.assertContains(response, "Draft:")


HOST = "app.example.co.uk"
ORIGIN = f"https://{HOST}"
PROXY = {"HTTP_HOST": HOST, "HTTP_X_FORWARDED_PROTO": "https"}
INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)


@override_settings(DEBUG=False, ALLOWED_HOSTS=[HOST],
                   SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"),
                   SECURE_SSL_REDIRECT=True, SESSION_COOKIE_SECURE=True,
                   CSRF_COOKIE_SECURE=True, CSRF_TRUSTED_ORIGINS=[ORIGIN])
class AdminBehindTlsProxyTests(TestCase):
    """Regression for "the admin does not open" on Railway.

    The live settings (docs/deploy-railway.md: DEBUG off, TLS proxy header,
    HTTPS redirect, secure cookies, CSRF with trusted origins, our CSP) are
    rebuilt here: a real form login with CSRF checks, then every registered
    admin page must open (200) under the CSP without inline scripts.
    """

    def setUp(self):
        cache.clear()
        get_user_model().objects.create_superuser("iceberg", password=PASSWORD)
        make_request(DEMO, "showcase.example.co.uk", consent=True)
        make_request(QUIET, "other.example.co.uk", consent=False, confirm_token_hash=TOKEN_HASH)

    def login(self, origin=ORIGIN):
        client = Client(enforce_csrf_checks=True)
        response = client.get(reverse("admin:login"), **PROXY)
        self.assertEqual(response.status_code, 200)
        token = client.cookies["csrftoken"].value
        response = client.post(reverse("admin:login") + "?next=/admin/", {
            "csrfmiddlewaretoken": token, "username": "iceberg", "password": PASSWORD,
            "next": "/admin/"}, HTTP_ORIGIN=origin, **PROXY)
        return client, response

    def test_plain_http_is_redirected_to_https(self):
        response = self.client.get(reverse("admin:login"), HTTP_HOST=HOST)
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], f"{ORIGIN}/admin/login/")

    def test_login_from_another_origin_is_refused(self):
        client, response = self.login(origin="https://evil.example")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(SESSION_KEY, client.session)

    def test_login_then_every_admin_page_opens(self):
        client, response = self.login()
        self.assertRedirects(response, "/admin/", fetch_redirect_response=False)
        self.assertIn(SESSION_KEY, client.session)
        session_cookie = client.cookies["sessionid"]
        self.assertTrue(session_cookie["secure"])
        self.assertTrue(session_cookie["httponly"])

        urls = [reverse("admin:index")]
        for model in admin.site._registry:
            info = (model._meta.app_label, model._meta.model_name)
            urls.append(reverse("admin:%s_%s_changelist" % info))
        for obj in PublicScanRequest.objects.all():
            urls.append(reverse("admin:public_publicscanrequest_change", args=[obj.pk]))
        for url in urls:
            response = client.get(url, **PROXY)
            self.assertEqual(response.status_code, 200, url)
            self.assertIn("default-src 'self'", response["Content-Security-Policy"], url)
            self.assertIsNone(INLINE_SCRIPT.search(response.content.decode()), url)
