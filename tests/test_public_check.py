"""Public check without an account (apps.public).

No network: DNS is mocked (``scanners.netguard.resolve_host``), the Celery
queue is mocked, e-mail uses Django's in-memory backend. No real site is
checked; the end-to-end test runs ``run_scan`` with a fake passive scanner.
"""

import re
import time
from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail, serializers, signing
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.public import emails, maintenance, service, tasks, tokens
from apps.public.admin import csv_cell
from apps.public.forms import CONSENT_VERSION
from apps.public.models import PublicLead, PublicScanRequest
from apps.scans import maintenance as scan_maintenance
from apps.scans.models import AuditLog, Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, FindingData, ScanResult, ScannerValidationError
from scanners.registry import scanners

PUBLIC_IP = "93.184.216.34"
CLIENT_IP = "203.0.113.77"
SITE = "https://mercuryward.co.uk"
DNS = {
    "example.co.uk": [PUBLIC_IP],
    "other.co.uk": [PUBLIC_IP],
    "intranet.example.co.uk": ["10.0.0.5"],
    "mixed.example.co.uk": [PUBLIC_IP, "127.0.0.1"],
    "juice-shop": ["172.20.0.5"],
    "juice-shop.lab.co.uk": ["172.20.0.5"],
}


def fake_resolve(host):
    if host in DNS:
        return list(DNS[host])
    raise ScannerValidationError(f"Host {host!r} could not be resolved.")


def links(text):
    return re.findall(r"https?://[^\s<>\"')]+", text)


@override_settings(PUBLIC_SITE_URL=SITE, DEFAULT_FROM_EMAIL="Mercury Ward <reports@mercuryward.co.uk>",
                   PUBLIC_LEADS_NOTIFY_EMAIL="", PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=True,
                   SCAN_ALLOW_PRIVATE_TARGETS=False, LAB_TARGETS=())
class PublicTestCase(TestCase):
    def setUp(self):
        cache.clear()
        for name, kwargs in (
            ("scanners.netguard.resolve_host", {"side_effect": fake_resolve}),
            ("apps.scans.tasks.run_scan.delay", {}),
            ("apps.public.tasks.watch_public_request.apply_async", {}),
        ):
            patcher = mock.patch(name, **kwargs)
            started = patcher.start()
            self.addCleanup(patcher.stop)
            if name.endswith("run_scan.delay"):
                self.run_scan_delay = started
            elif name.endswith("apply_async"):
                self.watch = started

    def form(self, **changes):
        data = {"email": "owner@example.co.uk", "full_name": "Jane Doe",
                "company": "Example Ltd", "domain": "example.co.uk", "authorised": "on"}
        data.update(changes)
        return {k: v for k, v in data.items() if v is not None}

    def post(self, **changes):
        return self.client.post(reverse("public:check"), self.form(**changes),
                                REMOTE_ADDR=CLIENT_IP)

    def confirm_url(self, message):
        found = [u for u in links(message.body) if "/check/confirm/" in u]
        self.assertEqual(len(found), 1)
        return found[0][len(SITE):]

    def submit_and_confirm(self, **changes):
        self.assertEqual(self.post(**changes).status_code, 302)
        url = self.confirm_url(mail.outbox[-1])
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, REMOTE_ADDR=CLIENT_IP)
        self.assertRedirects(response, reverse("public:started"), fetch_redirect_response=False)
        return PublicScanRequest.objects.get()


# --------------------------------------------------------------------------- #
# The form
# --------------------------------------------------------------------------- #

class FormPageTests(PublicTestCase):
    def test_page_has_form_csrf_honeypot_and_unticked_contact_box(self):
        response = self.client.get(reverse("public:check"))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertIn("csrfmiddlewaretoken", html)
        self.assertIn('class="pub-hp"', html)
        self.assertIn('name="website"', html)
        contact = re.search(r"<input[^>]*name=\"contact\"[^>]*>", html).group(0)
        self.assertNotIn("checked", contact)
        authorised = re.search(r"<input[^>]*name=\"authorised\"[^>]*>", html).group(0)
        self.assertNotIn("checked", authorised)
        self.assertIn(reverse("public:privacy"), html)

    def test_pages_have_no_inline_code_and_send_the_csp(self):
        pages = [reverse("public:check"), reverse("public:sent"), reverse("public:started"),
                 reverse("public:privacy"), reverse("public:confirm", args=["bad"])]
        for url in pages:
            response = self.client.get(url)
            html = response.content.decode()
            # Scripts only as files from our own static folder, never inline.
            scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, re.S)
            self.assertEqual(html.count("<script"), len(scripts), url)
            for attrs, body in scripts:
                self.assertRegex(attrs, r'src="/static/[^"]+\.js"', url)
                self.assertEqual(body.strip(), "", url)
            self.assertNotIn("<style", html, url)
            self.assertNotIn("style=", html, url)
            self.assertIn("script-src 'self'", response["Content-Security-Policy"], url)

    def test_privacy_page_lists_the_cookies_the_site_sets(self):
        html = self.client.get(reverse("public:privacy")).content.decode()
        self.assertIn("<h2>Cookies</h2>", html)
        for name in [settings.CSRF_COOKIE_NAME, settings.SESSION_COOKIE_NAME, "messages"]:
            self.assertIn(f"<strong>{name}</strong>", html)
        self.assertIn(f"expires after {settings.SESSION_COOKIE_AGE // 3600} hours", html)
        self.assertIn("no analytics, advertising or", html)
        # What the text promises about the flags must stay true.
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY and settings.CSRF_COOKIE_HTTPONLY)
        # The public pages set only the CSRF cookie.
        response = self.client.get(reverse("public:check"))
        self.assertEqual(set(response.cookies), {settings.CSRF_COOKIE_NAME})

    def test_privacy_page_is_marked_as_draft(self):
        html = self.client.get(reverse("public:privacy")).content.decode()
        self.assertIn("must not be published before", html)
        self.assertIn("Iceberg's legal review", html)

    def test_signed_in_users_go_to_their_websites(self):
        # Anonymous visitors of / get the public check page, not a sign-in form.
        self.assertRedirects(self.client.get("/"), reverse("public:check"))
        user = get_user_model().objects.create_user("nuri", password="x" * 20)
        self.client.force_login(user)
        # Signed-in users go to their websites (W-08).
        self.assertRedirects(self.client.get("/"), reverse("web:domains"))


class FormValidationTests(PublicTestCase):
    def test_valid_request_waits_for_the_e_mail_confirmation(self):
        response = self.post()
        self.assertRedirects(response, reverse("public:sent"), fetch_redirect_response=False)
        req = PublicScanRequest.objects.get()
        self.assertEqual(req.status, PublicScanRequest.Status.PENDING)
        self.assertEqual(req.hostname, "example.co.uk")
        self.assertEqual(req.consent_version, CONSENT_VERSION)
        self.assertIsNotNone(req.authorised_at)
        self.assertFalse(req.contact_consent)
        self.assertIsNone(req.contact_consent_at)
        self.assertEqual(Scan.objects.count(), 0)  # nothing starts before the confirmation
        self.run_scan_delay.assert_not_called()
        self.assertEqual(len(mail.outbox), 1)

    def test_authorisation_box_is_required(self):
        response = self.post(authorised=None)
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "allowed to have this website checked", status_code=400)
        self.assertFalse(PublicScanRequest.objects.exists())
        self.assertEqual(mail.outbox, [])

    def test_contact_box_is_recorded_with_time_and_version(self):
        self.post(contact="on")
        req = PublicScanRequest.objects.get()
        self.assertTrue(req.contact_consent)
        self.assertIsNotNone(req.contact_consent_at)
        self.assertEqual(req.consent_version, CONSENT_VERSION)

    def test_e_mail_is_required(self):
        self.assertEqual(self.post(email="not-an-address").status_code, 400)
        self.assertFalse(PublicScanRequest.objects.exists())

    def test_names_with_links_are_refused(self):
        self.assertEqual(self.post(full_name="Visit https://spam.example").status_code, 400)
        self.assertEqual(self.post(company="<b>x</b>").status_code, 400)
        self.assertFalse(PublicScanRequest.objects.exists())

    def test_honeypot_looks_like_success_but_does_nothing(self):
        response = self.post(website="http://spam.example")
        self.assertRedirects(response, reverse("public:sent"), fetch_redirect_response=False)
        self.assertFalse(PublicScanRequest.objects.exists())
        self.assertEqual(mail.outbox, [])
        self.assertFalse(AuditLog.objects.exists())

    def test_internal_and_odd_addresses_are_refused(self):
        for domain in ("intranet.example.co.uk", "mixed.example.co.uk", "10.0.0.5",
                       "127.0.0.1", "localhost", "printer.local", "app.internal",
                       "juice-shop", "nonexistent.example.co.uk", "http://[::1]/", "bad_name.co.uk"):
            response = self.post(domain=domain)
            self.assertEqual(response.status_code, 400, domain)
        self.assertFalse(PublicScanRequest.objects.exists())
        self.assertEqual(mail.outbox, [])

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True, LAB_TARGETS=("juice-shop",))
    def test_lab_targets_are_refused_even_with_the_lab_switched_on(self):
        for domain in ("juice-shop", "juice-shop.lab.co.uk", "intranet.example.co.uk"):
            self.assertEqual(self.post(domain=domain).status_code, 400, domain)
        self.assertFalse(PublicScanRequest.objects.exists())

    def test_url_is_normalised_to_its_hostname(self):
        self.post(domain="HTTPS://Example.CO.UK./about")
        self.assertEqual(PublicScanRequest.objects.get().hostname, "example.co.uk")

    @override_settings(PUBLIC_SITE_URL="")
    def test_without_own_site_url_the_form_is_off(self):
        response = self.post()
        self.assertEqual(response.status_code, 503)
        self.assertFalse(PublicScanRequest.objects.exists())

    @override_settings(PUBLIC_SITE_URL="https://mercury-ward-production.up.railway.app")
    def test_shared_railway_host_is_never_used_for_links(self):
        self.assertEqual(self.post().status_code, 503)
        self.assertEqual(mail.outbox, [])

    @override_settings(EMAIL_BACKEND="tests.test_public_check.BrokenBackend")
    def test_e_mail_error_removes_the_request(self):
        response = self.post()
        self.assertEqual(response.status_code, 503)
        self.assertFalse(PublicScanRequest.objects.exists())


class BrokenBackend:
    def __init__(self, *args, **kwargs):
        pass

    def send_messages(self, messages):
        raise OSError("mail server down")


class LimitTests(PublicTestCase):
    @override_settings(PUBLIC_LIMIT_PER_EMAIL=2)
    def test_per_e_mail_limit(self):
        self.assertEqual(self.post().status_code, 302)
        self.assertEqual(self.post().status_code, 302)
        response = self.post()
        self.assertContains(response, "for this e-mail address today", status_code=429)
        self.assertEqual(PublicScanRequest.objects.count(), 2)
        self.assertEqual(len(mail.outbox), 2)  # confirmation e-mails are limited too
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED,
                                                detail__contains="public-email").exists())

    @override_settings(PUBLIC_LIMIT_PER_IP=1)
    def test_per_ip_limit(self):
        self.assertEqual(self.post().status_code, 302)
        self.assertContains(self.post(email="b@example.co.uk"), "from your network",
                            status_code=429)

    @override_settings(PUBLIC_LIMIT_PER_TARGET=1)
    def test_per_target_limit(self):
        self.assertEqual(self.post().status_code, 302)
        response = self.client.post(reverse("public:check"), self.form(email="x@other.co.uk"),
                                    REMOTE_ADDR="198.51.100.1")
        self.assertContains(response, "checked several times today", status_code=429)

    @override_settings(PUBLIC_FORM_LIMIT_PER_IP=2)
    def test_every_form_post_counts_before_any_dns_lookup(self):
        self.post(domain="intranet.example.co.uk")
        self.post(domain="intranet.example.co.uk")
        with mock.patch("apps.public.forms.clean_public_hostname") as clean:
            response = self.post()
        self.assertEqual(response.status_code, 429)
        clean.assert_not_called()

    def test_scan_limits_are_checked_when_the_link_is_used(self):
        self.post()
        url = self.confirm_url(mail.outbox[-1])
        # One scan fewer than the free check starts (3 without a browser, 5 with one).
        with override_settings(SCAN_LIMIT_PER_TARGET=len(service.passive_slugs()) - 1):
            response = self.client.post(url, REMOTE_ADDR=CLIENT_IP)
        self.assertEqual(response.status_code, 429)
        req = PublicScanRequest.objects.get()
        self.assertEqual(req.status, PublicScanRequest.Status.PENDING)  # link still usable
        self.assertEqual(Scan.objects.count(), 0)

    def test_limit_keys_hold_no_ip_address_or_e_mail(self):
        self.post()
        keys = " ".join(str(k) for k in cache._cache.keys())
        self.assertIn("public-ip", keys)
        self.assertNotIn(CLIENT_IP, keys)
        self.assertNotIn("owner@example.co.uk", keys)
        self.assertNotIn("example.co.uk", keys)


# --------------------------------------------------------------------------- #
# The confirmation link
# --------------------------------------------------------------------------- #

class ConfirmationLinkTests(PublicTestCase):
    def test_confirmation_e_mail_links_only_to_our_site(self):
        self.post()
        message = mail.outbox[0]
        self.assertEqual(message.to, ["owner@example.co.uk"])
        self.assertEqual(message.from_email, "Mercury Ward <reports@mercuryward.co.uk>")
        self.assertIn("example.co.uk", message.subject)
        for url in links(message.body):
            self.assertTrue(url.startswith(SITE + "/"), url)
        # Nothing typed into the form except the hostname reaches this e-mail.
        self.assertNotIn("Jane", message.body)
        self.assertNotIn("Example Ltd", message.body)

    def test_confirmation_e_mail_names_only_the_three_free_areas(self):
        from apps.public import scope
        self.post()
        body = " ".join(mail.outbox[0].body.split())  # undo the line wrapping
        self.assertNotIn("security headers", body)
        self.assertNotIn("privacy notice and", body)
        self.assertEqual(len(scope.FREE_AREAS), 3)
        for area in scope.FREE_AREAS:
            self.assertIn(area.title, body)
        self.assertIn(scope.confirm_scope_sentence(), body)
        self.assertIn("three basic things any visitor can see: a secure connection and a "
                      "valid certificate, protection against fake e-mails sent in your name, "
                      "and cookies and cookie consent.", body)
        self.assertIn("not a penetration test", body)

    def test_get_shows_a_button_and_changes_nothing(self):
        self.post()
        url = self.confirm_url(mail.outbox[0])
        for _ in range(2):
            response = self.client.get(url)
            self.assertContains(response, "Start the check")
        self.assertEqual(PublicScanRequest.objects.get().status, PublicScanRequest.Status.PENDING)
        self.assertEqual(Scan.objects.count(), 0)

    def test_link_works_once(self):
        req = self.submit_and_confirm()
        self.assertEqual(req.status, PublicScanRequest.Status.SCANNING)
        self.assertEqual(req.confirm_token_hash, "")
        count = Scan.objects.count()
        url = self.confirm_url(mail.outbox[0])
        self.assertEqual(self.client.post(url).status_code, 404)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertEqual(Scan.objects.count(), count)

    def test_changed_link_is_refused(self):
        self.post()
        url = self.confirm_url(mail.outbox[0])
        token = url.rstrip("/").rsplit("/", 1)[1]
        tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
        self.assertEqual(self.client.post(reverse("public:confirm", args=[tampered])).status_code,
                         404)
        self.assertEqual(Scan.objects.count(), 0)

    def test_expired_link_is_refused(self):
        self.post()
        url = self.confirm_url(mail.outbox[0])
        later = time.time() + 25 * 3600
        with mock.patch("django.core.signing.time.time", return_value=later):
            self.assertEqual(self.client.post(url).status_code, 404)
        self.assertEqual(PublicScanRequest.objects.get().status, PublicScanRequest.Status.PENDING)

    def test_expiry_stored_on_the_request_is_enforced_too(self):
        self.post()
        url = self.confirm_url(mail.outbox[0])
        PublicScanRequest.objects.update(confirm_expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.client.post(url).status_code, 404)

    def test_a_link_cannot_confirm_someone_elses_request(self):
        self.post()
        self.post(email="someone@other.co.uk", domain="other.co.uk")
        mine, theirs = (PublicScanRequest.objects.get(email="owner@example.co.uk"),
                        PublicScanRequest.objects.get(email="someone@other.co.uk"))
        token = self.confirm_url(mail.outbox[0]).rstrip("/").rsplit("/", 1)[1]
        value = signing.TimestampSigner(salt=tokens.SALT).unsign_object(token)
        self.assertEqual(value["r"], str(mine.pk))
        # Correctly signed (we know the key here), but with the other request's id.
        forged = signing.TimestampSigner(salt=tokens.SALT).sign_object(
            {"r": str(theirs.pk), "n": value["n"]})
        self.assertEqual(self.client.post(reverse("public:confirm", args=[forged])).status_code,
                         404)
        theirs.refresh_from_db()
        self.assertEqual(theirs.status, PublicScanRequest.Status.PENDING)
        # A token signed with another salt or key is refused as well.
        other = signing.TimestampSigner(salt="something-else").sign_object(value)
        self.assertEqual(self.client.post(reverse("public:confirm", args=[other])).status_code,
                         404)


# --------------------------------------------------------------------------- #
# Starting the checks
# --------------------------------------------------------------------------- #

class StartTests(PublicTestCase):
    def test_only_passive_scanners_start_without_an_account(self):
        req = self.submit_and_confirm()
        scans = list(req.scans.all())
        slugs = {scan.scanner for scan in scans}
        self.assertEqual(slugs, set(service.passive_slugs()))
        self.assertTrue(slugs)
        active = {cls.slug for cls in scanners.all() if cls.is_active}
        self.assertTrue(active, "the registry should have active scanners to exclude")
        self.assertFalse(slugs & active)
        for scan in scans:
            self.assertIsNone(scan.user)
            self.assertEqual(scan.requested_by, f"public:{req.pk}")
            self.assertEqual(scan.target.value, "example.co.uk")
        self.assertEqual(self.run_scan_delay.call_count, len(scans))
        self.watch.assert_called_once()

    def test_every_start_is_audit_logged_without_personal_data(self):
        req = self.submit_and_confirm()
        requested = AuditLog.objects.filter(event=AuditLog.Event.SCAN_REQUESTED)
        self.assertEqual(requested.count(), req.scans.count())
        self.assertEqual(set(requested.values_list("operator", flat=True)), {f"public:{req.pk}"})
        for entry in AuditLog.objects.all():
            for value in (entry.operator, entry.detail, entry.target_value):
                self.assertNotIn("owner@example.co.uk", value)
                self.assertNotIn(CLIENT_IP, value)

    def test_an_active_scanner_is_refused_even_if_asked_for(self):
        self.post()
        req = PublicScanRequest.objects.get()
        active = next(cls.slug for cls in scanners.all()
                      if cls.is_active and "domain" in cls.target_kinds)
        with override_settings(ACTIVE_SCANS_ENABLED=True):
            self.assertIsNone(service.start_scan(req, "example.co.uk", active))
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.SCAN_REJECTED, scanner=active,
            detail__contains="active checks never run").exists())

    @override_settings(ACTIVE_SCANS_ENABLED=True)
    def test_worker_refuses_an_active_scan_without_an_account(self):
        active = next(cls.slug for cls in scanners.all()
                      if cls.is_active and "domain" in cls.target_kinds)
        target = Target.objects.create(kind="domain", value="example.co.uk", name="x")
        scan = Scan.objects.create(target=target, scanner=active, user=None,
                                   requested_by="public:test")
        outcome = run_scan(str(scan.pk))
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("logged-in user", outcome["error"])

    def test_dns_change_before_confirmation_starts_nothing(self):
        self.post()
        url = self.confirm_url(mail.outbox[0])
        with mock.patch.dict(DNS, {"example.co.uk": ["10.1.2.3"]}):
            with self.captureOnCommitCallbacks(execute=True):
                self.client.post(url, REMOTE_ADDR=CLIENT_IP)
        req = PublicScanRequest.objects.get()
        self.assertEqual(req.scans.count(), 0)
        self.watch.assert_called_once()  # straight to the "could not check" e-mail
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED,
                                                operator=f"public:{req.pk}").exists())
        self.assertEqual(service.finalize(req.pk), PublicScanRequest.Status.NOTHING_RAN)

    @override_settings(PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False)
    def test_without_confirmation_the_checks_start_at_once(self):
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post()
        self.assertRedirects(response, reverse("public:started"), fetch_redirect_response=False)
        req = PublicScanRequest.objects.get()
        self.assertEqual(req.status, PublicScanRequest.Status.SCANNING)
        self.assertEqual(req.scans.count(), len(service.passive_slugs()))
        self.assertEqual(mail.outbox, [])

    def test_ip_address_is_stored_nowhere(self):
        req = self.submit_and_confirm(contact="on")
        dump = "".join(serializers.serialize("json", model.objects.all()) for model in (
            PublicScanRequest, PublicLead, Scan, AuditLog, Target))
        self.assertIn(str(req.pk), dump)
        self.assertNotIn(CLIENT_IP, dump)


# --------------------------------------------------------------------------- #
# The result e-mail
# --------------------------------------------------------------------------- #

class ResultTestCase(PublicTestCase):
    def scanning_request(self, **fields):
        now = timezone.now()
        values = dict(email="owner@example.co.uk", full_name="Jane Doe", company="Example Ltd",
                      hostname="example.co.uk", consent_version=CONSENT_VERSION,
                      authorised_at=now, status=PublicScanRequest.Status.SCANNING,
                      confirmed_at=now, scans_started_at=now)
        values.update(fields)
        return PublicScanRequest.objects.create(**values)

    def add_scan(self, req, scanner, status=Scan.Status.SUCCEEDED, **fields):
        target, _ = Target.objects.get_or_create(kind="domain", value=req.hostname,
                                                 defaults={"name": req.hostname})
        scan = Scan.objects.create(target=target, scanner=scanner, status=status,
                                   requested_by=f"public:{req.pk}", **fields)
        req.scans.add(scan)
        return scan


class ResultEmailTests(ResultTestCase):
    def setUp(self):
        super().setUp()
        self.req = self.scanning_request()
        # Every scanner of the free check's three areas was started.
        ok = self.add_scan(self.req, "tls-certificate",
                           coverage={"checks_run": ["tls-certificate:expiry"],
                                     "checks_skipped": []})
        Finding.objects.create(scan=ok, severity="high", code="tls-certificate.expired",
                               title="Expired", evidence={"x": "EVIDENCE-MARKER"})
        for slug in ("email-security", "cookie-flags", "privacy-consent"):
            self.add_scan(self.req, slug, coverage={"checks_run": [f"{slug}:a"],
                                                    "checks_skipped": []})
        self.add_scan(self.req, "privacy-trackers", Scan.Status.FAILED,
                      coverage={"checks_run": [], "checks_skipped": [
                          {"check": "trackers:before-consent",
                           "reason": "not run: This server runs without a browser"}]})

    def test_report_e_mail_with_summary_and_two_pdfs(self):
        self.assertEqual(service.finalize(self.req.pk), PublicScanRequest.Status.REPORTED)
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.to, ["owner@example.co.uk"])
        self.assertEqual(message.from_email, "Mercury Ward <reports@mercuryward.co.uk>")
        self.assertIn("Hi Jane,", message.body)
        self.assertIn("Overall status: Red", message.body)
        self.assertIn("What to do first:", message.body)
        # High is "Fix soon" everywhere (reports.severity).
        self.assertIn("1. [Fix soon]", message.body)
        self.assertNotIn("EVIDENCE-MARKER", message.body)
        names = [a[0] for a in message.attachments]
        self.assertEqual(names, list(emails.attachment_names("example.co.uk")))
        for name, content, mimetype in message.attachments:
            self.assertEqual(mimetype, "application/pdf")
            self.assertTrue(content.startswith(b"%PDF"), name)
        for url in links(message.body):
            self.assertTrue(url.startswith(SITE + "/"), url)
        self.req.refresh_from_db()
        self.assertEqual(self.req.light, "red")
        self.assertIsNotNone(self.req.finished_at)

    def test_e_mail_gives_no_check_counts_only_failed_ones(self):
        from apps.public import scope
        from reports.business import COMBINED_LIMITS_SENTENCE

        service.finalize(self.req.pk)
        body = mail.outbox[0].body
        # The free check names its three areas instead of the general limits sentence.
        self.assertIn(scope.free_check_context([])["areas_sentence"], body)
        self.assertNotIn(COMBINED_LIMITS_SENTENCE, body)
        for area in scope.FREE_AREAS:  # everything was started: no "not checked" sentence
            self.assertNotIn(area.partial, body)
        # The browser check that could not run is the only number given.
        self.assertIn("1 check could not finish this time", body)
        self.assertNotIn("We ran", body)
        self.assertNotIn("could not be carried out", body)

    def test_e_mail_known_limits_only(self):
        from apps.public import scope

        req = self.scanning_request(hostname="limits.co.uk", email="c@limits.co.uk")
        self.add_scan(req, "cookie-flags", coverage={
            "checks_run": ["a", "b"],
            "checks_skipped": [
                {"check": "other-pages",
                 "reason": "only the given page is read, not the rest of the website"},
                {"check": "tracker-catalogue:complete-data",
                 "reason": "only the hand-written seed list of common trackers is installed"},
            ]})
        service.finalize(req.pk)
        body = mail.outbox[0].body
        self.assertIn(scope.free_check_context([])["areas_sentence"], body)
        self.assertNotIn("could not finish", body)
        self.assertNotIn("We ran", body)
        self.assertNotRegex(body, r"\b2 checks\b")

    def test_result_is_sent_once(self):
        service.finalize(self.req.pk)
        self.assertEqual(service.finalize(self.req.pk), "skipped")
        tasks.watch_public_request(str(self.req.pk))
        self.assertEqual(len(mail.outbox), 1)

    def test_nothing_ran_gets_its_own_e_mail(self):
        req = self.scanning_request(hostname="other.co.uk", email="b@other.co.uk")
        self.add_scan(req, "http-headers", Scan.Status.FAILED, error="ScannerRunError: x")
        self.assertEqual(service.finalize(req.pk), PublicScanRequest.Status.NOTHING_RAN)
        message = mail.outbox[0]
        self.assertIn("We could not check other.co.uk", message.subject)
        self.assertEqual(message.attachments, [])
        self.assertNotIn("Overall status", message.body)
        for url in links(message.body):
            self.assertTrue(url.startswith(SITE + "/"), url)

    @override_settings(EMAIL_BACKEND="tests.test_public_check.BrokenBackend")
    def test_send_errors_are_retried_then_given_up(self):
        for attempt in (1, 2):
            self.assertEqual(service.finalize(self.req.pk), "failed")
            self.req.refresh_from_db()
            self.assertEqual(self.req.status, PublicScanRequest.Status.SCANNING)
            self.assertEqual(self.req.send_attempts, attempt)
        service.finalize(self.req.pk)
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, PublicScanRequest.Status.SEND_FAILED)

    def test_watch_waits_for_running_scans_then_sends(self):
        running = self.add_scan(self.req, "cookie-flags", Scan.Status.RUNNING)
        self.assertEqual(tasks.watch_public_request(str(self.req.pk)), "waiting")
        self.assertEqual(mail.outbox, [])
        running.status = Scan.Status.SUCCEEDED
        running.save()
        self.assertEqual(tasks.watch_public_request(str(self.req.pk)),
                         PublicScanRequest.Status.REPORTED)
        self.assertEqual(len(mail.outbox), 1)

    def test_time_limit_sends_with_what_is_there(self):
        self.add_scan(self.req, "cookie-flags", Scan.Status.RUNNING)
        PublicScanRequest.objects.filter(pk=self.req.pk).update(
            scans_started_at=timezone.now() - timedelta(minutes=31))
        self.assertEqual(tasks.watch_public_request(str(self.req.pk)),
                         PublicScanRequest.Status.REPORTED)


# --------------------------------------------------------------------------- #
# Leads
# --------------------------------------------------------------------------- #

class LeadTests(ResultTestCase):
    def setUp(self):
        super().setUp()
        self.staff = get_user_model().objects.create_superuser("iceberg", password="y" * 20)

    def export(self):
        self.client.force_login(self.staff)
        return self.client.post(reverse("admin:public_publiclead_changelist"), {
            "action": "export_csv",
            "_selected_action": list(PublicLead.objects.values_list("pk", flat=True)),
        })

    def test_no_lead_without_contact_consent(self):
        self.submit_and_confirm()
        self.assertFalse(PublicLead.objects.exists())

    def test_lead_after_confirmation_with_consent(self):
        self.post(contact="on")
        self.assertFalse(PublicLead.objects.exists())  # not before the e-mail is confirmed
        url = self.confirm_url(mail.outbox[-1])
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(url, REMOTE_ADDR=CLIENT_IP)
        lead = PublicLead.objects.get()
        self.assertEqual((lead.email, lead.full_name, lead.company, lead.hostname),
                         ("owner@example.co.uk", "Jane Doe", "Example Ltd", "example.co.uk"))
        self.assertEqual(lead.consent_version, CONSENT_VERSION)
        self.assertIsNotNone(lead.consented_at)
        self.assertIsNotNone(lead.confirmed_at)

    def test_csv_has_only_leads_with_consent(self):
        self.submit_and_confirm(contact="on")
        PublicScanRequest.objects.all().delete()
        self.submit_and_confirm(email="quiet@other.co.uk", domain="other.co.uk",
                                full_name="Quiet Person")
        response = self.export()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/csv; charset=utf-8")
        body = response.content.decode("utf-8-sig")
        self.assertIn("owner@example.co.uk", body)
        self.assertNotIn("quiet@other.co.uk", body)
        self.assertNotIn("Quiet Person", body)
        self.assertEqual(len(body.strip().splitlines()), 2)

    def test_admin_lists_leads_for_staff_only(self):
        self.submit_and_confirm(contact="on")
        url = reverse("admin:public_publiclead_changelist")
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 302)
        self.client.force_login(self.staff)
        self.assertContains(self.client.get(url), "owner@example.co.uk")

    def test_csv_cells_cannot_run_as_formulas(self):
        self.assertEqual(csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(csv_cell("+44"), "'+44")
        self.assertEqual(csv_cell("@x"), "'@x")
        self.assertEqual(csv_cell("Jane"), "Jane")

    @override_settings(PUBLIC_LEADS_NOTIFY_EMAIL="leads@iceberg.example")
    def test_notice_has_only_the_lead_fields_and_no_report(self):
        req = self.submit_and_confirm(contact="on")
        mail.outbox.clear()
        Scan.objects.update(status=Scan.Status.SUCCEEDED, coverage={"checks_run": ["a"]})
        scan = req.scans.first()
        Finding.objects.create(scan=scan, severity="medium", code="http-headers.csp-missing",
                               title="CSP SECRET TITLE", evidence={"v": "EVIDENCE-MARKER"})
        service.finalize(req.pk)
        self.assertEqual(len(mail.outbox), 2)
        notice = next(m for m in mail.outbox if m.to == ["leads@iceberg.example"])
        self.assertEqual(notice.attachments, [])
        for value in ("Jane Doe", "Example Ltd", "owner@example.co.uk", "example.co.uk", "Amber"):
            self.assertIn(value, notice.body)
        for leak in ("CSP SECRET TITLE", "EVIDENCE-MARKER", "What to do first"):
            self.assertNotIn(leak, notice.body)
        lead = PublicLead.objects.get()
        self.assertEqual(lead.light, "amber")
        self.assertIsNotNone(lead.notified_at)

    @override_settings(PUBLIC_LEADS_NOTIFY_EMAIL="leads@iceberg.example")
    def test_no_notice_without_consent(self):
        req = self.submit_and_confirm()
        mail.outbox.clear()
        Scan.objects.update(status=Scan.Status.SUCCEEDED, coverage={"checks_run": ["a"]})
        service.finalize(req.pk)
        self.assertEqual([m.to for m in mail.outbox], [["owner@example.co.uk"]])


# --------------------------------------------------------------------------- #
# Retention and maintenance
# --------------------------------------------------------------------------- #

class RetentionTests(ResultTestCase):
    def aged(self, days, **fields):
        req = self.scanning_request(**fields)
        PublicScanRequest.objects.filter(pk=req.pk).update(
            created_at=timezone.now() - timedelta(days=days))
        return req

    def lead(self, days, req=None):
        now = timezone.now()
        return PublicLead.objects.create(
            request=req, email="l@example.co.uk", hostname="example.co.uk",
            consent_version=CONSENT_VERSION, consented_at=now - timedelta(days=days),
            confirmed_at=now - timedelta(days=days))

    def test_unconfirmed_requests_go_after_seven_days(self):
        old = self.aged(8, status=PublicScanRequest.Status.PENDING)
        new = self.aged(6, status=PublicScanRequest.Status.PENDING)
        maintenance.run()
        self.assertFalse(PublicScanRequest.objects.filter(pk=old.pk).exists())
        self.assertTrue(PublicScanRequest.objects.filter(pk=new.pk).exists())

    def test_confirmed_requests_follow_the_ninety_day_scan_rule(self):
        old = self.aged(91, status=PublicScanRequest.Status.REPORTED)
        new = self.aged(89, status=PublicScanRequest.Status.REPORTED)
        scan = self.add_scan(old, "http-headers")
        Scan.objects.filter(pk=scan.pk).update(created_at=timezone.now() - timedelta(days=91))
        result = scan_maintenance.run()
        self.assertFalse(PublicScanRequest.objects.filter(pk=old.pk).exists())
        self.assertTrue(PublicScanRequest.objects.filter(pk=new.pk).exists())
        self.assertFalse(Scan.objects.filter(pk=scan.pk).exists())
        self.assertEqual(result.public_requests_deleted, 1)

    def test_leads_go_after_a_year_and_outlive_their_request(self):
        req = self.aged(91, status=PublicScanRequest.Status.REPORTED)
        kept = self.lead(364, req=req)
        gone = self.lead(366)
        result = scan_maintenance.run()
        self.assertFalse(PublicLead.objects.filter(pk=gone.pk).exists())
        kept.refresh_from_db()
        self.assertIsNone(kept.request)
        self.assertEqual(result.public_leads_deleted, 1)

    @override_settings(PUBLIC_LEAD_RETENTION_DAYS=30)
    def test_lead_retention_is_a_setting(self):
        self.lead(31)
        maintenance.run()
        self.assertFalse(PublicLead.objects.exists())

    def test_maintenance_sends_overdue_results_after_failing_stuck_scans(self):
        req = self.scanning_request(scans_started_at=timezone.now() - timedelta(minutes=45))
        stuck = self.add_scan(req, "http-headers", Scan.Status.RUNNING,
                              started_at=timezone.now() - timedelta(minutes=45))
        result = scan_maintenance.run()
        stuck.refresh_from_db()
        self.assertEqual(stuck.status, Scan.Status.FAILED)
        req.refresh_from_db()
        self.assertEqual(req.status, PublicScanRequest.Status.NOTHING_RAN)
        self.assertEqual(result.public_results_sent, 1)
        self.assertEqual(len(mail.outbox), 1)

    def test_dry_run_changes_nothing(self):
        self.aged(8, status=PublicScanRequest.Status.PENDING)
        result = maintenance.run(dry_run=True)
        self.assertEqual(result["public_requests_deleted"], 1)
        self.assertEqual(PublicScanRequest.objects.count(), 1)


# --------------------------------------------------------------------------- #
# End to end (in-memory e-mail, fake scanner, no network)
# --------------------------------------------------------------------------- #

class FakePassiveScanner(BaseScanner):
    slug = "fake-passive"
    name = "Fake passive check"
    target_kinds = ("domain",)
    is_active = False

    def validate(self, target):
        pass

    def run(self, target, scan=None):
        return ScanResult(
            findings=[FindingData(title="HSTS", severity="high", code="http-headers.hsts-missing",
                                  location="https://example.co.uk/",
                                  evidence={"contact": "jane.doe@victim-mail.co.uk"})],
            checks_run=["fake:one", "fake:two"],
            checks_skipped=[{"check": "fake:three", "reason": "timed out"}])


class EndToEndTests(PublicTestCase):
    def test_form_to_result_e_mail(self):
        # Every passive scanner the form starts is replaced by the fake one in
        # the worker, so run_scan, redaction and the DB writes run for real.
        with mock.patch("apps.scans.tasks.scanners.get", return_value=FakePassiveScanner):
            self.run_scan_delay.side_effect = lambda scan_id: run_scan(scan_id)
            req = self.submit_and_confirm(contact="on")
        self.assertTrue(all(s.status == Scan.Status.SUCCEEDED for s in req.scans.all()))
        stored = Finding.objects.filter(scan__in=req.scans.all()).first()
        self.assertEqual(stored.evidence["contact"], "[REDACTED:email]")
        mail.outbox.clear()
        self.assertEqual(tasks.watch_public_request(str(req.pk)),
                         PublicScanRequest.Status.REPORTED)
        message = mail.outbox[0]
        self.assertEqual(len(message.attachments), 2)
        self.assertIn("Overall status: Red", message.body)
        self.assertNotIn("jane.doe@victim-mail.co.uk", message.body)
        self.assertEqual(PublicLead.objects.get().light, "red")
