"""W-02: domains, quick passive check and the verification panel.

No network: DNS (A/AAAA, TXT, NS) and the Celery queue are mocked; e-mail
uses Django's in-memory backend.
"""

import re
from unittest import mock

import dns.resolver
from django.contrib.auth import get_user_model
from django.contrib.staticfiles import finders
from django.core import mail
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from apps.scans import verification
from apps.scans.models import AuditLog, DomainVerification, Scan, Target
from apps.web import domains as dom
from apps.web.models import WebsiteCheck, Domain
from scanners.http_headers import check_headers
from scanners.registry import scanners

from .test_web_skeleton import NoInlineCodeTests

PASSWORD = "correct horse battery staple 42"
PUBLIC_IP = "93.184.216.34"
DNS = {
    "example.co.uk": [PUBLIC_IP],
    "shop.example.co.uk": [PUBLIC_IP],
    "other.example": [PUBLIC_IP],
    "intranet.example.co.uk": ["10.0.0.5"],
}


def fake_resolve(host):
    from scanners.base import ScannerValidationError

    if host in DNS:
        return list(DNS[host])
    raise ScannerValidationError(f"Host {host!r} could not be resolved.")


class DomainTestCase(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(self.alice)
        patches = [
            mock.patch("scanners.netguard.resolve_host", side_effect=fake_resolve),
            mock.patch("apps.web.domains._lookup_zone_ns",
                       return_value=("example.co.uk", ["ns01.domaincontrol.com",
                                                       "ns02.domaincontrol.com"])),
            mock.patch("apps.web.domains.enqueue_scan"),
            mock.patch("apps.scans.verification._lookup_txt",
                       side_effect=dns.resolver.NXDOMAIN()),
        ]
        self.resolve, self.ns, self.enqueue, self.txt = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)

    def tearDown(self):
        cache.clear()

    def add(self, host="example.co.uk", client=None):
        return (client or self.client).post(reverse("web:domains"), {"hostname": host})

    def url(self, name, host="example.co.uk"):
        return reverse(name, args=[host])

    def start_verification(self, host="example.co.uk"):
        self.client.post(self.url("web:domain-verify", host))
        return DomainVerification.objects.get(user=self.alice, hostname=host)


class AddDomainTests(DomainTestCase):
    def test_add_and_list(self):
        response = self.add("Example.CO.uk.")
        self.assertRedirects(response, self.url("web:domain-detail"))
        self.assertTrue(Domain.objects.filter(user=self.alice, hostname="example.co.uk").exists())
        page = self.client.get(reverse("web:domains"))
        self.assertContains(page, "example.co.uk")
        self.assertContains(page, "Not checked yet")
        self.assertContains(page, "Check now")

    def test_pasted_url_is_reduced_to_the_hostname(self):
        self.add("https://shop.example.co.uk/about?x=1")
        self.assertTrue(Domain.objects.filter(hostname="shop.example.co.uk").exists())

    def test_refused_values_get_a_plain_message(self):
        cases = {
            "": "Please enter a website address",
            "not a domain": "does not look like a domain name",
            "93.184.216.34": "not an IP address",
            "localhost": "full domain name",
            "-bad.example.co.uk": "does not look like a domain name",
            "exa_mple.co.uk": "does not look like a domain name",
            "--proxy=evil.example": "does not look like a domain name",
            "nowhere.example.co.uk": "could not find a public website",
            "intranet.example.co.uk": "could not find a public website",
        }
        for value, text in cases.items():
            response = self.add(value)
            self.assertEqual(response.status_code, 400, value)
            self.assertContains(response, text, status_code=400)
        self.assertFalse(Domain.objects.exists())

    def test_adding_twice_keeps_one_row(self):
        self.add()
        self.add()
        self.assertEqual(Domain.objects.filter(user=self.alice).count(), 1)

    def test_domain_limit(self):
        for i in range(20):
            Domain.objects.create(user=self.alice, hostname=f"d{i}.example.co.uk")
        self.add()
        self.assertFalse(Domain.objects.filter(hostname="example.co.uk").exists())

    def test_adding_grants_no_verification(self):
        self.add()
        self.assertFalse(DomainVerification.objects.exists())


class IsolationTests(DomainTestCase):
    """Bob cannot see or act on Alice's domain, even knowing its hostname."""

    def setUp(self):
        super().setUp()
        self.add()
        self.row = self.start_verification()
        self.bob_client = Client()
        self.bob_client.force_login(self.bob)

    def test_every_page_and_action_is_404_for_another_user(self):
        self.assertEqual(self.bob_client.get(self.url("web:domain-detail")).status_code, 404)
        for name in ["web:domain-quick-check", "web:domain-verify", "web:domain-verify-rotate",
                     "web:domain-verify-check", "web:domain-verify-send", "web:domain-remove"]:
            response = self.bob_client.post(self.url(name), {"email": "x@example.org"})
            self.assertEqual(response.status_code, 404, name)
        self.assertFalse(Scan.objects.exists())
        self.assertEqual(len(mail.outbox), 0)
        self.assertTrue(Domain.objects.filter(user=self.alice).exists())
        self.assertFalse(DomainVerification.objects.filter(user=self.bob).exists())
        self.row.refresh_from_db()
        self.assertEqual(self.row.token, DomainVerification.objects.get(pk=self.row.pk).token)

    def test_other_users_list_does_not_show_it(self):
        page = self.bob_client.get(reverse("web:domains"))
        self.assertNotContains(page, self.url("web:domain-detail"))
        self.assertContains(page, "Add your first website")

    def test_anonymous_users_are_sent_to_login(self):
        anon = Client()
        for name in ["web:domain-detail"]:
            response = anon.get(self.url(name))
            self.assertEqual(response.status_code, 302)
            self.assertIn(reverse("web:login"), response["Location"])
        response = anon.post(self.url("web:domain-quick-check"))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Scan.objects.exists())

    def test_actions_need_post(self):
        for name in ["web:domain-quick-check", "web:domain-verify", "web:domain-verify-rotate",
                     "web:domain-verify-check", "web:domain-verify-send", "web:domain-remove"]:
            self.assertEqual(self.client.get(self.url(name)).status_code, 405, name)

    def test_actions_need_a_csrf_token(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.alice)
        for name in ["web:domain-quick-check", "web:domain-verify-rotate",
                     "web:domain-verify-send", "web:domain-remove"]:
            response = client.post(self.url(name), {"email": "x@example.org"})
            self.assertEqual(response.status_code, 403, name)
        response = client.post(reverse("web:domains"), {"hostname": "other.example"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Scan.objects.exists())
        self.assertEqual(len(mail.outbox), 0)


class QuickCheckTests(DomainTestCase):
    def setUp(self):
        super().setUp()
        self.add()

    def test_starts_every_passive_domain_scanner_and_no_active_one(self):
        response = self.client.post(self.url("web:domain-quick-check"))
        # W-08: one website check groups the scans; the user lands on its result page.
        check = WebsiteCheck.objects.get(user=self.alice)
        self.assertRedirects(response, reverse("web:check-detail", args=[check.id]))
        self.assertEqual(set(check.scans.all()), set(Scan.objects.filter(user=self.alice)))
        self.assertEqual(check.source, WebsiteCheck.Source.MANUAL)
        started = set(Scan.objects.filter(user=self.alice).values_list("scanner", flat=True))
        expected = set(dom.passive_domain_scanners())
        self.assertEqual(started, expected)
        self.assertTrue(expected)
        for slug in started:
            self.assertFalse(scanners.get(slug).is_active, slug)
        self.assertEqual(self.enqueue.call_count, len(expected))
        scan = Scan.objects.filter(user=self.alice).first()
        self.assertEqual(scan.requested_by, "alice")
        self.assertEqual((scan.target.kind, scan.target.value), (Target.Kind.DOMAIN, "example.co.uk"))
        self.assertEqual(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REQUESTED).count(),
                         len(expected))

    def test_second_click_is_rate_limited(self):
        self.client.post(self.url("web:domain-quick-check"))
        count = Scan.objects.count()
        response = self.client.post(self.url("web:domain-quick-check"), follow=True)
        self.assertEqual(Scan.objects.count(), count)
        self.assertContains(response, "checked a few minutes ago")
        self.assertEqual(WebsiteCheck.objects.count(), 1)

    def test_running_scans_are_not_started_again(self):
        self.client.post(self.url("web:domain-quick-check"))
        cache.clear()  # rate limit gone, scans still queued
        count = Scan.objects.count()
        response = self.client.post(self.url("web:domain-quick-check"), follow=True)
        self.assertEqual(Scan.objects.count(), count)
        self.assertContains(response, "already running")

    def test_scans_are_listed_on_the_domain_page(self):
        self.client.post(self.url("web:domain-quick-check"))
        page = self.client.get(self.url("web:domain-detail"))
        check = WebsiteCheck.objects.get(user=self.alice)
        self.assertContains(page, "Checking your website")
        self.assertContains(page, f"0 of {check.scans.count()} checks done")
        self.assertContains(page, reverse("web:check-detail", args=[check.id]))
        # The single checks are still listed under "Advanced".
        self.assertContains(page, scanners.get("http-headers").name)


class VerificationPanelTests(DomainTestCase):
    def setUp(self):
        super().setUp()
        self.add()

    def test_token_is_shown_exactly_once(self):
        row = self.start_verification()
        value = verification.txt_record_value(row.token)
        first = self.client.get(self.url("web:domain-detail"))
        self.assertContains(first, value)
        self.assertIn("no-store", first["Cache-Control"])
        second = self.client.get(self.url("web:domain-detail"))
        self.assertNotContains(second, row.token)
        self.assertContains(second, "Shown only once")
        self.assertContains(second, "_mercuryward")

    def test_starting_again_does_not_show_the_token_again(self):
        row = self.start_verification()
        self.client.get(self.url("web:domain-detail"))
        self.client.post(self.url("web:domain-verify"))
        self.assertNotContains(self.client.get(self.url("web:domain-detail")), row.token)

    def test_token_never_in_the_session_or_messages(self):
        row = self.start_verification()
        session = dict(self.client.session.items())
        self.assertNotIn(row.token, repr(session))
        response = self.client.post(self.url("web:domain-verify-check"), follow=True)
        for message in response.context["messages"]:
            self.assertNotIn(row.token, str(message))

    def test_new_code_replaces_the_old_one_and_is_shown_once(self):
        old = self.start_verification().token
        self.client.get(self.url("web:domain-detail"))
        self.client.post(self.url("web:domain-verify-rotate"))
        new = DomainVerification.objects.get(user=self.alice).token
        self.assertNotEqual(old, new)
        page = self.client.get(self.url("web:domain-detail"))
        self.assertContains(page, new)
        self.assertNotContains(page, old)
        self.assertNotContains(self.client.get(self.url("web:domain-detail")), new)

    def test_check_now_messages(self):
        row = self.start_verification()
        cases = [
            (dns.resolver.NXDOMAIN(), "see the record yet"),
            (["mw-verify=something-else"], "value does not match"),
            (dns.exception.Timeout(), "try again in a few minutes"),
        ]
        for txt, text in cases:
            cache.clear()
            self.txt.side_effect = txt if isinstance(txt, Exception) else None
            self.txt.return_value = None if isinstance(txt, Exception) else txt
            response = self.client.post(self.url("web:domain-verify-check"), follow=True)
            self.assertContains(response, text)
        self.txt.side_effect = None
        self.txt.return_value = [verification.txt_record_value(row.token)]
        response = self.client.post(self.url("web:domain-verify-check"), follow=True)
        self.assertContains(response, "Verified.")
        row.refresh_from_db()
        self.assertTrue(row.is_verified)
        page = self.client.get(self.url("web:domain-detail"))
        self.assertContains(page, "Ownership verified")
        self.assertNotContains(page, row.token)

    def test_check_now_is_rate_limited(self):
        self.start_verification()
        for _ in range(20):
            self.client.post(self.url("web:domain-verify-check"))
        calls = self.txt.call_count
        response = self.client.post(self.url("web:domain-verify-check"), follow=True)
        self.assertEqual(self.txt.call_count, calls)
        self.assertContains(response, "Too many checks")

    def test_provider_guide_and_short_name(self):
        self.start_verification()
        page = self.client.get(self.url("web:domain-detail"))
        self.assertContains(page, "Your DNS is managed by GoDaddy")
        self.assertContains(page, '<code id="rec-name">_mercuryward</code>', html=False)
        # A subdomain gets the short name without the zone.
        self.add("shop.example.co.uk")
        self.start_verification("shop.example.co.uk")
        page = self.client.get(self.url("web:domain-detail", "shop.example.co.uk"))
        self.assertContains(page, '<code id="rec-name">_mercuryward.shop</code>', html=False)
        self.assertContains(page, "_mercuryward.shop.example.co.uk")

    def test_unknown_provider_or_dns_failure_gives_the_generic_guide(self):
        self.start_verification()
        self.ns.side_effect = dns.exception.Timeout()
        page = self.client.get(self.url("web:domain-detail"))
        self.assertContains(page, "How to add the record")
        self.assertContains(page, "_mercuryward.example.co.uk")

    def test_provider_matching(self):
        cases = {
            "ns1.livedns.co.uk": "fasthosts", "ns.123-reg.co.uk": "123-reg",
            "ns1045.ui-dns.com": "ionos", "ns1045.ui-dns.org": "ionos",
            "ada.ns.cloudflare.com": "cloudflare", "ns51.domaincontrol.com": "godaddy",
            "ns1.example-dns.net": None, "evilns.cloudflare.com.attacker.net": None,
            "notdomaincontrol.com": None,
        }
        for ns, key in cases.items():
            provider = dom.match_provider([ns])
            self.assertEqual(provider.key if provider else None, key, ns)


class WebPersonEmailTests(DomainTestCase):
    def setUp(self):
        super().setUp()
        self.add()
        self.row = self.start_verification()

    def send(self, email="web@agency.example"):
        return self.client.post(self.url("web:domain-verify-send"), {"email": email}, follow=True)

    def test_sent_only_to_the_address_typed(self):
        response = self.send()
        self.assertContains(response, "E-mail sent")
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.to, ["web@agency.example"])
        self.assertEqual(message.cc, [])
        self.assertEqual(message.bcc, [])
        self.assertEqual(message.recipients(), ["web@agency.example"])
        body = message.body
        self.assertIn(verification.txt_record_value(self.row.token), body)
        self.assertIn("_mercuryward.example.co.uk", body)
        self.assertIn("alice", body)
        self.assertIn("do\nnot add the record", body)
        self.assertIn("example.co.uk", message.subject)

    def test_header_injection_and_bad_addresses_send_nothing(self):
        for bad in ["", "not-an-email", "a@b.example\nBcc: x@evil.example",
                    "a@b.example, c@d.example"]:
            self.send(bad)
        self.assertEqual(len(mail.outbox), 0)

    def test_rate_limits(self):
        for _ in range(4):
            self.send()
        self.assertEqual(len(mail.outbox), 3)  # 3 per domain per day

    def test_same_recipient_is_limited_across_accounts(self):
        # W-05: three e-mails a day to one address, whoever sends them.
        for _ in range(2):
            self.send("Web@Agency.example")
        bob = Client()
        bob.force_login(self.bob)
        bob.post(reverse("web:domains"), {"hostname": "other.example"})
        bob.post(self.url("web:domain-verify", "other.example"))
        send = lambda: bob.post(self.url("web:domain-verify-send", "other.example"),
                                {"email": "web@agency.example"}, follow=True)
        send()
        response = send()
        self.assertEqual(len(mail.outbox), 3)
        # Same text as the per-account limit: no hint that others wrote to it.
        self.assertContains(response, "maximum number of e-mails for today")
        bob.post(self.url("web:domain-verify-send", "other.example"),
                 {"email": "someone.else@agency.example"})
        self.assertEqual(len(mail.outbox), 4)

    def test_needs_a_started_verification(self):
        self.row.delete()
        self.send()
        self.assertEqual(len(mail.outbox), 0)

    def test_token_and_address_are_not_logged(self):
        with self.assertLogs("apps.web", level="INFO") as logs:
            self.send("private.person@agency.example")
        output = "\n".join(logs.output)
        self.assertNotIn(self.row.token, output)
        self.assertNotIn("private.person", output)

    @override_settings(EMAIL_BACKEND="tests.test_web_domains.BrokenBackend")
    def test_sending_error_is_reported_plainly(self):
        response = self.send()
        self.assertContains(response, "could not be sent")


class BrokenBackend:
    def __init__(self, *args, **kwargs):
        pass

    def send_messages(self, messages):
        raise OSError("smtp down")


class RemoveTests(DomainTestCase):
    def test_remove_keeps_scans_and_verification(self):
        self.add()
        self.start_verification()
        self.client.post(self.url("web:domain-quick-check"))
        response = self.client.post(self.url("web:domain-remove"))
        self.assertRedirects(response, reverse("web:domains"))
        self.assertFalse(Domain.objects.exists())
        self.assertTrue(DomainVerification.objects.filter(user=self.alice).exists())
        self.assertTrue(Scan.objects.exists())


class PageSafetyTests(DomainTestCase):
    """The new pages keep W-01's rules: our own header checks, no inline code."""

    def setUp(self):
        super().setUp()
        self.add()
        self.start_verification()

    @override_settings(SECURE_HSTS_SECONDS=31536000)
    def test_headers_are_clean_and_no_inline_code(self):
        # A fresh client: SecurityMiddleware reads SECURE_HSTS_SECONDS when it
        # is first built, and setUp's requests built it before the override.
        client = Client()
        client.force_login(self.alice)
        checker = NoInlineCodeTests()
        for path in [reverse("web:domains"), self.url("web:domain-detail")]:
            response = client.get(path, secure=True)
            self.assertEqual(response.status_code, 200, path)
            findings = check_headers(dict(response.headers.items()),
                                     url=f"https://testserver{path}")
            self.assertEqual([f.code for f in findings], [], path)
            html = response.content.decode()
            for pattern in (checker.INLINE_SCRIPT, checker.STYLE_ATTR, checker.STYLE_TAG,
                            checker.HANDLER_ATTR, checker.EXTERNAL):
                self.assertIsNone(pattern.search(html), f"{path}: {pattern.pattern}")

    def test_copy_script_is_a_static_file(self):
        self.assertIsNotNone(finders.find("web/js/copy.js"))
        html = self.client.get(self.url("web:domain-detail")).content.decode()
        self.assertTrue(re.search(r'<script src="/static/web/js/copy\.js" defer></script>', html))
