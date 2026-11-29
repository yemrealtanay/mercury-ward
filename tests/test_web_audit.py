"""W-05: the audit log page."""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.scans.models import AuditLog, Scan, Target
from apps.web import views_audit

from .test_web_skeleton import NoInlineCodeTests

PASSWORD = "correct horse battery staple 42"
HOST = "example.co.uk"


class AuditPageTests(TestCase):
    check_page = NoInlineCodeTests.check_page
    INLINE_SCRIPT = NoInlineCodeTests.INLINE_SCRIPT
    STYLE_ATTR = NoInlineCodeTests.STYLE_ATTR
    STYLE_TAG = NoInlineCodeTests.STYLE_TAG
    HANDLER_ATTR = NoInlineCodeTests.HANDLER_ATTR
    EXTERNAL = NoInlineCodeTests.EXTERNAL

    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user("alice", password=PASSWORD)
        self.bob = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(self.alice)
        self.target = Target.objects.create(kind=Target.Kind.DOMAIN, value=HOST, name=HOST)

    def scan(self, user, requested_by=None):
        return Scan.objects.create(target=self.target, scanner="http-headers", user=user,
                                   requested_by=requested_by or user.get_username())

    def page(self, **params):
        response = self.client.get(reverse("web:audit"), params)
        self.assertEqual(response.status_code, 200)
        return response

    def test_login_required(self):
        self.client.logout()
        response = self.client.get(reverse("web:audit"))
        self.assertEqual(response.status_code, 302)

    def test_shows_own_entries_only(self):
        mine = self.scan(self.alice)
        theirs = self.scan(self.bob)
        AuditLog.record(AuditLog.Event.SCAN_SUCCEEDED, scan=mine, detail="3 finding(s)")
        AuditLog.record(AuditLog.Event.SCAN_SUCCEEDED, scan=theirs, detail="BOB-ONLY")
        AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value="refused.example",
                        scanner="tls-check", operator="alice", detail="web: not verified")
        AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value="bob.example",
                        operator="bob", detail="BOB-REFUSED")
        AuditLog.record(AuditLog.Event.DOMAIN_VERIFIED, target_value=HOST, operator="cli:alice")
        response = self.page()
        self.assertContains(response, "3 finding(s)")
        self.assertContains(response, "refused.example")
        self.assertContains(response, "Domain verified")
        self.assertContains(response, "command line")
        self.assertNotContains(response, "BOB-ONLY")
        self.assertNotContains(response, "BOB-REFUSED")
        self.assertNotContains(response, "bob.example")
        self.assertContains(response, reverse("web:scan-detail", args=[mine.id]))
        self.assertNotContains(response, str(theirs.id))

    def test_entries_stay_after_the_scan_is_deleted(self):
        scan = self.scan(self.alice)
        AuditLog.record(AuditLog.Event.SCAN_FAILED, scan=scan, detail="Timed out")
        scan.delete()
        response = self.page()
        self.assertContains(response, "Timed out")
        self.assertContains(response, HOST)
        self.assertContains(response, "Scan failed")

    def test_newest_first_and_paged(self):
        for i in range(views_audit.PAGE_SIZE + 5):
            AuditLog.record(AuditLog.Event.SCAN_REQUESTED, target_value=f"h{i:03d}.example",
                            operator="alice")
        first = self.page().content.decode()
        self.assertIn(f"h{views_audit.PAGE_SIZE + 4:03d}.example", first)
        self.assertNotIn("h000.example", first)
        self.assertIn("Older", first)
        second = self.page(page=2).content.decode()
        self.assertIn("h000.example", second)
        self.assertEqual(self.page(page="junk").status_code, 200)

    def test_long_detail_is_shortened(self):
        AuditLog.record(AuditLog.Event.SCAN_FAILED, target_value=HOST, operator="alice",
                        detail="x" * 1000)
        response = self.page()
        self.assertNotContains(response, "x" * (views_audit.MAX_DETAIL_CHARS + 1))
        self.assertContains(response, "…")

    def test_empty_state(self):
        self.assertContains(self.page(), "Nothing recorded yet")

    def test_no_inline_code(self):
        AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value=HOST, operator="alice",
                        detail="<script>alert(1)</script>")
        html = self.page().content.decode()
        self.check_page(html, "audit")
        self.assertIn("&lt;script&gt;", html)
