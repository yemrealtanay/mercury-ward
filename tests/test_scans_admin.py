"""Staff admin pages of scans: read-only, operational fields only. No network.

Staff never see report content of any user (logged-in or public check):
no finding title, description, evidence or location, no scan metadata,
coverage or error text, no reports.
"""

from __future__ import annotations

import secrets

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.scans import feedback
from apps.scans.models import AuditLog, DomainVerification, Finding, Scan, Target

HOST = "private-site.example"
MARKERS = ("TITLE-MARKER", "DESCRIPTION-MARKER", "EVIDENCE-MARKER", "LOCATION-MARKER",
           "METADATA-MARKER", "COVERAGE-MARKER", "ERROR-MARKER", "ASSET-MARKER")


class ScanAdminPrivacyTests(TestCase):
    def setUp(self):
        cache.clear()
        User = get_user_model()
        password = secrets.token_urlsafe(16)
        self.staff = User.objects.create_superuser("staff", "staff@example.invalid", password)
        self.alice = User.objects.create_user("alice", password=password)
        self.target = Target.objects.create(kind=Target.Kind.DOMAIN, value=HOST, name=HOST)
        now = timezone.now()
        common = dict(target=self.target, scanner="http-headers", status=Scan.Status.SUCCEEDED,
                      started_at=now, finished_at=now, error="ERROR-MARKER",
                      metadata={"note": "METADATA-MARKER"},
                      coverage={"checks_run": ["COVERAGE-MARKER"]})
        # One scan of a logged-in user, one of the public check (no user).
        self.user_scan = Scan.objects.create(user=self.alice, requested_by="web:alice", **common)
        self.public_scan = Scan.objects.create(user=None, requested_by="public", **common)
        self.findings = []
        for scan in (self.user_scan, self.public_scan):
            for code in ("http-headers.csp-missing", "http-headers.hsts-missing"):
                self.findings.append(Finding.objects.create(
                    scan=scan, severity="critical", code=code, title="TITLE-MARKER",
                    description="DESCRIPTION-MARKER", location="https://x/LOCATION-MARKER",
                    evidence={"value": "EVIDENCE-MARKER"}))
            scan.assets.create(hostname="ASSET-MARKER.example", source="crt.sh")
        self.audit = AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=self.user_scan)
        self.verification = DomainVerification.objects.create(user=self.alice, hostname=HOST)
        feedback.mark(self.alice, self.target, "http-headers.csp-missing", "NOTE-MARKER")
        self.client.force_login(self.staff)

    def tearDown(self):
        cache.clear()

    def get(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return response.content.decode()

    def assert_no_content(self, html, where):
        for marker in (*MARKERS, "NOTE-MARKER"):
            self.assertNotIn(marker, html, f"{marker} on {where}")
        self.assertNotIn("Critical", html, where)  # no severity either

    def pages(self):
        return {
            "scan list": reverse("admin:scans_scan_changelist"),
            "user scan": reverse("admin:scans_scan_change", args=[self.user_scan.pk]),
            "public scan": reverse("admin:scans_scan_change", args=[self.public_scan.pk]),
            "target list": reverse("admin:scans_target_changelist"),
            "target": reverse("admin:scans_target_change", args=[self.target.pk]),
            "audit list": reverse("admin:scans_auditlog_changelist"),
            "audit": reverse("admin:scans_auditlog_change", args=[self.audit.pk]),
            "verification list": reverse("admin:scans_domainverification_changelist"),
            "verification": reverse("admin:scans_domainverification_change",
                                    args=[self.verification.pk]),
            "not applicable counts": reverse("admin:scans_findingfeedback_changelist"),
            "index": reverse("admin:index"),
            "scans app": reverse("admin:app_list", args=["scans"]),
        }

    def test_superuser_sees_no_finding_or_report_content(self):
        for where, url in self.pages().items():
            self.assert_no_content(self.get(url), where)

    def test_scan_pages_show_operational_fields_and_the_finding_count(self):
        html = self.get(reverse("admin:scans_scan_changelist"))
        for text in (HOST, "http-headers", "alice", "public", str(self.user_scan.pk)):
            self.assertIn(text, html)
        self.assertIn('<td class="field-finding_count">2</td>', html)
        html = self.get(reverse("admin:scans_scan_change", args=[self.public_scan.pk]))
        self.assertIn(HOST, html)
        self.assertIn("Findings", html)
        self.assertNotIn("Reports", html)

    def test_no_add_change_delete_or_actions(self):
        models = {
            "scan": self.user_scan.pk, "target": self.target.pk, "auditlog": self.audit.pk,
            "domainverification": self.verification.pk,
        }
        before = (Scan.objects.count(), Target.objects.count(), AuditLog.objects.count(),
                  DomainVerification.objects.count())
        for name, pk in models.items():
            changelist = reverse(f"admin:scans_{name}_changelist")
            html = self.get(changelist)
            self.assertNotIn('name="action"', html, name)
            self.assertNotIn('class="action-select"', html, name)
            self.assertNotIn(changelist + "add/", html, name)
            self.assertEqual(self.client.get(changelist + "add/").status_code, 403, name)
            self.assertEqual(self.client.post(changelist + "add/", {}).status_code, 403, name)
            change = reverse(f"admin:scans_{name}_change", args=[pk])
            self.assertNotIn('type="submit"', self.get(change).split('id="content"')[1], name)
            self.assertEqual(self.client.post(change, {}).status_code, 403, name)
            delete = reverse(f"admin:scans_{name}_delete", args=[pk])
            self.assertEqual(self.client.get(delete).status_code, 403, name)
            self.assertEqual(self.client.post(delete, {"post": "yes"}).status_code, 403, name)
            # The bulk delete action does not exist; nothing is deleted.
            self.client.post(changelist, {"action": "delete_selected",
                                          "_selected_action": [pk], "post": "yes"})
        self.assertEqual(before, (Scan.objects.count(), Target.objects.count(),
                                  AuditLog.objects.count(), DomainVerification.objects.count()))
        self.user_scan.refresh_from_db()
        self.assertEqual(self.user_scan.status, Scan.Status.SUCCEEDED)

    def test_not_applicable_page_shows_counts_only(self):
        html = self.get(reverse("admin:scans_findingfeedback_changelist"))
        self.assertIn("http-headers.csp-missing", html)
        self.assertIn("<td>1</td>", html)
        for private in (HOST, "alice", "NOTE-MARKER"):
            self.assertNotIn(private, html, private)

    def test_finding_pages_are_gone(self):
        finding = self.findings[0]
        for base in ("/admin/scans/finding/", "/admin/scans/discoveredasset/"):
            for suffix in ("", f"{finding.pk}/change/", f"{finding.pk}/delete/", "add/"):
                self.assertEqual(self.client.get(base + suffix).status_code, 404, base + suffix)
        html = self.get(reverse("admin:index"))
        self.assertNotIn("/admin/scans/finding/", html)
        self.assertIn("/admin/scans/findingfeedback/", html)
        self.assertEqual(Finding.objects.count(), 4)

    def test_owner_still_opens_their_own_web_report(self):
        self.client.force_login(self.alice)
        response = self.client.get(reverse("web:report-html",
                                           args=[self.user_scan.pk, "technical"]))
        self.assertEqual(response.status_code, 200)
        self.assertIn("TITLE-MARKER", response.content.decode())
