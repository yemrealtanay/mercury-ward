"""Marking a finding as "not applicable" (FindingFeedback). No network."""

from __future__ import annotations

import json
import secrets

from django.contrib.auth import get_user_model
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

from apps.scans import feedback
from apps.scans.models import FEEDBACK_NOTE_MAX_CHARS, Finding, FindingFeedback, Scan, Target
from explanations.loader import plain_texts
from reports import business, combined, render_report, report_summary, technical

from .test_web_checks import CheckTestCase

HSTS = "http-headers.hsts-missing"
CSP = "http-headers.csp-missing"
NOTE = "We redirect at the load balancer NOTE-MARKER"
HEADING = "Marked as not applicable by the user"


class CleanNoteTests(SimpleTestCase):
    def test_plain_text_and_limit(self):
        self.assertEqual(feedback.clean_note("  a\x00b\n\n c  "), "a b c")
        self.assertEqual(feedback.clean_note(None), "")
        self.assertEqual(len(feedback.clean_note("x" * FEEDBACK_NOTE_MAX_CHARS)),
                         FEEDBACK_NOTE_MAX_CHARS)
        with self.assertRaises(ValueError):
            feedback.clean_note("x" * (FEEDBACK_NOTE_MAX_CHARS + 1))


class MarkViewTests(CheckTestCase):
    def setUp(self):
        super().setUp()
        self.check = self.make_check()
        self.hsts = self.add_finding(self.check, severity="medium", code=HSTS)

    def mark(self, finding=None, note=NOTE, check=None):
        url = reverse("web:check-mark-not-applicable", args=[(check or self.check).id])
        return self.client.post(url, {"finding": (finding or self.hsts).pk, "note": note})

    def unmark(self, finding=None, check=None):
        url = reverse("web:check-unmark-not-applicable", args=[(check or self.check).id])
        return self.client.post(url, {"finding": (finding or self.hsts).pk})

    def test_owner_marks_and_the_finding_leaves_the_traffic_light(self):
        self.assertContains(self.page(self.check), "Some things need attention")
        response = self.mark()
        self.assertEqual(response.status_code, 302)
        row = FindingFeedback.objects.get()
        self.assertEqual((row.user, row.target, row.code, row.note),
                         (self.alice, self.target, HSTS, NOTE))
        page = self.page(self.check)
        self.assertContains(page, "No serious problems found")
        self.assertContains(page, "Marked as not applicable by you")
        self.assertContains(page, plain_texts(HSTS)["title"])
        self.assertContains(page, "Your note: " + NOTE)  # the owner sees the note
        self.assertContains(page, "Undo")
        self.assertNotContains(page, HSTS)  # codes never on the page

    def test_marking_again_updates_the_note(self):
        self.mark()
        self.mark(note="second")
        self.assertEqual(FindingFeedback.objects.get().note, "second")

    def test_undo_makes_it_count_again(self):
        self.mark()
        self.assertEqual(self.unmark().status_code, 302)
        self.assertFalse(FindingFeedback.objects.exists())
        page = self.page(self.check)
        self.assertContains(page, "Some things need attention")
        self.assertNotContains(page, "Marked as not applicable by you")

    def test_note_longer_than_the_limit_is_refused(self):
        response = self.mark(note="x" * (FEEDBACK_NOTE_MAX_CHARS + 1))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(FindingFeedback.objects.exists())

    def test_note_is_plain_text(self):
        self.mark(note="<script>alert(1)</script>")
        page = self.page(self.check)
        self.assertNotContains(page, "<script>alert(1)</script>")
        self.assertContains(page, "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_another_user_cannot_mark_or_undo_someone_elses_finding(self):
        bob = Client()
        bob.force_login(self.bob)
        for name in ("web:check-mark-not-applicable", "web:check-unmark-not-applicable"):
            url = reverse(name, args=[self.check.id])
            self.assertEqual(bob.post(url, {"finding": self.hsts.pk}).status_code, 404, name)
        self.assertFalse(FindingFeedback.objects.exists())
        # Nor through his own check: the finding must belong to the posted check.
        bobs_check = self.make_check(user=self.bob)
        url = reverse("web:check-mark-not-applicable", args=[bobs_check.id])
        self.assertEqual(bob.post(url, {"finding": self.hsts.pk}).status_code, 404)
        self.assertFalse(FindingFeedback.objects.exists())

    def test_anonymous_is_sent_to_login(self):
        url = reverse("web:check-mark-not-applicable", args=[self.check.id])
        response = Client().post(url, {"finding": self.hsts.pk})
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("web:login"), response["Location"])
        self.assertFalse(FindingFeedback.objects.exists())

    def test_post_only_and_csrf(self):
        url = reverse("web:check-mark-not-applicable", args=[self.check.id])
        self.assertEqual(self.client.get(url).status_code, 405)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.alice)
        self.assertEqual(strict.post(url, {"finding": self.hsts.pk}).status_code, 403)
        self.assertFalse(FindingFeedback.objects.exists())

    def test_unknown_or_bad_finding_is_404(self):
        url = reverse("web:check-mark-not-applicable", args=[self.check.id])
        for value in ("", "abc", "999999"):
            self.assertEqual(self.client.post(url, {"finding": value}).status_code, 404, value)

    def test_finding_of_a_failed_scan_cannot_be_marked(self):
        check = self.make_check(statuses=("failed", "succeeded"))
        scan = check.scans.get(scanner="http-headers")
        finding = Finding.objects.create(scan=scan, severity="high", code=CSP, title="t")
        self.assertEqual(self.mark(finding=finding, check=check).status_code, 404)

    def test_same_plain_title_from_two_codes_is_one_row_marked_together(self):
        # Two scanners, one plain title (an expired certificate).
        self.assertEqual(plain_texts("tls-certificate.expired")["title"],
                         plain_texts("tls-check.cert-expired")["title"])
        scan = self.check.scans.get(scanner="tls-cert")
        a = Finding.objects.create(scan=scan, severity="critical",
                                   code="tls-certificate.expired", title="t")
        Finding.objects.create(scan=scan, severity="critical", code="tls-check.cert-expired",
                               title="t")
        self.mark(finding=a)
        self.assertEqual(set(FindingFeedback.objects.values_list("code", flat=True)),
                         {"tls-certificate.expired", "tls-check.cert-expired"})


class ReportTests(CheckTestCase):
    def setUp(self):
        super().setUp()
        self.check = self.make_check()
        self.add_finding(self.check, severity="high", code=HSTS)
        self.add_finding(self.check, severity="low", code=CSP)
        feedback.mark(self.alice, self.target, HSTS, NOTE)
        self.scans = list(self.check.scans.all())
        self.scan = self.check.scans.get(scanner="http-headers")

    def test_single_business_report(self):
        ctx = business.build_context(self.scan)
        self.assertEqual(ctx["light"], "green")  # the high finding no longer counts
        self.assertEqual([f["title"] for f in ctx["findings"]], [plain_texts(CSP)["title"]])
        self.assertEqual(ctx["not_applicable"], [{"title": plain_texts(HSTS)["title"],
                                                  "count": 1}])
        html = render_report(self.scan, "business", "html").decode()
        self.assertIn(HEADING, html)
        self.assertNotIn("NOTE-MARKER", html)

    def test_summary_leaves_it_out(self):
        summary = report_summary(self.scan)
        self.assertEqual(summary["counts"]["total"], 1)
        self.assertEqual(summary["light"], "green")
        self.assertNotIn(plain_texts(HSTS)["title"], json.dumps(summary["top_actions"]))

    def test_single_technical_report(self):
        ctx = technical.build_context(self.scan)
        self.assertEqual([f["code"] for f in ctx["findings"]], [CSP])
        self.assertEqual(ctx["total_findings"], 1)
        self.assertEqual([r["code"] for r in ctx["not_applicable"]], [HSTS])
        html = render_report(self.scan, "technical", "html").decode()
        self.assertIn(HEADING, html)
        self.assertNotIn("NOTE-MARKER", html)

    def test_combined_reports(self):
        ctx = combined.build_business_context(self.scans)
        self.assertEqual(ctx["light"], "green")
        self.assertEqual(len(ctx["not_applicable"]), 1)
        self.assertEqual(combined.build_summary(self.scans)["counts"]["total"], 1)
        tctx = combined.build_technical_context(self.scans)
        self.assertEqual(tctx["total_findings"], 1)
        self.assertEqual([r["code"] for r in tctx["not_applicable"]], [HSTS])
        for kind in ("business", "technical"):
            html = combined.render_business_html(self.scans) if kind == "business" \
                else combined.render_technical_html(self.scans)
            self.assertIn(HEADING, html, kind)
            self.assertNotIn("NOTE-MARKER", html, kind)

    def test_marks_are_per_user_and_target(self):
        # Bob's identical scan of the same target is not affected by Alice's mark.
        now = timezone.now()
        bobs = Scan.objects.create(target=self.target, scanner="http-headers", user=self.bob,
                                   status=Scan.Status.SUCCEEDED, started_at=now,
                                   finished_at=now, coverage={"checks_run": ["a"]})
        Finding.objects.create(scan=bobs, severity="high", code=HSTS, title="t")
        self.assertEqual(business.build_context(bobs)["light"], "red")
        # Nor another target of Alice's.
        other = Target.objects.create(kind=Target.Kind.DOMAIN, value="other.example",
                                      name="other.example")
        alices = Scan.objects.create(target=other, scanner="http-headers", user=self.alice,
                                     status=Scan.Status.SUCCEEDED, started_at=now,
                                     finished_at=now, coverage={"checks_run": ["a"]})
        Finding.objects.create(scan=alices, severity="high", code=HSTS, title="t")
        self.assertEqual(business.build_context(alices)["light"], "red")

    def test_scans_without_a_user_never_have_marks(self):
        now = timezone.now()
        public = Scan.objects.create(target=self.target, scanner="http-headers", user=None,
                                     status=Scan.Status.SUCCEEDED, started_at=now,
                                     finished_at=now, coverage={"checks_run": ["a"]})
        Finding.objects.create(scan=public, severity="high", code=HSTS, title="t")
        self.assertEqual(feedback.codes_for_scan(public), frozenset())
        self.assertEqual(business.build_context(public)["light"], "red")

    def test_result_page_rows(self):
        rows = combined.finding_rows(self.scans)
        self.assertEqual([r["codes"] for r in rows["findings"]], [[CSP]])
        self.assertEqual([r["codes"] for r in rows["not_applicable"]], [[HSTS]])
        self.assertTrue(rows["not_applicable"][0]["finding_id"])


class AdminTests(TestCase):
    def setUp(self):
        User = get_user_model()
        password = secrets.token_urlsafe(16)
        self.staff = User.objects.create_superuser("staff", "staff@example.invalid", password)
        alice = User.objects.create_user("alice-private", password=password)
        target = Target.objects.create(kind=Target.Kind.DOMAIN, value="private-site.example",
                                       name="private-site.example")
        other = Target.objects.create(kind=Target.Kind.DOMAIN, value="second.example",
                                      name="second.example")
        feedback.mark(alice, target, HSTS, NOTE)
        feedback.mark(alice, other, HSTS, NOTE)
        feedback.mark(alice, target, CSP, "")
        self.row = FindingFeedback.objects.first()
        self.client.force_login(self.staff)

    def test_counts_per_code_only(self):
        page = self.client.get(reverse("admin:scans_findingfeedback_changelist"))
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self.assertIn(HSTS, html)
        self.assertIn(CSP, html)
        self.assertLess(html.index(HSTS), html.index(CSP))  # most marked first
        self.assertIn("<td>2</td>", html)
        for private in ("alice-private", "private-site.example", "second.example",
                        "NOTE-MARKER"):
            self.assertNotIn(private, html, private)

    def test_no_single_mark_pages(self):
        for suffix in (f"{self.row.pk}/change/", f"{self.row.pk}/delete/",
                       f"{self.row.pk}/history/", "add/"):
            url = reverse("admin:scans_findingfeedback_changelist") + suffix
            self.assertEqual(self.client.get(url).status_code, 404, suffix)

    def test_non_staff_cannot_open_it(self):
        User = get_user_model()
        member = User.objects.create_user("member", password=secrets.token_urlsafe(16))
        client = Client()
        client.force_login(member)
        response = client.get(reverse("admin:scans_findingfeedback_changelist"))
        self.assertEqual(response.status_code, 302)  # to the admin login

    def test_index_lists_it_without_add_link(self):
        html = self.client.get(reverse("admin:index")).content.decode()
        self.assertIn(reverse("admin:scans_findingfeedback_changelist"), html)
        self.assertNotIn(reverse("admin:scans_findingfeedback_changelist") + "add/", html)
