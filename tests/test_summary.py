"""S3-04: rule-based report summary (no AI).

No test touches the network: the summary reads only the database and the two
YAML files; the PDF test also blocks every socket.
"""

from __future__ import annotations

import inspect
import io
import json
import logging
import re
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase
from django.utils import timezone
from django.utils.html import escape

import reports
from apps.scans.models import Scan, Target
from explanations.loader import get_explanation, plain_texts
from reports import ReportNotReady, render_report, report_summary
from reports import summary as summary_mod
from reports.business import LIGHTS, build_context
from reports.summary import (
    MAX_TOP_ACTIONS,
    TEMPLATE_FIELDS,
    SummaryTemplateError,
    build_summary,
    fill,
    template_fields,
    templates,
)
from tests.test_business_report import JARGON, SECTOR_WORDS
from tests.test_reports import NO_SOCKETS, ReportFixtures, _pdf_layout_text

SECRET = "SECRET-XYZ"

CSP = "http-headers.csp-missing"
REFERRER = "http-headers.referrer-policy-missing"
ENV = "exposed-files.env-file"
GIT = "exposed-files.git-repository"
LISTING = "exposed-files.directory-listing"


def setUpModule():
    logging.disable(logging.CRITICAL)  # WeasyPrint logs the refused fetches


def tearDownModule():
    logging.disable(logging.NOTSET)


def title(code):
    return plain_texts(code)["title"]


class SummaryFixtures(ReportFixtures):
    def scan_at(self, minutes_ago, **kwargs):
        """A scan whose created_at/started_at lie ``minutes_ago`` in the past."""
        scan = self.make_scan(**kwargs)
        when = timezone.now() - timedelta(minutes=minutes_ago)
        Scan.objects.filter(pk=scan.pk).update(created_at=when, started_at=when,
                                               finished_at=when + timedelta(seconds=30))
        scan.refresh_from_db()
        return scan


# --------------------------------------------------------------------------- #
# Templates (summary.yaml)
# --------------------------------------------------------------------------- #

class TemplateTests(SimpleTestCase):
    def setUp(self):
        summary_mod.clear_cache()

    def test_every_template_has_exactly_its_fields(self):
        flat = templates()
        self.assertEqual(set(flat), set(TEMPLATE_FIELDS))
        for key, text in flat.items():
            self.assertEqual(template_fields(text), TEMPLATE_FIELDS[key], key)

    def test_every_template_fills_with_its_fields(self):
        for key, fields in TEMPLATE_FIELDS.items():
            text = fill(key, **{name: f"<{name}>" for name in fields})
            self.assertNotIn("{", text, key)
            self.assertNotIn("}", text, key)
            for name in fields:
                self.assertIn(f"<{name}>", text, key)

    def test_missing_or_extra_field_is_refused(self):
        with self.assertRaises(SummaryTemplateError):
            fill("intro", target="x")                       # date missing
        with self.assertRaises(SummaryTemplateError):
            fill("intro", target="x", date="y", count=1)    # extra field
        with self.assertRaises(SummaryTemplateError):
            fill("findings.none", title="x")

    def test_bad_placeholders_are_refused(self):
        for text in ("{target.__class__}", "{title[0]}", "{count!r}", "{count:>10}", "{}"):
            with self.assertRaises(SummaryTemplateError, msg=text):
                template_fields(text)

    def test_wrong_yaml_fails_loudly(self):
        original = summary_mod.TEMPLATE_FIELDS
        try:
            summary_mod.TEMPLATE_FIELDS = {**original, "intro": frozenset({"target"})}
            summary_mod.clear_cache()
            with self.assertRaises(SummaryTemplateError):
                templates()
            summary_mod.TEMPLATE_FIELDS = {**original, "headline.purple": frozenset()}
            summary_mod.clear_cache()
            with self.assertRaises(SummaryTemplateError):
                templates()
        finally:
            summary_mod.TEMPLATE_FIELDS = original
            summary_mod.clear_cache()

    def test_scanner_text_is_a_value_not_a_template(self):
        # A field value with braces is inserted literally, never formatted again.
        self.assertEqual(fill("first_action", title="{count} {0} {target.__class__}"),
                         templates()["first_action"].replace(
                             "{title}", "{count} {0} {target.__class__}"))

    def test_templates_are_plain_and_not_sector_specific(self):
        for key, text in templates().items():
            self.assertIsNone(SECTOR_WORDS.search(text), key)
            self.assertIsNone(JARGON.search(text), key)
            self.assertNotRegex(text, r"(?i)\b(CVE|CVSS|KEV|NVD|exploit|vulnerabilit\w*)\b", key)
            self.assertNotRegex(text, r"(?i)\b(AI|artificial intelligence|model)\b", key)

    def test_uk_spelling(self):
        joined = " ".join(templates().values())
        self.assertNotRegex(joined, r"(?i)\b(color|organization|analyze|center)\b")


# --------------------------------------------------------------------------- #
# Headline, counts, top actions, coverage
# --------------------------------------------------------------------------- #

class HeadlineTests(SummaryFixtures, TestCase):
    def finding(self, severity, code=REFERRER):
        return {"severity": severity, "code": code, "title": "t"}

    def assertHeadline(self, scan, light, key):
        summary = build_summary(scan)
        self.assertEqual(summary["light"], light)
        self.assertEqual(summary["headline"], fill(key, status=LIGHTS[light]["headline"]))
        self.assertTrue(summary["headline"].startswith(LIGHTS[light]["headline"]))
        self.assertEqual(summary["headline"].count(". "), 0)  # one sentence
        return summary

    def test_red(self):
        for severity in ("critical", "high"):
            scan = self.make_scan(findings=[self.finding("low"), self.finding(severity)])
            self.assertHeadline(scan, "red", "headline.red")

    def test_amber(self):
        scan = self.make_scan(findings=[self.finding("info"), self.finding("medium")])
        self.assertHeadline(scan, "amber", "headline.amber")

    def test_green_with_small_items(self):
        scan = self.make_scan(findings=[self.finding("low"), self.finding("info")])
        self.assertHeadline(scan, "green", "headline.green")

    def test_no_findings(self):
        summary = self.assertHeadline(self.make_scan(), "green", "headline.none")
        self.assertIn("does not mean your website is completely secure", summary["text"])
        self.assertEqual(summary["top_actions"], [])
        self.assertNotRegex(summary["text"].lower(), r"\b(all clear|fully secure|no vulnerabilities)\b")

    def test_counts(self):
        scan = self.make_scan(findings=[self.finding("high"), self.finding("high"),
                                        self.finding("low"), self.finding("bogus")])
        self.assertEqual(build_summary(scan)["counts"], {
            "critical": 0, "high": 2, "medium": 0, "low": 1, "info": 1, "total": 4,
        })


class TopActionTests(SummaryFixtures, TestCase):
    def test_order_and_limit(self):
        scan = self.make_scan(findings=[
            {"severity": "low", "code": REFERRER, "title": "a"},
            {"severity": "medium", "code": CSP, "title": "b"},
            {"severity": "critical", "code": ENV, "title": "c"},
            {"severity": "critical", "code": ENV, "title": "c again", "location": "/other"},
            {"severity": "high", "code": GIT, "title": "d"},
        ])
        actions = build_summary(scan)["top_actions"]
        self.assertLessEqual(len(actions), MAX_TOP_ACTIONS)
        self.assertEqual(len(actions), 3)
        # Most severe first; the label follows the severity (reports.severity).
        self.assertEqual([a["priority_label"] for a in actions],
                         ["Fix now", "Fix soon", "Good to fix"])
        self.assertEqual([a["title"] for a in actions], [title(ENV), title(GIT), title(CSP)])
        for action in actions:
            self.assertEqual(set(action), {"title", "what_to_do", "severity", "priority_label",
                                           "who_fixes"})
        # Same order as the business report's to-do list.
        self.assertEqual([a["title"] for a in actions],
                         [t["title"] for t in build_context(scan)["todo"][:3]])
        self.assertIn(f"Start with this one: {actions[0]['title']}.",
                      build_summary(scan)["text"])

    def test_fewer_than_three(self):
        scan = self.make_scan(findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        self.assertEqual(len(build_summary(scan)["top_actions"]), 1)


class CoverageNoteTests(SummaryFixtures, TestCase):
    def test_counts_in_plain_words(self):
        scan = self.make_scan(coverage={
            "checks_run": ["a", "b", "c"],
            "checks_skipped": [{"check": "d", "reason": f"boom {SECRET}"}],
        })
        note = build_summary(scan)["coverage_note"]
        # A reason that names no failure is a known limit (reports.business.skip_kind).
        self.assertEqual(note, "We ran 3 checks. 1 more check is outside what this check "
                               "covers (listed under Scope).")
        self.assertNotIn(SECRET, note)

    def test_limits_and_checks_that_could_not_run_are_counted_apart(self):
        scan = self.make_scan(coverage={
            "checks_run": ["a", "b"],
            "checks_skipped": [
                {"check": "c", "reason": "only the given page is read, not the rest"},
                {"check": "d", "reason": "on verified hosts only"},
                {"check": "e", "reason": "request timed out after 10 s"},
            ],
        })
        self.assertEqual(build_summary(scan)["coverage_note"],
                         "We ran 2 checks. 2 more checks are outside what this check covers "
                         "(listed under Scope). 1 check could not run.")

    def test_only_checks_that_could_not_run(self):
        scan = self.make_scan(coverage={
            "checks_run": ["a"],
            "checks_skipped": [{"check": "c", "reason": "timeout"},
                               {"check": "d", "reason": "connection refused"}],
        })
        self.assertEqual(build_summary(scan)["coverage_note"],
                         "We ran 1 check. 2 checks could not run.")

    def test_only_run(self):
        scan = self.make_scan(coverage={"checks_run": ["a"], "checks_skipped": []})
        self.assertEqual(build_summary(scan)["coverage_note"], "We ran 1 check.")

    def test_unknown(self):
        note = build_summary(self.make_scan(coverage={}))["coverage_note"]
        self.assertIn("do not have a record of which checks ran", note)

    def test_limited_data_note(self):
        limited = fill("coverage.limited_data")
        via_skip = self.make_scan(coverage={
            "checks_run": ["header-server"],
            "checks_skipped": [{"check": "known-vulnerabilities:complete-data",
                                "reason": "only the small seed data set is installed"}],
        })
        self.assertTrue(build_summary(via_skip)["coverage_note"].endswith(limited))
        via_metadata = self.make_scan(scanner="software-versions")
        Scan.objects.filter(pk=via_metadata.pk).update(
            metadata={"cve_data": {"seed_data": True, "generated_at": "x"}})
        via_metadata.refresh_from_db()
        self.assertIn(limited, build_summary(via_metadata)["coverage_note"])
        self.assertNotIn(limited, build_summary(self.make_scan())["coverage_note"])


# --------------------------------------------------------------------------- #
# Changes since the last scan
# --------------------------------------------------------------------------- #

class ChangesTests(SummaryFixtures, TestCase):
    def test_no_previous_scan(self):
        summary = build_summary(self.make_scan())
        self.assertIsNone(summary["changes_since_last"])
        self.assertNotIn("last check", summary["text"])

    def test_new_resolved_unchanged(self):
        previous = self.scan_at(60, findings=[
            {"severity": "medium", "code": CSP, "title": "x", "location": "https://example.com/"},
            {"severity": "low", "code": REFERRER, "title": "x", "location": "https://example.com/"},
            {"severity": "critical", "code": ENV, "title": "x", "location": "/a/.env"},
        ])
        current = self.scan_at(5, findings=[
            {"severity": "medium", "code": CSP, "title": "x", "location": "https://example.com/"},
            {"severity": "critical", "code": ENV, "title": "x", "location": "/b/.env"},
            {"severity": "high", "code": GIT, "title": "x", "location": "/.git/HEAD"},
        ])
        changes = build_summary(current)["changes_since_last"]
        self.assertEqual(changes["previous_scan_date"], previous.started_at.strftime("%d %B %Y"))
        self.assertEqual(changes["unchanged_count"], 1)
        # Same code, other location: counts as new + resolved. Critical first.
        self.assertEqual(changes["new"], [
            {"code": ENV, "title": title(ENV), "count": 1},
            {"code": GIT, "title": title(GIT), "count": 1},
        ])
        self.assertEqual({i["code"] for i in changes["resolved"]}, {ENV, REFERRER})
        self.assertEqual(changes["resolved"][0]["code"], ENV)  # most urgent first
        text = build_summary(current)["text"]
        self.assertIn("we found 2 items that we did not see before and no longer found 2 items",
                      text)
        dumped = json.dumps(changes)
        for location in ("/a/.env", "/b/.env", "/.git/HEAD", "https://example.com/"):
            self.assertNotIn(location, dumped)

    def test_nothing_changed(self):
        findings = [{"severity": "medium", "code": CSP, "title": "x", "location": "/"}]
        previous = self.scan_at(60, findings=findings)
        current = self.scan_at(5, findings=findings)
        summary = build_summary(current)
        self.assertEqual(summary["changes_since_last"], {
            "previous_scan_date": previous.started_at.strftime("%d %B %Y"),
            "new": [], "resolved": [], "unchanged_count": 1,
        })
        self.assertIn("Nothing has changed since your last check", summary["text"])

    def test_latest_previous_scan_is_used(self):
        self.scan_at(120, findings=[{"severity": "low", "code": REFERRER, "title": "x"}])
        self.scan_at(60, findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        current = self.scan_at(5, findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        changes = build_summary(current)["changes_since_last"]
        self.assertEqual((changes["new"], changes["resolved"], changes["unchanged_count"]),
                         ([], [], 1))

    def test_later_scans_are_not_previous(self):
        current = self.scan_at(60)
        self.scan_at(5, findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        self.assertIsNone(build_summary(current)["changes_since_last"])

    def test_other_users_scans_are_never_compared(self):
        self.scan_at(60, user=self.bob, findings=[
            {"severity": "critical", "code": ENV, "title": SECRET, "location": SECRET},
        ])
        current = self.scan_at(5)
        summary = build_summary(current)
        self.assertIsNone(summary["changes_since_last"])
        self.assertNotIn(title(ENV), json.dumps(summary))
        # And bob does not see alice's scan either.
        bob_scan = self.scan_at(1, user=self.bob)
        changes = build_summary(bob_scan)["changes_since_last"]
        self.assertEqual(changes["resolved"][0]["code"], ENV)  # only his own earlier scan

    def test_staff_user_scans_are_not_mixed_in(self):
        staff = get_user_model().objects.create_user("root", password="root-test-pass-1",
                                                     is_staff=True)
        self.scan_at(60, user=staff, findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        self.assertIsNone(build_summary(self.scan_at(5))["changes_since_last"])

    def test_scan_without_user_is_never_compared(self):
        first = self.scan_at(60)
        second = self.scan_at(5)
        Scan.objects.filter(pk__in=[first.pk, second.pk]).update(user=None)
        second.refresh_from_db()
        self.assertIsNone(build_summary(second)["changes_since_last"])

    def test_other_scanner_or_target_is_not_mixed_in(self):
        other_target = Target.objects.create(kind="domain", value="example.org", name="example.org")
        self.scan_at(60, scanner="exposed-files")
        self.scan_at(50, target=other_target)
        self.assertIsNone(build_summary(self.scan_at(5))["changes_since_last"])

    def test_failed_or_unfinished_previous_scan_is_ignored(self):
        for status in (Scan.Status.FAILED, Scan.Status.RUNNING, Scan.Status.QUEUED):
            self.scan_at(60, status=status)
        self.assertIsNone(build_summary(self.scan_at(5))["changes_since_last"])

    def test_same_target_by_normalised_value(self):
        # The API stores "https://Example.com/" as the domain target example.com,
        # so both scans share one Target row and are compared.
        self.scan_at(60, findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        current = self.scan_at(5, target=Target.objects.get(kind="domain", value="example.com"))
        self.assertIsNotNone(build_summary(current)["changes_since_last"])

    def test_unknown_codes_are_not_returned(self):
        self.scan_at(60)
        current = self.scan_at(5, findings=[
            {"severity": "high", "code": f"<b>{SECRET}</b>", "title": "x"},
        ])
        changes = build_summary(current)["changes_since_last"]
        self.assertIsNone(changes["new"][0]["code"])
        self.assertNotIn(SECRET, json.dumps(build_summary(current)))


# --------------------------------------------------------------------------- #
# Determinism, text, no leaks, escaping
# --------------------------------------------------------------------------- #

class TextTests(SummaryFixtures, TestCase):
    def test_deterministic(self):
        self.scan_at(60, findings=[{"severity": "low", "code": REFERRER, "title": "x"}])
        current = self.scan_at(5, findings=[
            {"severity": "medium", "code": CSP, "title": "x"},
            {"severity": "critical", "code": ENV, "title": "x"},
        ])
        first, second = build_summary(current), build_summary(current)
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual(report_summary(current)["text"], first["text"])

    def test_two_to_four_sentences(self):
        self.scan_at(60)
        cases = [self.make_scan(),
                 self.make_scan(findings=[{"severity": "high", "code": GIT, "title": "x"}]),
                 self.scan_at(5, findings=[{"severity": "high", "code": GIT, "title": "x"}])]
        for scan in cases:
            text = build_summary(scan)["text"]
            sentences = [s for s in re.split(r"(?<=[.!?])\s+", text) if s]
            self.assertTrue(2 <= len(sentences) <= 4, text)
            self.assertNotIn("{", text)

    def test_text_mentions_masked_target_and_date(self):
        scan = self.make_scan()
        text = build_summary(scan)["text"]
        self.assertIn(f"We checked example.com on {scan.started_at.strftime('%d %B %Y')}.", text)

    def test_audience_hook(self):
        with self.assertRaises(ValueError):
            build_summary(self.make_scan(), audience="estate-agents")


class LeakTests(SummaryFixtures, TestCase):
    def hostile_findings(self):
        return [{
            "severity": "critical", "code": ENV,
            "title": f"Title {SECRET}",
            "location": f"https://example.com/.env?{SECRET}",
            "description": f"Description {SECRET}",
            "evidence": {"body": f"DB_PASSWORD={SECRET}"},
        }]

    def setUp(self):
        super().setUp()
        coverage = {"checks_run": [f"/.env {SECRET}"],
                    "checks_skipped": [{"check": f"/x {SECRET}", "reason": f"error {SECRET}"}]}
        self.previous = self.scan_at(60, findings=[{
            "severity": "low", "code": REFERRER, "title": SECRET, "location": SECRET,
            "description": SECRET, "evidence": {"k": SECRET}}], coverage=coverage)
        self.scan = self.scan_at(5, findings=self.hostile_findings(), coverage=coverage)

    def test_not_in_summary(self):
        self.assertNotIn(SECRET, json.dumps(build_summary(self.scan)))

    def test_not_in_html(self):
        for kind in ("business", "technical"):
            html = render_report(self.scan, kind, "html").decode("utf-8")
            start = html.index("<body>")
            summary_part = html[start:html.index("What we found" if kind == "business"
                                                 else "<h2>Findings</h2>")]
            self.assertNotIn(SECRET, summary_part, kind)
        self.assertNotIn(SECRET, render_report(self.scan, "business", "html").decode("utf-8"))

    def test_not_in_json_summary(self):
        out = io.StringIO()
        call_command("report", str(self.scan.pk), "--format", "json", "--user", "alice",
                     stdout=out, stderr=io.StringIO())
        payload = json.loads(out.getvalue())
        self.assertNotIn(SECRET, json.dumps(payload["summary"]))

    def test_not_in_business_pdf(self):
        html = render_report(self.scan, "business", "html").decode("utf-8")
        with NO_SOCKETS:
            text, pdf_title = _pdf_layout_text(html)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET, pdf_title)

    def test_target_password_masked(self):
        url = "https://alice:hunter2@example.com/"
        target = Target.objects.create(kind="url", value=url, name=url)
        scan = self.make_scan(target=target)
        summary = build_summary(scan)
        self.assertNotIn("hunter2", json.dumps(summary))
        self.assertIn("[REDACTED:password]", summary["text"])
        for kind in ("business", "technical"):
            self.assertNotIn("hunter2", render_report(scan, kind, "html").decode("utf-8"))


class EscapingTests(SummaryFixtures, TestCase):
    def test_hostile_target_is_escaped_in_reports(self):
        hostile = Target.objects.create(
            kind="url", value='https://example.com/"><script>alert(1)</script>',
            name="<img src=x onerror=alert(1)>",
        )
        self.scan_at(60, target=hostile)
        scan = self.scan_at(5, target=hostile, findings=[
            {"severity": "high", "code": "<script>alert(2)</script>", "title": "<iframe src=//e>"},
        ])
        summary = build_summary(scan)
        self.assertIn("<script>alert(1)</script>", summary["text"])  # raw data in the dict ...
        for kind in ("business", "technical"):
            html = render_report(scan, kind, "html").decode("utf-8")
            self.assertNotIn("<script>alert", html, kind)            # ... escaped in HTML
            self.assertNotIn("<iframe", html, kind)
            self.assertIn(escape(summary["text"]), html, kind)


# --------------------------------------------------------------------------- #
# Reports, contract, CLI
# --------------------------------------------------------------------------- #

class BusinessReportSummaryTests(SummaryFixtures, TestCase):
    def test_summary_box_after_cover(self):
        scan = self.make_scan(findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        html = render_report(scan, "business", "html").decode("utf-8")
        summary = build_summary(scan)
        markers = ["Overall status", "<h2>Summary</h2>", escape(summary["text"]), "What we found"]
        positions = [html.index(m, html.index("<body>")) for m in markers]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("What changed since your last check", html)
        # The box shows only the text; the headline is not repeated in the report
        # ("Overall status" already shows the traffic light).
        self.assertNotIn(escape(summary["headline"]), html)
        box = html[html.index('<div class="summary-box">'):html.index("What we found")]
        self.assertEqual(box.count("<p>"), 1)
        self.assertNotIn("headline", build_context(scan)["summary"])
        # The JSON summary still has the headline.
        self.assertIn("headline", report_summary(scan))

    def test_changes_section_only_with_previous_scan(self):
        self.scan_at(60, findings=[{"severity": "low", "code": REFERRER, "title": "x",
                                    "location": "/x"}])
        scan = self.scan_at(5, findings=[{"severity": "medium", "code": CSP, "title": "x",
                                          "location": "/y"}])
        html = render_report(scan, "business", "html").decode("utf-8")
        section = html[html.index("What changed since your last check"):html.index("What we found")]
        self.assertIn("New since then", section)
        self.assertIn(escape(title(CSP)), section)
        self.assertIn("No longer found", section)
        self.assertIn(escape(title(REFERRER)), section)
        self.assertIn("Still there from last time: <strong>0</strong> items", section)
        for raw in (CSP, REFERRER, "/x", "/y"):
            self.assertNotIn(raw, html)


class TechnicalReportSummaryTests(SummaryFixtures, TestCase):
    def test_cover_paragraph_and_changes_with_codes(self):
        self.scan_at(60, findings=[{"severity": "low", "code": REFERRER, "title": "x",
                                    "location": "/old-place"}])
        scan = self.scan_at(5, findings=[{"severity": "medium", "code": CSP, "title": "x",
                                          "location": "/new-place"}])
        html = render_report(scan, "technical", "html").decode("utf-8")
        summary = build_summary(scan)
        cover = html[:html.index("<h2>Summary</h2>")]
        self.assertIn(escape(summary["headline"]), cover)
        self.assertIn(escape(summary["text"]), cover)
        section = html[html.index("Changes since the last scan"):html.index("<h2>Findings</h2>")]
        self.assertIn(f"<code>{CSP}</code>", section)
        self.assertIn(f"<code>{REFERRER}</code>", section)
        self.assertIn(escape(get_explanation(CSP)["title"]), section)
        self.assertNotIn("/old-place", html)
        self.assertNotIn("/new-place", section)

    def test_no_changes_section_without_previous_scan(self):
        html = render_report(self.make_scan(), "technical", "html").decode("utf-8")
        self.assertNotIn("Changes since the last scan", html)

    def test_pdf_still_renders(self):
        self.scan_at(60)
        scan = self.scan_at(5, findings=[{"severity": "high", "code": GIT, "title": "x"}])
        with NO_SOCKETS:
            for kind in ("technical", "business"):
                self.assertTrue(render_report(scan, kind, "pdf").startswith(b"%PDF-"))


class ContractTests(SummaryFixtures, TestCase):
    def test_signature(self):
        self.assertTrue(hasattr(reports, "report_summary"))
        self.assertEqual(list(inspect.signature(report_summary).parameters), ["scan"])

    def test_keys(self):
        summary = report_summary(self.make_scan())
        self.assertEqual(set(summary), {"audience", "light", "headline", "counts", "top_actions",
                                        "coverage_note", "changes_since_last", "text"})

    def test_not_ready(self):
        for status in (Scan.Status.QUEUED, Scan.Status.RUNNING, Scan.Status.FAILED):
            with self.assertRaises(ReportNotReady):
                report_summary(self.make_scan(status=status))


class CliJsonSummaryTests(SummaryFixtures, TestCase):
    def run_json(self, scan):
        out = io.StringIO()
        call_command("report", str(scan.pk), "--format", "json", "--user", "alice",
                     stdout=out, stderr=io.StringIO())
        return json.loads(out.getvalue())

    def test_summary_key_added_and_other_fields_unchanged(self):
        from apps.scans.api import serialize_scan

        scan = self.make_scan(findings=[{"severity": "medium", "code": CSP, "title": "x"}])
        payload = self.run_json(scan)
        self.assertEqual(payload["summary"], json.loads(json.dumps(build_summary(scan))))
        expected = json.loads(json.dumps(serialize_scan(scan), default=str))
        for key, value in expected.items():
            if key == "findings":
                for got, want in zip(payload["findings"], value):
                    self.assertEqual({k: got[k] for k in want}, want)
            else:
                self.assertEqual(payload[key], value, key)

    def test_summary_null_for_unfinished_scan(self):
        self.assertIsNone(self.run_json(self.make_scan(status=Scan.Status.FAILED))["summary"])
