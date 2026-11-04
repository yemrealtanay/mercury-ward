import uuid

from django.db import IntegrityError, transaction
from django.test import TestCase

from apps.scans.models import Finding, Scan, Target


class TargetTests(TestCase):
    def test_kind_and_value_must_be_unique(self):
        Target.objects.create(kind=Target.Kind.DOMAIN, value="example.com", name="Example")
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Target.objects.create(
                    kind=Target.Kind.DOMAIN, value="example.com", name="Duplicate"
                )

    def test_same_value_with_different_kind_is_allowed(self):
        Target.objects.create(kind=Target.Kind.DOMAIN, value="example.com", name="Site")
        Target.objects.create(kind=Target.Kind.URL, value="example.com", name="URL")
        self.assertEqual(Target.objects.filter(value="example.com").count(), 2)

    def test_str_and_default_kind(self):
        target = Target.objects.create(value="example.org", name="Example")
        self.assertEqual(target.kind, Target.Kind.DOMAIN)
        self.assertIn("example.org", str(target))


class ScanTests(TestCase):
    def setUp(self):
        self.target = Target.objects.create(
            kind=Target.Kind.URL, value="https://example.com", name="Example"
        )

    def test_defaults(self):
        scan = Scan.objects.create(target=self.target, scanner="http-headers")
        self.assertEqual(scan.status, Scan.Status.QUEUED)
        self.assertIsInstance(scan.id, uuid.UUID)
        self.assertIsNone(scan.started_at)
        self.assertIsNone(scan.finished_at)
        self.assertIsNone(scan.duration_seconds)
        self.assertEqual(scan.requested_by, "")
        self.assertEqual(scan.error, "")

    def test_ordering_newest_first(self):
        first = Scan.objects.create(target=self.target, scanner="http-headers")
        second = Scan.objects.create(target=self.target, scanner="http-headers")
        self.assertEqual(list(Scan.objects.all()), [second, first])

    def test_duration_seconds(self):
        from datetime import timedelta

        scan = Scan.objects.create(target=self.target, scanner="http-headers")
        scan.started_at = scan.created_at
        scan.finished_at = scan.created_at + timedelta(seconds=2, microseconds=500000)
        self.assertAlmostEqual(scan.duration_seconds, 2.5, places=3)

    def test_str(self):
        scan = Scan.objects.create(target=self.target, scanner="http-headers")
        self.assertIn(str(scan.id), str(scan))
        self.assertIn("http-headers", str(scan))


class FindingTests(TestCase):
    def setUp(self):
        target = Target.objects.create(
            kind=Target.Kind.DOMAIN, value="example.com", name="Example"
        )
        self.scan = Scan.objects.create(target=target, scanner="http-headers")

    def test_defaults_and_str(self):
        finding = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.MEDIUM, title="Missing CSP"
        )
        self.assertEqual(finding.description, "")
        self.assertEqual(finding.location, "")
        self.assertEqual(finding.evidence, {})
        self.assertIn("Missing CSP", str(finding))
        self.assertIn("Medium", str(finding))

    def test_ordering_is_created_at_ascending(self):
        first = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.LOW, title="First"
        )
        second = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.CRITICAL, title="Second"
        )
        self.assertEqual(list(self.scan.findings.all()), [first, second])

    def test_sorted_findings_puts_severe_first(self):
        low = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.LOW, title="Low"
        )
        critical = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.CRITICAL, title="Critical"
        )
        medium = Finding.objects.create(
            scan=self.scan, severity=Finding.Severity.MEDIUM, title="Medium"
        )
        ordered = Finding.sorted_findings(self.scan.findings.all())
        self.assertEqual([f.pk for f in ordered], [critical.pk, medium.pk, low.pk])
        self.assertEqual(Finding.SEVERITY_RANK[Finding.Severity.CRITICAL], 4)
