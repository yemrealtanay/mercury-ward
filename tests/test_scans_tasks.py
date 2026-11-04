import logging

from django.test import TestCase, override_settings

from apps.scans.models import Scan, Target
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, FindingData, ScanResult, ScannerValidationError
from scanners.registry import scanners


def setUpModule():
    # Expected failures are logged with a traceback by the task; keep test
    # output readable without hiding anything in production.
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


def _mk_scan(scanner_slug="stub-ok"):
    target = Target.objects.create(
        kind=Target.Kind.URL, value="https://example.com", name="Example"
    )
    return Scan.objects.create(target=target, scanner=scanner_slug)


class StubOkScanner(BaseScanner):
    slug = "stub-ok"
    name = "Stub OK scanner"
    target_kinds = ("url", "domain")

    def validate(self, target):
        if not target.value:
            raise ScannerValidationError("empty")

    def run(self, target, *, scan=None):
        return ScanResult(
            findings=[
                FindingData(
                    severity="high",
                    title="Stub high finding",
                    description="Something bad.",
                    location=target.value,
                    evidence={"stub": True},
                ),
                FindingData(severity="info", title="Stub info finding"),
            ],
            metadata={"stub": "ok"},
        )


class StubBoomScanner(BaseScanner):
    slug = "stub-boom"
    name = "Stub failing scanner"
    target_kinds = ("url",)

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        raise RuntimeError("scanner exploded")


class RunScanSuccessTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubOkScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubOkScanner.slug)
        super().tearDownClass()

    @override_settings(CELERY_TASK_ALWAYS_EAGER=True)
    def test_run_scan_creates_findings_and_marks_succeeded(self):
        scan = _mk_scan("stub-ok")
        outcome = run_scan(str(scan.id))

        self.assertEqual(outcome["status"], Scan.Status.SUCCEEDED)
        self.assertEqual(outcome["finding_count"], 2)

        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.SUCCEEDED)
        self.assertIsNotNone(scan.started_at)
        self.assertIsNotNone(scan.finished_at)
        self.assertEqual(scan.error, "")
        self.assertIsNotNone(scan.duration_seconds)
        self.assertGreaterEqual(scan.duration_seconds, 0)

        findings = list(scan.findings.all())
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {f.title for f in findings}, {"Stub high finding", "Stub info finding"}
        )
        high = next(f for f in findings if f.title == "Stub high finding")
        self.assertEqual(high.severity, "high")
        self.assertEqual(high.evidence, {"stub": True})
        self.assertEqual(high.location, "https://example.com")

    @override_settings(CELERY_TASK_ALWAYS_EAGER=True)
    def test_run_scan_with_eager_delay(self):
        scan = _mk_scan("stub-ok")
        run_scan.delay(str(scan.id))
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.SUCCEEDED)
        self.assertEqual(scan.findings.count(), 2)

    def test_missing_scan_returns_cleanly(self):
        outcome = run_scan("11111111-1111-1111-1111-111111111111")
        self.assertEqual(outcome["status"], "missing")

    def test_invalid_scan_id_returns_cleanly(self):
        outcome = run_scan("not-a-uuid")
        self.assertEqual(outcome["status"], "missing")


class RunScanFailureTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(StubBoomScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(StubBoomScanner.slug)
        super().tearDownClass()

    def test_scanner_exception_marks_scan_failed(self):
        scan = _mk_scan("stub-boom")
        outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], Scan.Status.FAILED)

        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertIn("scanner exploded", scan.error)
        self.assertIn("RuntimeError", scan.error)
        self.assertIsNotNone(scan.finished_at)
        self.assertEqual(scan.findings.count(), 0)

    def test_unknown_scanner_marks_scan_failed(self):
        scan = _mk_scan("does-not-exist")
        outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], Scan.Status.FAILED)

        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertIn("Unknown scanner", scan.error)

    def test_error_text_is_truncated(self):
        from apps.scans.tasks import MAX_ERROR_LENGTH, _truncate

        self.assertLessEqual(len(_truncate("x" * (MAX_ERROR_LENGTH * 2))), MAX_ERROR_LENGTH)
