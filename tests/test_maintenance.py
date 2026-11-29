"""W-05: retention (90 days, PDFs included) and stuck scans / PDFs."""

from datetime import timedelta
from io import StringIO
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.scans import maintenance
from apps.scans.models import AuditLog, DiscoveredAsset, Finding, Scan, Target
from apps.scans.tasks import run_maintenance, run_scan
from apps.web.models import ReportFile

HOST = "example.co.uk"


class MaintenanceTestCase(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="x" * 20)
        self.now = timezone.now()

    def target(self, value=HOST, age_days=0):
        target, _ = Target.objects.get_or_create(kind=Target.Kind.DOMAIN, value=value,
                                                 defaults={"name": value})
        Target.objects.filter(pk=target.pk).update(
            created_at=self.now - timedelta(days=age_days))
        return target

    def scan(self, *, age_days=0, age_minutes=0, status=Scan.Status.SUCCEEDED, value=HOST,
             started_minutes_ago=None):
        created = self.now - timedelta(days=age_days, minutes=age_minutes)
        scan = Scan.objects.create(target=self.target(value, age_days=age_days),
                                   scanner="http-headers", user=self.user, status=status,
                                   requested_by="alice")
        started = (self.now - timedelta(minutes=started_minutes_ago)
                   if started_minutes_ago is not None else created)
        Scan.objects.filter(pk=scan.pk).update(created_at=created, started_at=started)
        scan.refresh_from_db()
        return scan

    def pdf(self, scan, *, status=ReportFile.Status.READY, age_days=0, requested_minutes_ago=0,
            kind="business"):
        row = ReportFile.objects.create(scan=scan, kind=kind, status=status,
                                        content=b"%PDF-1.7 secret report" if status == "ready"
                                        else None)
        ReportFile.objects.filter(pk=row.pk).update(
            created_at=self.now - timedelta(days=age_days),
            requested_at=self.now - timedelta(minutes=requested_minutes_ago))
        return row


class RetentionTests(MaintenanceTestCase):
    def test_old_scans_go_with_findings_assets_and_pdfs(self):
        old = self.scan(age_days=91)
        Finding.objects.create(scan=old, title="Old finding", severity="low")
        DiscoveredAsset.objects.create(scan=old, hostname="www.example.co.uk")
        self.pdf(old, age_days=91)
        self.pdf(old, age_days=10, kind="technical")  # made recently for an old scan
        AuditLog.record(AuditLog.Event.SCAN_SUCCEEDED, scan=old)
        recent = self.scan(age_days=89, value="recent.example.co.uk")
        Finding.objects.create(scan=recent, title="Recent finding", severity="low")
        recent_pdf = self.pdf(recent, age_days=89)

        result = maintenance.run(self.now)

        self.assertEqual(result.scans_deleted, 1)
        self.assertEqual(list(Scan.objects.all()), [recent])
        self.assertEqual(list(Finding.objects.values_list("title", flat=True)),
                         ["Recent finding"])
        self.assertFalse(DiscoveredAsset.objects.exists())
        self.assertEqual(list(ReportFile.objects.all()), [recent_pdf])
        # The audit entry stays (24-month period) and keeps what it recorded.
        entry = AuditLog.objects.get(event=AuditLog.Event.SCAN_SUCCEEDED)
        self.assertIsNone(entry.scan_id)
        self.assertEqual(entry.target_value, HOST)

    def test_pdf_never_outlives_the_retention_period(self):
        # A scan younger than the cutoff cannot hold an older PDF in practice,
        # but the rule is on the PDF's own age too.
        scan = self.scan(age_days=5)
        self.pdf(scan, age_days=95)
        result = maintenance.run(self.now)
        self.assertEqual(result.reports_deleted, 1)
        self.assertFalse(ReportFile.objects.exists())
        self.assertTrue(Scan.objects.filter(pk=scan.pk).exists())

    def test_unused_old_targets_are_deleted(self):
        self.scan(age_days=100, value="gone.example")
        kept = self.scan(age_days=100, value=HOST)
        self.scan(age_days=1, value=HOST)  # the target is still in use
        self.target("new-unused.example", age_days=0)
        maintenance.run(self.now)
        self.assertEqual(sorted(Target.objects.values_list("value", flat=True)),
                         [HOST, "new-unused.example"])
        self.assertFalse(Scan.objects.filter(pk=kept.pk).exists())

    @override_settings(SCAN_RETENTION_DAYS=30)
    def test_retention_is_configurable(self):
        self.scan(age_days=31)
        self.assertEqual(maintenance.run(self.now).scans_deleted, 1)

    def test_dry_run_changes_nothing(self):
        old = self.scan(age_days=91)
        self.pdf(old, age_days=91)
        result = maintenance.run(self.now, dry_run=True)
        self.assertEqual((result.scans_deleted, result.reports_deleted, result.targets_deleted),
                         (1, 1, 1))
        self.assertTrue(Scan.objects.filter(pk=old.pk).exists())
        self.assertTrue(ReportFile.objects.exists())

    def test_batches(self):
        for i in range(7):
            self.scan(age_days=120, value=f"h{i}.example")
        with mock.patch.object(maintenance, "BATCH_SIZE", 3):
            self.assertEqual(maintenance.run(self.now).scans_deleted, 7)
        self.assertFalse(Scan.objects.exists())
        self.assertFalse(Target.objects.exists())


class StuckScanTests(MaintenanceTestCase):
    def test_long_queued_scan_is_failed_and_audited(self):
        stuck = self.scan(age_minutes=61, status=Scan.Status.QUEUED)
        fresh = self.scan(age_minutes=5, status=Scan.Status.QUEUED, value="other.example")
        result = maintenance.run(self.now)
        self.assertEqual(result.stuck_queued, 1)
        stuck.refresh_from_db()
        fresh.refresh_from_db()
        self.assertEqual(stuck.status, Scan.Status.FAILED)
        self.assertIn("still waiting to start after 60 minutes", stuck.error)
        self.assertIsNotNone(stuck.finished_at)
        self.assertEqual(fresh.status, Scan.Status.QUEUED)
        entry = AuditLog.objects.get(event=AuditLog.Event.SCAN_FAILED)
        self.assertEqual(entry.scan_id, stuck.pk)
        self.assertEqual(entry.operator, "alice")

    def test_long_running_scan_is_failed(self):
        stuck = self.scan(status=Scan.Status.RUNNING, started_minutes_ago=31)
        busy = self.scan(status=Scan.Status.RUNNING, started_minutes_ago=4, value="b.example")
        self.assertEqual(maintenance.run(self.now).stuck_running, 1)
        stuck.refresh_from_db()
        busy.refresh_from_db()
        self.assertEqual(stuck.status, Scan.Status.FAILED)
        self.assertIn("still running after 30 minutes", stuck.error)
        self.assertEqual(busy.status, Scan.Status.RUNNING)

    def test_finished_scans_are_left_alone(self):
        done = self.scan(age_minutes=600, status=Scan.Status.SUCCEEDED)
        maintenance.run(self.now)
        done.refresh_from_db()
        self.assertEqual(done.status, Scan.Status.SUCCEEDED)
        self.assertFalse(AuditLog.objects.exists())

    def test_worker_does_not_run_a_scan_failed_by_maintenance(self):
        stuck = self.scan(age_minutes=90, status=Scan.Status.QUEUED)
        maintenance.run(self.now)
        self.assertEqual(run_scan(str(stuck.pk))["status"], "skipped")

    def test_run_again_does_nothing_new(self):
        self.scan(age_minutes=90, status=Scan.Status.QUEUED)
        maintenance.run(self.now)
        self.assertEqual(maintenance.run(self.now).stuck_queued, 0)
        self.assertEqual(AuditLog.objects.filter(event=AuditLog.Event.SCAN_FAILED).count(), 1)

    def test_stuck_pdf_is_failed_but_a_retry_is_not(self):
        scan = self.scan()
        stuck = self.pdf(scan, status=ReportFile.Status.PENDING, requested_minutes_ago=45)
        retried = self.pdf(scan, status=ReportFile.Status.PENDING, requested_minutes_ago=2,
                           age_days=3, kind="technical")
        self.assertEqual(maintenance.run(self.now).stuck_reports, 1)
        stuck.refresh_from_db()
        retried.refresh_from_db()
        self.assertEqual(stuck.status, ReportFile.Status.FAILED)
        self.assertEqual(retried.status, ReportFile.Status.PENDING)

    def test_stuck_limit_must_exceed_hard_time_limit(self):
        self.assertGreater(settings.SCAN_STUCK_RUNNING_MINUTES * 60,
                           settings.CELERY_TASK_TIME_LIMIT)


class EntryPointTests(MaintenanceTestCase):
    def test_beat_schedule_runs_the_task(self):
        entry = settings.CELERY_BEAT_SCHEDULE["maintenance"]
        self.assertEqual(entry["task"], "apps.scans.tasks.run_maintenance")
        self.assertLessEqual(entry["schedule"], 60 * 60)

    def test_task(self):
        self.scan(age_days=91)
        result = run_maintenance()
        self.assertEqual(result["scans_deleted"], 1)

    def test_command(self):
        self.scan(age_days=91)
        out = StringIO()
        call_command("cleanup", "--dry-run", stdout=out)
        self.assertIn("dry run", out.getvalue())
        self.assertTrue(Scan.objects.exists())
        out = StringIO()
        call_command("cleanup", stdout=out)
        self.assertIn("1  scans deleted", out.getvalue())
        self.assertFalse(Scan.objects.exists())
