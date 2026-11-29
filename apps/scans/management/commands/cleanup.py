"""``manage.py cleanup [--dry-run]``

Runs the same housekeeping as the Celery beat schedule (W-05,
:mod:`apps.scans.maintenance`): marks stuck scans and PDFs failed, then
deletes scans, findings, discovered assets and PDF reports older than
``SCAN_RETENTION_DAYS`` and targets nothing points to any more. The audit
log is not touched.

``--dry-run`` only counts what would be changed or deleted. Useful where no
beat process runs (for example a Railway cron job).
"""

from __future__ import annotations

from django.core.management.base import BaseCommand

from apps.scans import maintenance

LABELS = [
    ("stuck_queued", "queued scans marked failed"),
    ("stuck_running", "running scans marked failed"),
    ("stuck_reports", "pending PDF reports marked failed"),
    ("scans_deleted", "scans deleted (with findings, assets and PDFs)"),
    ("reports_deleted", "PDF reports deleted on their own"),
    ("targets_deleted", "unused targets deleted"),
]


class Command(BaseCommand):
    help = "Delete data past the retention period and stop scans that never finish."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true",
                            help="Only count; change and delete nothing.")

    def handle(self, *args, dry_run=False, **options):
        result = maintenance.run(dry_run=dry_run).as_dict()
        note = " (dry run: counts only, nothing changed)" if dry_run else ""
        self.stdout.write(f"Retention: {maintenance.retention_days()} days{note}")
        for key, label in LABELS:
            self.stdout.write(f"  {result[key]:>6}  {label}")
