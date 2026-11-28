"""``manage.py report <scan_id> --user <username> [--format json|html|pdf] [--output FILE]``

``json`` (default) prints the scan in the ``GET /api/scans/<id>/`` JSON shape,
with the hand-written explanation from ``explanations/findings.yaml`` added to
every finding (looked up by its ``code``; never generated).

``html`` and ``pdf`` produce the technical report (S2-06) through
``reports.render_report(scan, "technical", fmt)``. HTML goes to stdout unless
``--output`` is given; PDF is binary and needs ``--output``.

``--user`` is required (an unknown or inactive user stops the command) and the
same read rule as the API applies: only the scan's owner or a staff user may
read it; for anyone else the scan is "not found". The report functions do not
check ownership themselves; this command does, before calling them.
"""

from __future__ import annotations

from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from apps.scans.api import serialize_scan
from apps.scans.management.cli import EXIT_REJECTED, emit_json, require_user
from apps.scans.models import Scan
from explanations.loader import get_explanation
from reports import ReportNotReady, render_report

FORMATS = ("json", "html", "pdf")


def build_report(scan: Scan) -> dict:
    payload = serialize_scan(scan)
    for finding in payload["findings"]:
        finding["explanation"] = get_explanation(finding["code"])
    return payload


class Command(BaseCommand):
    help = ("Print a scan as JSON with the explanation for every finding, or write the "
            "technical report as HTML or PDF.")

    def add_arguments(self, parser):
        parser.add_argument("scan_id", help="Scan UUID")
        parser.add_argument("--format", choices=FORMATS, default="json",
                            help="json (scan data), html or pdf (technical report)")
        parser.add_argument("--user", required=True,
                            help="Read the scan as this user (owner or staff only)")
        parser.add_argument("--output", help="Write the report to this file")

    def handle(self, *args, **options):
        user = require_user(options.get("user"))
        not_found = CommandError(f"Scan {options['scan_id']!r} not found.",
                                 returncode=EXIT_REJECTED)
        try:
            scan = (Scan.objects.select_related("target")
                    .prefetch_related("findings", "assets")
                    .filter(pk=options["scan_id"]).first())
        except (ValidationError, ValueError):
            scan = None
        if scan is None:
            raise not_found
        if not (user.is_staff or scan.user_id == user.pk):
            raise not_found  # same as the API: someone else's scan looks missing

        fmt = options.get("format") or "json"
        output = options.get("output")
        if fmt == "json":
            emit_json(self, build_report(scan), output)
            return
        if fmt == "pdf" and not output:
            raise CommandError("--format pdf needs --output FILE (PDF is binary).",
                               returncode=EXIT_REJECTED)
        try:
            content = render_report(scan, "technical", fmt)
        except ReportNotReady as exc:
            raise CommandError(str(exc), returncode=EXIT_REJECTED) from exc
        if output:
            Path(output).write_bytes(content)
            self.stderr.write(f"Wrote {output}")
        else:
            self.stdout.write(content.decode("utf-8"))
