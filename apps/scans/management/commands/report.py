"""``manage.py report <scan_id> --format json --user <username> [--output file.json]``

Prints a finished scan in the ``GET /api/scans/<id>/`` JSON shape, with the
hand-written explanation from ``explanations/findings.yaml`` added to every
finding (looked up by its ``code``; never generated). Only JSON for now; the
HTML/PDF reports come later.

``--user`` is required (an unknown or inactive user stops the command) and the
same read rule as the API applies: only the scan's owner or a staff user may
read it; for anyone else the scan is "not found".
"""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from apps.scans.api import serialize_scan
from apps.scans.management.cli import EXIT_REJECTED, emit_json, require_user
from apps.scans.models import Scan
from explanations.loader import get_explanation


def build_report(scan: Scan) -> dict:
    payload = serialize_scan(scan)
    for finding in payload["findings"]:
        finding["explanation"] = get_explanation(finding["code"])
    return payload


class Command(BaseCommand):
    help = "Print a scan report (JSON) with the explanation for every finding."

    def add_arguments(self, parser):
        parser.add_argument("scan_id", help="Scan UUID")
        parser.add_argument("--format", choices=["json"], default="json",
                            help="Output format (only json for now; HTML/PDF come later)")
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
        emit_json(self, build_report(scan), options.get("output"))
