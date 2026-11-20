"""``manage.py scan <target> --scanner <slug> --user <username> [--output file.json]``

Runs one scan in this process (no Celery queue) through the same engine and
rules as the web API:

1. the same validation and target normalisation as ``POST /api/scans/``;
2. the policy gate ``assert_scan_allowed(..., recheck_dns=True)``;
3. ``run_scan`` itself, which re-checks the policy and runs the scanner with
   the netguard SSRF protections, exactly as the worker does.

The result is printed (or written to ``--output``) in the same JSON shape as
``GET /api/scans/<id>/``. A rejected request is audit-logged as
``scan_rejected`` (operator ``cli:<username>``) and exits with code 1; a scan
that was accepted but failed exits with code 2 after printing its JSON.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from scanners import ScannerValidationError
from scanners.registry import scanners

from apps.scans.api import serialize_scan
from apps.scans.management.cli import (
    EXIT_FAILED,
    EXIT_REJECTED,
    cli_operator,
    emit_json,
    find_user,
)
from apps.scans.models import (
    AuditLog,
    Scan,
    Target,
    bare_https_hostname,
    normalize_target_value,
)
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed
from apps.scans.tasks import run_scan


class Command(BaseCommand):
    help = "Run one scan now, in this process, as the given user (same rules as the API)."

    def add_arguments(self, parser):
        parser.add_argument("target", help="Domain (example.com) or URL (https://example.com/x)")
        parser.add_argument("--scanner", required=True,
                            help=f"Scanner slug, one of: {', '.join(scanners.slugs())}")
        parser.add_argument("--user", required=True, help="Username the scan runs for")
        parser.add_argument("--kind", choices=Target.Kind.values,
                            help="Target kind (default: url if the target has '://', else domain)")
        parser.add_argument("--name", default="", help="Display name for a new target")
        parser.add_argument("--output", help="Write the JSON result to this file")

    def handle(self, *args, **options):
        raw_target = (options["target"] or "").strip()
        scanner_slug = (options["scanner"] or "").strip()
        username = (options["user"] or "").strip()
        operator = cli_operator(username)
        audit = {"target_value": raw_target, "scanner": scanner_slug, "operator": operator}

        def reject(message: str):
            AuditLog.record(AuditLog.Event.SCAN_REJECTED, detail=f"CLI: {message}", **audit)
            return CommandError(f"Scan rejected: {message}", returncode=EXIT_REJECTED)

        user = find_user(username)
        if user is None:
            raise reject(f"unknown or inactive user {username!r}.")
        if not raw_target:
            raise reject("a target is required.")
        if not scanners.has(scanner_slug):
            raise reject(
                f"unknown scanner {scanner_slug!r}. "
                f"Available scanners: {', '.join(scanners.slugs()) or 'none'}."
            )
        scanner = scanners.get(scanner_slug)()

        kind = options["kind"] or (Target.Kind.URL if "://" in raw_target else Target.Kind.DOMAIN)
        if not scanner.supports(kind):
            raise reject(
                f"scanner {scanner_slug!r} does not support target kind {kind!r}. "
                f"Supported kinds: {', '.join(scanner.target_kinds)}."
            )

        # Same normalisation as the API: one spelling per target.
        value = normalize_target_value(kind, raw_target)
        bare_host = bare_https_hostname(kind, value)
        if bare_host and scanner.supports(Target.Kind.DOMAIN):
            kind, value = Target.Kind.DOMAIN, bare_host
        audit["target_value"] = value
        name = (options["name"] or "").strip() or value

        try:
            scanner.validate(Target(kind=kind, value=value, name=name))
        except ScannerValidationError as exc:
            raise reject(str(exc)) from None

        target, _created = Target.objects.get_or_create(
            kind=kind, value=value, defaults={"name": name},
        )
        try:
            assert_scan_allowed(scanner, target, user, recheck_dns=True)
        except ScanNotAllowed as exc:
            raise reject(str(exc)) from None

        scan = Scan.objects.create(
            target=target, scanner=scanner_slug, user=user, requested_by=operator[:255],
        )
        AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=scan)
        # Run in this process. run_scan re-checks the policy (and the TXT
        # record) right before the scanner runs, like the worker does.
        run_scan(str(scan.id))

        scan = (Scan.objects.select_related("target")
                .prefetch_related("findings", "assets").get(pk=scan.pk))
        emit_json(self, serialize_scan(scan), options.get("output"))
        if scan.status != Scan.Status.SUCCEEDED:
            raise CommandError(f"Scan {scan.id} {scan.status}: {scan.error}",
                               returncode=EXIT_FAILED)
