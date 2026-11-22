"""``manage.py verify_domain <hostname> --user <username>``

First run: creates the user's verification request for the exact hostname and
prints the TXT record to publish. This is the only place the token is ever
shown, and only once (as the record's value).

Later runs: look the TXT record up (same ``verify()`` as everywhere else) and
explain the result in plain words. A failed check exits non-zero.

``--new-token``: the token was lost or may have leaked. Issues a new one
(``rotate_token()``), drops the current verification and prints the new
record once. On a first run the flag is ignored (a token is issued anyway).
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from apps.scans import verification
from apps.scans.models import DomainVerification, normalize_hostname
from apps.scans.management.cli import (
    EXIT_FAILED,
    EXIT_REJECTED,
    cli_operator,
    require_user,
)

MESSAGES = {
    verification.OK: (
        "Verified: {host} belongs to {user}. Active scans of exactly this hostname "
        "are allowed (subdomains need their own verification). Keep the TXT record "
        "in place: it is checked again before every active scan."
    ),
    verification.RECORD_MISSING: (
        "Not verified yet: no TXT record found at {record}. "
        "DNS changes can take a few minutes to become visible; try again later."
    ),
    verification.TOKEN_MISMATCH: (
        "Not verified: a TXT record exists at {record}, but its value is not the "
        "one issued for {user}. Check that you copied the value exactly."
    ),
    verification.DNS_ERROR: (
        "Could not check: the DNS lookup for {record} failed (timeout or no "
        "nameserver answer). Nothing was changed; try again later."
    ),
    verification.NOT_PUBLIC: (
        "Refused: {host} does not resolve to a public address. Internal hosts "
        "cannot be verified or actively scanned."
    ),
    verification.NOT_REQUESTED: (
        "No verification request exists for {host}; run this command again to create one."
    ),
}


class Command(BaseCommand):
    help = "Start or check DNS TXT ownership verification of one exact hostname for a user."

    def add_arguments(self, parser):
        parser.add_argument("hostname", help="Exact hostname, e.g. shop.example.com")
        parser.add_argument("--user", required=True, help="Username the verification is for")
        parser.add_argument(
            "--new-token", action="store_true",
            help="Issue a new token (lost or leaked token). The current verification "
                 "is dropped until the new TXT record is published and checked.",
        )

    def _print_record(self, host: str, token: str) -> None:
        self.stdout.write(
            "Add this DNS TXT record at your DNS provider:\n\n"
            f"  Name:  {verification.txt_record_name(host)}\n"
            f"  Value: {verification.txt_record_value(token)}\n\n"
            "This value is shown only once. When the record is published, run the "
            "same command again (without --new-token) to check it. DNS changes can "
            "take a few minutes."
        )

    def handle(self, *args, **options):
        user = require_user(options["user"])
        operator = cli_operator(user.get_username())
        host = normalize_hostname(options["hostname"])
        if not host:
            raise CommandError(f"Not a hostname: {options['hostname']!r}",
                               returncode=EXIT_REJECTED)

        if not DomainVerification.objects.filter(user=user, hostname=host).exists():
            row = verification.request_verification(user, host, operator=operator)
            self.stdout.write(f"Verification requested for {host} ({user.get_username()}).")
            self._print_record(host, row.token)
            return

        if options.get("new_token"):
            row = verification.rotate_token(user, host, operator=operator)
            self.stdout.write(
                f"New token issued for {host} ({user.get_username()}). The previous "
                "verification no longer counts: active scans are refused until the new "
                "record is checked. Replace the old TXT value with the new one."
            )
            self._print_record(host, row.token)
            return

        result = verification.verify(user, host, operator=operator)
        message = MESSAGES.get(result.reason, "Verification failed ({reason}).").format(
            host=host, user=user.get_username(),
            record=verification.txt_record_name(host), reason=result.reason,
        )
        if not result.ok:
            raise CommandError(f"[{result.reason}] {message}", returncode=EXIT_FAILED)
        self.stdout.write(f"[{result.reason}] {message}")
