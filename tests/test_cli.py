"""S1-05: the CLI commands ``verify_domain``, ``scan`` and ``report``.

The CLI must use the same engine and rules as the web API: per-user
verification, the policy gate with a DNS re-check, the netguard SSRF guard
and the same audit trail (operator ``cli:<username>``). Output follows the
``GET /api/scans/<id>/`` JSON shape.

No test touches the network: DNS TXT goes through ``FakeDns`` and A/AAAA
lookups through a mocked ``netguard.resolve_host`` (see ``Fixtures``).
"""

from __future__ import annotations

import io
import json
import logging
import os
import tempfile
import uuid
from unittest.mock import patch

import dns.exception
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from apps.scans.models import AuditLog, DomainVerification, Scan
from explanations.loader import get_explanation
from scanners.base import BaseScanner, FindingData, ScanResult
from scanners.registry import scanners
from tests.test_verification_abuse import ACTIVE_ON, ALICE_TOKEN, Fixtures

EXPLAINED_CODE = "http-headers.hsts-missing"


def setUpModule():
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


class CliPassiveScanner(BaseScanner):
    slug = "stub-cli-passive"
    name = "Stub passive scanner (CLI tests)"
    target_kinds = ("domain", "url")
    runs: list = []

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        type(self).runs.append(target.value)
        return ScanResult(
            findings=[FindingData(severity="medium", title="No HSTS", code=EXPLAINED_CODE),
                      FindingData(severity="info", title="Unexplained", code="stub.unexplained")],
            checks_run=["hsts"],
            checks_skipped=[{"check": "csp", "reason": "not reachable in the stub"}],
        )


class CliFixtures(Fixtures):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(CliPassiveScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(CliPassiveScanner.slug)
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        CliPassiveScanner.runs = []

    def run_cmd(self, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        call_command(*args, stdout=out, stderr=err, **kwargs)
        return out.getvalue(), err.getvalue()

    def run_cmd_error(self, *args, **kwargs):
        """Run a command that must fail; return (CommandError, stdout)."""
        out, err = io.StringIO(), io.StringIO()
        with self.assertRaises(CommandError) as ctx:
            call_command(*args, stdout=out, stderr=err, **kwargs)
        self.assertNotEqual(ctx.exception.returncode, 0)
        return ctx.exception, out.getvalue()


# --------------------------------------------------------------------------- #
# verify_domain
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class VerifyDomainTests(CliFixtures, TestCase):
    def test_first_run_creates_request_and_prints_txt_record_once(self):
        out, _ = self.run_cmd("verify_domain", "Example.COM.", user="alice")
        row = DomainVerification.objects.get(user=self.alice)
        self.assertEqual(row.hostname, "example.com")
        self.assertIsNone(row.verified_at)
        self.assertIn("_mercuryward.example.com", out)
        self.assertIn(f"mw-verify={row.token}", out)
        self.assertEqual(out.count(row.token), 1)
        self.assertEqual(self.dns.queries, [])  # nothing is checked on the first run
        audit = AuditLog.objects.get(event="domain_verification_requested")
        self.assertEqual(audit.operator, "cli:alice")
        self.assertNotIn(row.token, str(AuditLog.objects.values()))

    def test_full_flow_missing_then_ok(self):
        self.run_cmd("verify_domain", "example.com", user="alice")
        row = DomainVerification.objects.get(user=self.alice, hostname="example.com")

        exc, out = self.run_cmd_error("verify_domain", "example.com", user="alice")
        self.assertIn("record_missing", str(exc))
        self.assertIn("DNS changes can take a few minutes", str(exc))
        self.assertNotIn(row.token, str(exc) + out)

        self.publish("example.com", f"mw-verify={row.token}")
        out, _ = self.run_cmd("verify_domain", "example.com", user="alice")
        self.assertIn("[ok]", out)
        self.assertNotIn(row.token, out)
        row.refresh_from_db()
        self.assertIsNotNone(row.verified_at)
        self.assertTrue(AuditLog.objects.filter(event="domain_verified",
                                                operator="cli:alice").exists())
        self.assertNotIn(row.token, str(list(AuditLog.objects.values())))

    def test_token_mismatch_and_dns_error_are_explained(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN, verified=False)
        self.publish("example.com", "mw-verify=someone-elses-token")
        exc, _ = self.run_cmd_error("verify_domain", "example.com", user="alice")
        self.assertIn("token_mismatch", str(exc))
        self.assertNotIn(ALICE_TOKEN, str(exc))

        self.dns_fails("example.com", dns.exception.Timeout())
        exc, _ = self.run_cmd_error("verify_domain", "example.com", user="alice")
        self.assertIn("dns_error", str(exc))
        self.assertNotIn(ALICE_TOKEN, str(exc))

    def test_internal_hostname_is_refused(self):
        self.verification(self.alice, "intranet.example.com", ALICE_TOKEN, verified=False)
        self.publish("intranet.example.com", f"mw-verify={ALICE_TOKEN}")
        with patch("scanners.netguard.resolve_host", return_value=["10.0.0.5"]):
            exc, _ = self.run_cmd_error("verify_domain", "intranet.example.com", user="alice")
        self.assertIn("not_public", str(exc))
        self.assertFalse(DomainVerification.objects.filter(verified_at__isnull=False).exists())

    def test_unknown_or_missing_user_is_refused(self):
        exc, _ = self.run_cmd_error("verify_domain", "example.com", user="mallory")
        self.assertIn("mallory", str(exc))
        with self.assertRaises(CommandError):  # argparse: --user is required
            call_command("verify_domain", "example.com", stdout=io.StringIO(),
                         stderr=io.StringIO())
        self.alice.is_active = False
        self.alice.save()
        self.run_cmd_error("verify_domain", "example.com", user="alice")
        self.assertFalse(DomainVerification.objects.exists())


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class ScanCommandTests(CliFixtures, TestCase):
    def test_passive_scan_output_matches_api_schema(self):
        out, _ = self.run_cmd("scan", "https://Example.com/", scanner=CliPassiveScanner.slug,
                              user="alice")
        data = json.loads(out)
        scan = Scan.objects.get()
        self.assertEqual(scan.user, self.alice)
        self.assertEqual(scan.requested_by, "cli:alice")
        self.assertEqual(scan.target.kind, "domain")  # same normalisation as the API
        self.assertEqual(scan.target.value, "example.com")
        self.assertEqual(data["status"], "succeeded")
        self.assertEqual([f["code"] for f in data["findings"]],
                         [EXPLAINED_CODE, "stub.unexplained"])
        self.assertEqual(data["coverage"], {
            "checks_run": ["hsts"],
            "checks_skipped": [{"check": "csp", "reason": "not reachable in the stub"}],
        })
        self.assertIn("not a full penetration test", data["disclaimer"])

        self.client.force_login(self.alice)
        api = self.client.get(f"/api/scans/{scan.id}/").json()
        self.assertEqual(data, api)

        events = list(AuditLog.objects.filter(scan=scan).values_list("event", "operator"))
        self.assertIn(("scan_requested", "cli:alice"), events)
        self.assertIn(("scan_succeeded", "cli:alice"), events)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scan.json")
            out, err = self.run_cmd("scan", "example.com", scanner=CliPassiveScanner.slug,
                                    user="alice", output=path)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        self.assertEqual(out, "")
        self.assertIn(path, err)
        self.assertEqual(data["id"], str(Scan.objects.get().id))
        self.assertIn("coverage", data)

    def test_active_scan_without_verification_is_rejected(self):
        exc, out = self.run_cmd_error("scan", "example.com", scanner=self.scanner.slug,
                                      user="alice")
        self.assertEqual(exc.returncode, 1)
        self.assertIn("verified ownership", str(exc))
        self.assertEqual(out, "")
        self.assertFalse(Scan.objects.exists())
        self.assertEqual(self.scanner.runs, [])
        audit = AuditLog.objects.get(event="scan_rejected")
        self.assertEqual(audit.operator, "cli:alice")
        self.assertEqual(audit.target_value, "example.com")
        self.assertEqual(audit.scanner, self.scanner.slug)

    def test_active_scan_with_other_users_verification_is_rejected(self):
        self.verification(self.bob, "example.com", "bob-token-8e1f2a3b4c5d6e7f")
        self.run_cmd_error("scan", "example.com", scanner=self.scanner.slug, user="alice")
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event="scan_rejected",
                                                operator="cli:alice").exists())

    def test_active_scan_rejected_when_txt_record_gone(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        self.dns.records.pop("_mercuryward.example.com")
        exc, _ = self.run_cmd_error("scan", "example.com", scanner=self.scanner.slug,
                                    user="alice")
        self.assertIn("revoked", str(exc))
        self.assertNotIn(ALICE_TOKEN, str(exc))
        self.assertFalse(Scan.objects.exists())

    def test_active_scan_runs_for_verified_owner(self):
        self.verification(self.alice, "example.com", ALICE_TOKEN)
        out, _ = self.run_cmd("scan", "example.com", scanner=self.scanner.slug, user="alice")
        self.assertEqual(json.loads(out)["status"], "succeeded")
        self.assertEqual(self.scanner.runs, ["example.com"])

    def test_internal_address_target_is_rejected(self):
        cases = (
            ("127.0.0.1", None),
            ("https://localhost/", None),
            ("intranet.example.com", ["10.0.0.5"]),
        )
        for value, resolved in cases:
            with self.subTest(target=value):
                with patch("scanners.netguard.resolve_host", return_value=resolved or []):
                    exc, _ = self.run_cmd_error("scan", value, scanner="http-headers",
                                                user="alice")
                self.assertEqual(exc.returncode, 1)
        self.assertFalse(Scan.objects.exists())
        self.assertEqual(AuditLog.objects.filter(event="scan_rejected",
                                                 operator="cli:alice").count(), 3)

    def test_unknown_user_and_missing_user_are_rejected(self):
        exc, _ = self.run_cmd_error("scan", "example.com", scanner=CliPassiveScanner.slug,
                                    user="mallory")
        self.assertIn("mallory", str(exc))
        self.assertTrue(AuditLog.objects.filter(event="scan_rejected",
                                                operator="cli:mallory").exists())
        with self.assertRaises(CommandError):  # argparse: --user is required
            call_command("scan", "example.com", scanner=CliPassiveScanner.slug,
                         stdout=io.StringIO(), stderr=io.StringIO())
        self.assertFalse(Scan.objects.exists())
        self.assertEqual(CliPassiveScanner.runs, [])

    def test_unknown_scanner_and_kind_mismatch_are_rejected(self):
        self.run_cmd_error("scan", "example.com", scanner="nope", user="alice")
        self.run_cmd_error("scan", "example.com", scanner=CliPassiveScanner.slug,
                           user="alice", kind="ip")
        self.assertEqual(AuditLog.objects.filter(event="scan_rejected").count(), 2)
        self.assertFalse(Scan.objects.exists())

    def test_failed_scan_prints_json_and_exits_non_zero(self):
        with patch.object(CliPassiveScanner, "run", side_effect=RuntimeError("boom")):
            exc, out = self.run_cmd_error("scan", "example.com",
                                          scanner=CliPassiveScanner.slug, user="alice")
        self.assertEqual(exc.returncode, 2)
        self.assertEqual(json.loads(out)["status"], "failed")


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #

@ACTIVE_ON
class ReportCommandTests(CliFixtures, TestCase):
    def make_scan(self, user):
        out, _ = self.run_cmd("scan", "example.com", scanner=CliPassiveScanner.slug,
                              user=user.get_username())
        return json.loads(out)["id"]

    def test_report_adds_explanations(self):
        scan_id = self.make_scan(self.alice)
        out, _ = self.run_cmd("report", scan_id, format="json", user="alice")
        data = json.loads(out)
        self.assertEqual(data["id"], scan_id)
        self.assertIn("coverage", data)
        by_code = {f["code"]: f for f in data["findings"]}
        explained = by_code[EXPLAINED_CODE]["explanation"]
        self.assertEqual(explained, get_explanation(EXPLAINED_CODE))
        for field in ("title", "technical", "plain", "why_it_matters", "fix", "references"):
            self.assertIn(field, explained)
        # Unknown codes get the neutral placeholder, never an error.
        self.assertEqual(by_code["stub.unexplained"]["explanation"],
                         get_explanation("stub.unexplained"))

    def test_report_without_user_is_refused(self):
        scan_id = self.make_scan(self.alice)
        out = io.StringIO()
        with self.assertRaises(CommandError):  # argparse: --user is required
            call_command("report", scan_id, format="json", stdout=out, stderr=io.StringIO())
        self.assertEqual(out.getvalue(), "")
        # An empty name does not count as a user either.
        exc, out = self.run_cmd_error("report", scan_id, user="")
        self.assertEqual(out, "")

    def test_report_inactive_owner_is_refused(self):
        scan_id = self.make_scan(self.alice)
        self.alice.is_active = False
        self.alice.save()
        exc, out = self.run_cmd_error("report", scan_id, user="alice")
        self.assertEqual(out, "")

    def test_report_is_owner_or_staff_only(self):
        scan_id = self.make_scan(self.alice)
        exc, out = self.run_cmd_error("report", scan_id, user="bob")
        self.assertIn("not found", str(exc))
        self.assertEqual(out, "")
        self.bob.is_staff = True
        self.bob.save()
        out, _ = self.run_cmd("report", scan_id, user="bob")
        self.assertEqual(json.loads(out)["id"], scan_id)

    def test_report_unknown_user_or_scan(self):
        scan_id = self.make_scan(self.alice)
        self.run_cmd_error("report", scan_id, user="mallory")
        exc, _ = self.run_cmd_error("report", str(uuid.uuid4()), user="alice")
        self.assertIn("not found", str(exc))
        self.run_cmd_error("report", "not-a-uuid", user="alice")

    def test_format_choices(self):
        # S2-06 added html and pdf (the technical report); any other format is
        # still refused. Passed as argv so argparse's ``choices`` check runs.
        scan_id = self.make_scan(self.alice)
        with self.assertRaises(CommandError):
            call_command("report", scan_id, "--format", "docx", "--user", "alice",
                         stdout=io.StringIO(),
                         stderr=io.StringIO())
        out = io.StringIO()
        call_command("report", scan_id, "--format", "json", "--user", "alice",
                     stdout=out, stderr=io.StringIO())
        self.assertEqual(json.loads(out.getvalue())["id"], scan_id)
        out = io.StringIO()
        call_command("report", scan_id, "--format", "html", "--user", "alice",
                     stdout=out, stderr=io.StringIO())
        self.assertIn("<!DOCTYPE html>", out.getvalue())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            call_command("report", scan_id, "--format", "pdf", "--user", "alice",
                         "--output", path, stdout=io.StringIO(), stderr=io.StringIO())
            with open(path, "rb") as fh:
                self.assertTrue(fh.read().startswith(b"%PDF-"))
