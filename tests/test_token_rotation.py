"""S1-02 step 4: a new token drops the old verification.

``verification.rotate_token`` (and ``verify_domain --new-token``) replace a
lost or leaked token. The old TXT value must stop counting at once, also for
a check that was already running when the token changed, and nothing else
(other users' rows, the audit trail) may change or leak a token.
"""

from __future__ import annotations

import logging

from django.test import TestCase

from apps.scans import verification
from apps.scans.models import AuditLog, DomainVerification
from tests.test_cli import CliFixtures
from tests.test_verification_abuse import ACTIVE_ON, ALICE_TOKEN, BOB_TOKEN

HOST = "example.com"


@ACTIVE_ON
class RotateTokenTests(CliFixtures, TestCase):
    def test_rotation_drops_verification_until_new_record_is_checked(self):
        self.verification(self.alice, HOST, ALICE_TOKEN)  # verified, old record published
        target = self.target(HOST)
        self.assert_allowed(target, self.alice)

        row = verification.rotate_token(self.alice, HOST)
        self.assertNotEqual(row.token, ALICE_TOKEN)
        row.refresh_from_db()
        self.assertIsNone(row.verified_at)
        self.assertIsNone(row.last_checked_at)

        # The old record is still published, but no longer counts.
        self.assert_denied(target, self.alice)
        result = verification.verify(self.alice, HOST)
        self.assertEqual(result.reason, verification.TOKEN_MISMATCH)
        self.assert_denied(target, self.alice)

        self.publish(HOST, f"mw-verify={row.token}")
        self.assertTrue(verification.verify(self.alice, HOST).ok)
        self.assert_allowed(target, self.alice)

    def test_other_users_row_for_same_hostname_is_untouched(self):
        self.verification(self.alice, HOST, ALICE_TOKEN)
        bob_row = self.verification(self.bob, HOST, BOB_TOKEN)

        verification.rotate_token(self.alice, HOST)

        bob_row.refresh_from_db()
        self.assertEqual(bob_row.token, BOB_TOKEN)
        self.assertIsNotNone(bob_row.verified_at)
        self.assert_allowed(self.target(HOST), self.bob)

    def test_rotation_needs_an_existing_row(self):
        with self.assertRaises(DomainVerification.DoesNotExist):
            verification.rotate_token(self.alice, HOST)
        # Another user's row is not "existing" for alice.
        self.verification(self.bob, HOST, BOB_TOKEN)
        with self.assertRaises(DomainVerification.DoesNotExist):
            verification.rotate_token(self.alice, HOST)
        with self.assertRaises(ValueError):
            verification.rotate_token(self.alice, "   ")

    def test_rotation_is_audited_without_tokens(self):
        self.verification(self.alice, HOST, ALICE_TOKEN)
        with self.assertLogs("apps.scans", level="DEBUG") as logs:
            row = verification.rotate_token(self.alice, HOST, operator="cli:alice")
            # assertLogs fails on zero records; the marker keeps it a pure leak check.
            logging.getLogger("apps.scans").debug("marker")
        entry = AuditLog.objects.get(event=AuditLog.Event.DOMAIN_TOKEN_ROTATED)
        self.assertEqual(entry.target_value, HOST)
        self.assertEqual(entry.operator, "cli:alice")
        self.assertIn("previous verification dropped", entry.detail)
        audit_dump = str(list(AuditLog.objects.values()))
        for secret in (ALICE_TOKEN, row.token):
            self.assertNotIn(secret, audit_dump)
            self.assertNotIn(secret, "\n".join(logs.output))
            self.assertNotIn(secret, str(row))
            self.assertNotIn(secret, repr(row))

    def test_check_started_before_rotation_cannot_verify_new_token(self):
        """A check holding the old row (old token) finds the old record while
        the token is rotated: it must not mark the new token verified."""
        self.verification(self.alice, HOST, ALICE_TOKEN, verified=False)
        self.publish(HOST, f"mw-verify={ALICE_TOKEN}")
        stale = DomainVerification.objects.select_related("user").get(
            user=self.alice, hostname=HOST)

        verification.rotate_token(self.alice, HOST)
        result = verification.check(stale)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason, verification.TOKEN_MISMATCH)
        row = DomainVerification.objects.get(user=self.alice, hostname=HOST)
        self.assertIsNone(row.verified_at)
        self.assertNotEqual(row.token, ALICE_TOKEN)
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_VERIFICATION_FAILED,
            detail__contains="token rotated during check").exists())
        self.assert_denied(self.target(HOST), self.alice)

    def test_policy_gate_with_row_read_before_rotation_is_denied(self):
        """Same race through the policy gate: the row was verified when read."""
        self.verification(self.alice, HOST, ALICE_TOKEN)  # verified, old record published
        stale = DomainVerification.objects.select_related("user").get(
            user=self.alice, hostname=HOST)
        verification.rotate_token(self.alice, HOST)
        self.assertFalse(verification.check(stale).ok)
        self.assert_denied(self.target(HOST), self.alice)


@ACTIVE_ON
class VerifyDomainNewTokenCliTests(CliFixtures, TestCase):
    def test_new_token_prints_new_record_once_and_drops_verification(self):
        self.verification(self.alice, HOST, ALICE_TOKEN)

        out, _ = self.run_cmd("verify_domain", HOST, user="alice", new_token=True)
        row = DomainVerification.objects.get(user=self.alice, hostname=HOST)
        self.assertNotEqual(row.token, ALICE_TOKEN)
        self.assertIsNone(row.verified_at)
        self.assertIn(f"mw-verify={row.token}", out)
        self.assertIn(f"_mercuryward.{HOST}", out)
        self.assertNotIn(ALICE_TOKEN, out)
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_TOKEN_ROTATED, operator="cli:alice").exists())

        # Plain re-run checks DNS (old record still there) and never re-prints a token.
        exc, out = self.run_cmd_error("verify_domain", HOST, user="alice")
        self.assertIn("token_mismatch", str(exc))
        self.assertNotIn(row.token, str(exc) + out)

        self.publish(HOST, f"mw-verify={row.token}")
        out, _ = self.run_cmd("verify_domain", HOST, user="alice")
        self.assertIn("[ok]", out)
        self.assertNotIn(row.token, out)

    def test_new_token_on_first_run_just_issues_one_token(self):
        out, _ = self.run_cmd("verify_domain", HOST, user="alice", new_token=True)
        row = DomainVerification.objects.get(user=self.alice, hostname=HOST)
        self.assertEqual(out.count(f"mw-verify={row.token}"), 1)
        self.assertFalse(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_TOKEN_ROTATED).exists())
        self.assertTrue(AuditLog.objects.filter(
            event=AuditLog.Event.DOMAIN_VERIFICATION_REQUESTED).exists())

    def test_new_token_needs_a_valid_user(self):
        self.verification(self.alice, HOST, ALICE_TOKEN)
        exc, _ = self.run_cmd_error("verify_domain", HOST, user="nobody", new_token=True)
        self.assertIn("Unknown or inactive user", str(exc))
        row = DomainVerification.objects.get(user=self.alice, hostname=HOST)
        self.assertEqual(row.token, ALICE_TOKEN)
