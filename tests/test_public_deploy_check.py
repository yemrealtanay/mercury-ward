"""Deploy check public.E001: the e-mail confirmation cannot be turned off in production."""

from io import StringIO

from django.core.checks import Error, run_checks
from django.core.management import call_command
from django.core.management.base import SystemCheckError
from django.test import SimpleTestCase, override_settings

from apps.public.checks import E001, check_email_confirmation


def _ids(**kwargs):
    return {message.id for message in run_checks(**kwargs)}


class EmailConfirmationDeployCheckTests(SimpleTestCase):
    @override_settings(DEBUG=False, PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False)
    def test_error_when_off_in_production(self):
        [error] = check_email_confirmation()
        self.assertIsInstance(error, Error)
        self.assertEqual(error.id, E001)
        self.assertIn(E001, _ids(include_deployment_checks=True))

    @override_settings(DEBUG=False, PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False)
    def test_check_deploy_command_fails(self):
        with self.assertRaises(SystemCheckError) as ctx:
            call_command("check", "--deploy", stdout=StringIO(), stderr=StringIO())
        self.assertIn(E001, str(ctx.exception))

    @override_settings(DEBUG=False, PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False)
    def test_only_a_deploy_check(self):
        self.assertNotIn(E001, _ids(include_deployment_checks=False))

    @override_settings(DEBUG=False, PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=True)
    def test_no_error_when_on(self):
        self.assertEqual(check_email_confirmation(), [])
        self.assertNotIn(E001, _ids(include_deployment_checks=True))

    @override_settings(DEBUG=True, PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False)
    def test_allowed_in_development(self):
        self.assertEqual(check_email_confirmation(), [])
        self.assertNotIn(E001, _ids(include_deployment_checks=True))
