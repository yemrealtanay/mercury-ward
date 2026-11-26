"""S2-02: the local lab target setting (LAB_TARGETS, e.g. Juice Shop).

A lab hostname counts as verified only while SCAN_ALLOW_PRIVATE_TARGETS is on,
only if it is a single DNS label, and (with the DNS re-check) only if it
resolves to internal addresses. Off by default. DNS is mocked.
"""

from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from apps.scans.models import Target
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed, lab_target_hostnames
from scanners.base import BaseScanner, ScanResult, ScannerValidationError


class LabActiveScanner(BaseScanner):
    slug = "test-lab-active"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult()


class LabPassiveScanner(BaseScanner):
    slug = "test-lab-passive"
    target_kinds = ("domain", "url")

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        return ScanResult()


LAB_ON = dict(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
              LAB_TARGETS=("juice-shop",))


def _dns(mapping):
    def resolve(host):
        if host not in mapping:
            raise ScannerValidationError(f"Host {host!r} could not be resolved.")
        return list(mapping[host])
    return patch("scanners.netguard.resolve_host", side_effect=resolve)


class LabTargetPolicyTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("labuser", password="lab-test-pass-1")
        self.target = Target.objects.create(kind="url", value="http://juice-shop/", name="lab")

    def _check(self, **kwargs):
        assert_scan_allowed(LabActiveScanner(), self.target, self.user, **kwargs)

    def test_default_settings_have_no_lab_targets(self):
        from django.conf import settings

        self.assertEqual(tuple(settings.LAB_TARGETS), ())
        self.assertEqual(lab_target_hostnames(), frozenset())

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True, LAB_TARGETS=())
    def test_lab_target_rejected_when_setting_is_off(self):
        with self.assertRaises(ScanNotAllowed) as ctx:
            self._check()
        self.assertIn("verified ownership", str(ctx.exception))

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False,
                       LAB_TARGETS=("juice-shop",))
    def test_lab_target_rejected_without_private_targets(self):
        self.assertEqual(lab_target_hostnames(), frozenset())
        with self.assertRaises(ScanNotAllowed):
            self._check()

    @override_settings(ACTIVE_SCANS_ENABLED=False, SCAN_ALLOW_PRIVATE_TARGETS=True,
                       LAB_TARGETS=("juice-shop",))
    def test_lab_target_still_needs_active_scans_enabled(self):
        with self.assertRaises(ScanNotAllowed):
            self._check()

    @override_settings(**LAB_ON)
    def test_lab_target_still_needs_a_logged_in_user(self):
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(LabActiveScanner(), self.target, None)

    @override_settings(**LAB_ON)
    def test_lab_target_allowed_when_enabled(self):
        self._check()  # no DomainVerification row needed
        with _dns({"juice-shop": ["172.20.0.5"]}):
            self._check(recheck_dns=True)

    @override_settings(**LAB_ON)
    def test_lab_target_refused_if_it_resolves_public(self):
        with _dns({"juice-shop": ["93.184.216.34"]}):
            with self.assertRaises(ScanNotAllowed) as ctx:
                self._check(recheck_dns=True)
        self.assertIn("public address", str(ctx.exception))
        with _dns({"juice-shop": ["172.20.0.5", "93.184.216.34"]}):
            with self.assertRaises(ScanNotAllowed):
                self._check(recheck_dns=True)

    @override_settings(**LAB_ON)
    def test_lab_target_refused_if_unresolvable(self):
        with _dns({}):
            with self.assertRaises(ScanNotAllowed):
                self._check(recheck_dns=True)

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
                       LAB_TARGETS=("example.com", "juice-shop.example.com", "-bad", ""))
    def test_dotted_names_are_never_lab_targets(self):
        self.assertEqual(lab_target_hostnames(), frozenset())
        for value in ("https://example.com/", "juice-shop.example.com"):
            target = Target.objects.create(kind="url", value=value, name="x")
            with self.assertRaises(ScanNotAllowed):
                assert_scan_allowed(LabActiveScanner(), target, self.user)

    @override_settings(**LAB_ON)
    def test_other_hosts_still_need_verification(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(LabActiveScanner(), target, self.user)
        # A subdomain-like name of the lab host is another host.
        target = Target.objects.create(kind="domain", value="juice-shop.local", name="x")
        with self.assertRaises(ScanNotAllowed):
            assert_scan_allowed(LabActiveScanner(), target, self.user)

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
                       LAB_TARGETS="Juice-Shop, other-lab")
    def test_setting_is_normalised(self):
        self.assertEqual(lab_target_hostnames(), frozenset({"juice-shop", "other-lab"}))

    @override_settings(**LAB_ON)
    def test_passive_scanners_unaffected(self):
        assert_scan_allowed(LabPassiveScanner(), self.target, None)
