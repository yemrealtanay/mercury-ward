"""Extra review tests for the email-security and tls-certificate scanners."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.test import SimpleTestCase, override_settings

from scanners.email_security import EmailSecurityScanner
from scanners.tls_certificate import check_tls_certificate, parse_certificate

NOW = datetime.now(timezone.utc)


def _self_signed_der(cn="example.com", sans=("example.com", "www.example.com")):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class ParseCertificateTests(SimpleTestCase):
    def test_parses_real_der_certificate(self):
        data = parse_certificate(_self_signed_der())
        self.assertEqual(data["subject_cn"], "example.com")
        self.assertEqual(data["san"], ["example.com", "www.example.com"])
        self.assertTrue(data["is_self_signed"])
        self.assertGreater(data["not_after"], NOW)

    def test_parsed_self_signed_cert_is_flagged(self):
        data = parse_certificate(_self_signed_der())
        data["chain_trusted"] = False
        findings = check_tls_certificate(**data, protocol="TLSv1.3", hostname="www.example.com")
        self.assertEqual([f.title for f in findings], ["Self-signed TLS certificate"])


class TlsEdgeCaseTests(SimpleTestCase):
    def _base(self, **kw):
        base = dict(not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=90),
                    san=["example.com"], chain_trusted=True, protocol="TLSv1.3",
                    hostname="example.com")
        base.update(kw)
        return base

    def test_untrusted_chain_not_self_signed(self):
        findings = check_tls_certificate(**self._base(chain_trusted=False))
        self.assertEqual([f.title for f in findings], ["Untrusted TLS certificate chain"])

    def test_not_yet_valid(self):
        findings = check_tls_certificate(**self._base(not_before=NOW + timedelta(days=2)))
        self.assertTrue(any("not yet valid" in f.title for f in findings))

    def test_wildcard_does_not_match_apex_or_two_levels(self):
        for host in ("example.com", "a.b.example.com"):
            with self.subTest(host=host):
                findings = check_tls_certificate(**self._base(san=["*.example.com"], hostname=host))
                self.assertTrue(any("mismatch" in f.title for f in findings))


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class EmailMtaStsGuardTests(SimpleTestCase):
    @patch("scanners.email_security.has_mx_records", return_value=True)
    @patch("scanners.email_security.check_mta_sts")
    @patch("scanners.email_security.check_dmarc", return_value={"valid": False, "error": "none"})
    @patch("scanners.email_security.check_spf", return_value={"valid": False, "error": "none"})
    def test_mta_sts_skipped_when_policy_host_is_private(self, _spf, _dmarc, mta, _mx):
        def fake_resolve(host):
            return ["10.0.0.9"] if host.startswith("mta-sts.") else ["93.184.216.34"]

        class T:
            value = "example.com"

        with patch("scanners.netguard.resolve_host", side_effect=fake_resolve):
            result = EmailSecurityScanner().run(T())
        mta.assert_not_called()
        self.assertNotIn("mta-sts", result.checks_run)
        self.assertIn("mta-sts", [s["check"] for s in result.checks_skipped])
        self.assertFalse(any("MTA-STS" in f.title for f in result.findings))

    def test_rejects_url_instead_of_domain(self):
        class T:
            value = "https://example.com/path"

        with self.assertRaises(Exception):
            EmailSecurityScanner().validate(T())


class EmailNoMxTests(SimpleTestCase):
    @patch("scanners.email_security.has_mx_records", return_value=False)
    @patch("scanners.email_security.check_mta_sts")
    @patch("scanners.email_security.check_dmarc", return_value={"valid": False, "error": "none"})
    @patch("scanners.email_security.check_spf", return_value={"valid": False, "error": "none"})
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_no_mx_skips_mta_sts_but_keeps_spf(self, _resolve, _spf, _dmarc, mta, _mx):
        class T:
            value = "example.com"

        result = EmailSecurityScanner().run(T())
        mta.assert_not_called()
        self.assertEqual(result.checks_run, ["spf", "dmarc"])
        reasons = {s["check"]: s["reason"] for s in result.checks_skipped}
        self.assertIn("no MX", reasons["mta-sts"])
        titles = [f.title for f in result.findings]
        self.assertIn("Missing SPF record", titles)
        self.assertNotIn("Missing MTA-STS policy", titles)
        self.assertFalse(result.metadata["has_mx"])
