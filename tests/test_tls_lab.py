"""End-to-end TLS scanner tests against real local TLS servers (no internet).

Nuri's review found that mocked tests missed a real behaviour: Python rejects
an expired certificate with a verification error, which the scanner reported
as an untrusted chain too. These tests run real handshakes.
"""

import datetime
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.test import SimpleTestCase, override_settings

import scanners.tls_certificate as tls
from scanners.base import ScannerValidationError

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(cert, key):
    return cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


class _Lab:
    def __init__(self):
        self.dir = Path(tempfile.mkdtemp())
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca = (
            x509.CertificateBuilder().subject_name(_name("Lab CA")).issuer_name(_name("Lab CA"))
            .public_key(self.ca_key.public_key()).serial_number(1)
            .not_valid_before(NOW - 400 * DAY).not_valid_after(NOW + 400 * DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()), critical=False)
            .sign(self.ca_key, hashes.SHA256())
        )
        self.ca_file = self.dir / "ca.pem"
        self.ca_file.write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
        self.socks = []

    def leaf(self, not_before, not_after, self_signed=False):
        key = ec.generate_private_key(ec.SECP256R1())
        issuer, signer = (_name("lab.test"), key) if self_signed else (self.ca.subject, self.ca_key)
        b = (x509.CertificateBuilder().subject_name(_name("lab.test")).issuer_name(issuer)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(not_before).not_valid_after(not_after)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
        if not self_signed:
            b = (b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()), critical=False)
                  .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
        path = self.dir / f"leaf{len(self.socks)}.pem"
        path.write_bytes(_pem(b.sign(signer, hashes.SHA256()), key))
        return self.serve(path)

    def serve(self, certfile):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        self.socks.append(sock)

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(conn, server_side=True).close()
                except Exception:  # noqa: BLE001
                    conn.close()

        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    def close(self):
        for s in self.socks:
            s.close()


class _T:
    value = "lab.test"


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
class TlsLabTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.lab = _Lab()

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()
        super().tearDownClass()

    def _scan(self, port):
        with patch.object(tls, "PORT", port), patch.object(tls, "CA_FILE", str(self.lab.ca_file)), \
                patch("scanners.netguard.resolve_host", return_value=["127.0.0.1"]):
            return tls.TlsCertificateScanner().run(_T())

    def _titles(self, result):
        return sorted(f.title for f in result.findings)

    def test_valid_certificate_has_no_findings(self):
        port = self.lab.leaf(NOW - DAY, NOW + 90 * DAY)
        result = self._scan(port)
        self.assertEqual(result.findings, [])
        self.assertIn(result.metadata["protocol"], {"TLSv1.2", "TLSv1.3"})

    def test_expired_certificate_is_not_also_reported_as_untrusted(self):
        port = self.lab.leaf(NOW - 60 * DAY, NOW - DAY)
        self.assertEqual(self._titles(self._scan(port)), ["TLS certificate has expired"])

    def test_not_yet_valid_certificate_is_not_also_reported_as_untrusted(self):
        port = self.lab.leaf(NOW + 5 * DAY, NOW + 90 * DAY)
        self.assertEqual(self._titles(self._scan(port)), ["TLS certificate is not yet valid"])

    def test_self_signed_certificate_is_reported(self):
        port = self.lab.leaf(NOW - DAY, NOW + 90 * DAY, self_signed=True)
        self.assertEqual(self._titles(self._scan(port)), ["Self-signed TLS certificate"])

    def test_expired_and_self_signed_reports_both(self):
        port = self.lab.leaf(NOW - 60 * DAY, NOW - DAY, self_signed=True)
        self.assertEqual(self._titles(self._scan(port)),
                         ["Self-signed TLS certificate", "TLS certificate has expired"])


class TlsTargetTests(SimpleTestCase):
    @patch("scanners.netguard.resolve_host", return_value=["93.184.216.34"])
    def test_non_443_port_is_rejected(self, _resolve):
        class T:
            value = "https://example.com:8443/"

        with self.assertRaises(ScannerValidationError):
            tls.TlsCertificateScanner().validate(T())


class TlsAddressFallbackTests(SimpleTestCase):
    @patch("scanners.netguard.resolve_host", return_value=["2a0e:ac00::1", "93.184.216.34"])
    def test_unreachable_address_falls_back_to_next(self, _resolve):
        scanner = tls.TlsCertificateScanner()
        seen = []

        def fake_connect(host, ip):
            seen.append(ip)
            if ip == "93.184.216.34":
                raise tls._Unreachable(f"{ip}: unreachable")
            return ({"not_before": NOW - DAY, "not_after": NOW + 90 * DAY, "subject_cn": "example.com",
                     "san": ["example.com"], "issuer_cn": "CA", "is_self_signed": False,
                     "chain_trusted": True}, "TLSv1.3")

        class T:
            value = "example.com"

        with patch.object(scanner, "_connect", side_effect=fake_connect):
            result = scanner.run(T())
        self.assertEqual(seen, ["93.184.216.34", "2a0e:ac00::1"])
        self.assertEqual(result.metadata["ip"], "2a0e:ac00::1")
