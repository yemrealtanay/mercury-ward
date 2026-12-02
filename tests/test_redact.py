"""S2-04: secret and personal-data redaction.

* every kind in ``scanners.redact`` is redacted, also inside nested evidence;
* normal values (finding codes, digests, UUIDs, versions, fingerprints, IPs,
  dates, headers) are left exactly as they are;
* the existing scanners' outputs pass through unchanged;
* a fake scanner that leaks secrets through the worker cannot get them into
  the database, the API response, the CLI output, the audit log or the logs.

Fake secrets are assembled at runtime so the repository itself never contains
a string that looks like a real credential. No test touches the network.
"""

from __future__ import annotations

import io
import json
import logging
from datetime import datetime, timedelta, timezone

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase

from apps.scans.api import serialize_scan
from apps.scans.models import AuditLog, DiscoveredAsset, Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners.base import BaseScanner, FindingData, ScanResult
from scanners.redact import (
    RedactingFilter,
    is_secret_key,
    luhn_valid,
    redact_scan_result,
    redact_text,
    redact_value,
)
from scanners.registry import scanners
from tests.test_verification_abuse import Fixtures

# --------------------------------------------------------------------------- #
# Fake secrets (built at runtime; none of them is real)
# --------------------------------------------------------------------------- #

AWS_KEY = "AKIA" + "Z7Q2" * 4
GITHUB_TOKEN = "ghp" + "_" + "aB3dE5gH7jK9" * 3
GITHUB_PAT = "github" + "_pat_" + "11ABCDEFG0" + "x" * 40
SLACK_TOKEN = "xox" + "b-1234567890-0987654321-" + "AbCdEfGhIjKl"
SLACK_WEBHOOK = "https://hooks.slack" + ".com/services/T0000/B0000/" + "X" * 24
STRIPE_KEY = "sk" + "_live_" + "4eC3" * 6
STRIPE_TEST_KEY = "sk" + "_test_" + "9fZ1" * 6
STRIPE_WEBHOOK = "whsec" + "_" + "Ab12" * 8
GOOGLE_KEY = "AI" + "za" + "SyB-" + "q" * 31
GOOGLE_OAUTH = "ya" + "29." + "a0AfH6S" * 5
JWT = ("ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0."
       + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
PRIVATE_KEY = ("-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n"
               "-----END " + "RSA PRIVATE KEY-----")
OPENSSH_KEY = ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
               "-----END " + "OPENSSH PRIVATE KEY-----")
DB_PASSWORD = "S3cr3t-Pa55"
CARD_VISA = "4111 1111 1111 1111"
CARD_AMEX = "378282246310005"
CARD_MC = "5555-5555-5555-4444"
NI_NUMBER = "AB 12 34 56 C"
EMAIL = "jane.doe@example.co.uk"
UK_MOBILE = "07700 900123"
UK_LANDLINE = "020 7946 0958"
INTL_PHONE = "+44 20 7946 0958"
US_PHONE = "+1 (415) 555-2671"

#: Every value above; none may survive anywhere a leaking scan's data goes.
LEAKED = [AWS_KEY, GITHUB_TOKEN, GITHUB_PAT, SLACK_TOKEN, SLACK_WEBHOOK, STRIPE_KEY,
          STRIPE_WEBHOOK, GOOGLE_KEY, JWT, "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn", DB_PASSWORD,
          CARD_VISA, CARD_AMEX, NI_NUMBER, EMAIL, UK_MOBILE, INTL_PHONE]


def R(kind: str) -> str:
    return f"[REDACTED:{kind}]"


# --------------------------------------------------------------------------- #
# Each kind
# --------------------------------------------------------------------------- #

class RedactKindsTests(SimpleTestCase):
    def assertRedacts(self, text, kind, secret=None):
        out = redact_text(text)
        self.assertIn(R(kind), out, msg=out)
        self.assertNotIn(secret or text, out)
        return out

    def test_aws_access_key(self):
        self.assertEqual(redact_text(f"key {AWS_KEY} end"), f"key {R('aws-key')} end")

    def test_github_tokens(self):
        self.assertRedacts(GITHUB_TOKEN, "github-token")
        self.assertRedacts(GITHUB_PAT, "github-token")

    def test_slack_token_and_webhook(self):
        self.assertRedacts(SLACK_TOKEN, "slack-token")
        self.assertRedacts(f"post to {SLACK_WEBHOOK}", "slack-token", SLACK_WEBHOOK)

    def test_stripe_keys(self):
        self.assertRedacts(STRIPE_KEY, "stripe-key")
        self.assertRedacts(STRIPE_TEST_KEY, "stripe-key")
        self.assertRedacts(STRIPE_WEBHOOK, "stripe-key")

    def test_google_keys(self):
        self.assertRedacts(GOOGLE_KEY, "google-key")
        self.assertRedacts(GOOGLE_OAUTH, "google-key")

    def test_jwt(self):
        self.assertEqual(redact_text(f"session={JWT}"), f"session={R('jwt')}")
        self.assertRedacts(f"cookie: {JWT}", "jwt", JWT)

    def test_private_key_blocks(self):
        out = redact_text(f"before\n{PRIVATE_KEY}\nafter")
        self.assertEqual(out, f"before\n{R('private-key')}\nafter")
        self.assertRedacts(OPENSSH_KEY, "private-key")
        # Cut off (no END line, e.g. a read limit): redacted to the end.
        cut = "x -----BEGIN " + "EC PRIVATE KEY-----\nMHcCAQEEIBkg4Lj"
        self.assertEqual(redact_text(cut), f"x {R('private-key')}")

    def test_connection_url_password(self):
        cases = {
            f"postgres://app:{DB_PASSWORD}@db.example.com:5432/app":
                f"postgres://app:{R('password')}@db.example.com:5432/app",
            f"redis://:{DB_PASSWORD}@cache:6379/0": f"redis://:{R('password')}@cache:6379/0",
            f"mysql+pymysql://root:{DB_PASSWORD}@10.0.0.5/shop":
                f"mysql+pymysql://root:{R('password')}@10.0.0.5/shop",
            f"https://deploy:{DB_PASSWORD}@git.example.com/repo.git":
                f"https://deploy:{R('password')}@git.example.com/repo.git",
        }
        for text, expected in cases.items():
            self.assertEqual(redact_text(text), expected)

    def test_generic_key_value_pairs(self):
        cases = {
            f"DB_PASSWORD={DB_PASSWORD}": f"DB_PASSWORD={R('secret')}",
            f"aws_secret_access_key = {DB_PASSWORD}": f"aws_secret_access_key = {R('secret')}",
            f'"api_key": "{DB_PASSWORD}"': f'"api_key": "{R("secret")}"',
            f"client-secret: '{DB_PASSWORD} two'": f"client-secret: '{R('secret')}'",
            f"https://x.example/cb?access_token={DB_PASSWORD}&state=1":
                f"https://x.example/cb?access_token={R('secret')}&state=1",
            f"GITHUB_TOKEN={DB_PASSWORD}": f"GITHUB_TOKEN={R('secret')}",
            f"Authorization: Bearer {DB_PASSWORD}xyz12": f"Authorization: Bearer {R('secret')}",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==": f"Authorization: Basic {R('secret')}",
        }
        for text, expected in cases.items():
            self.assertEqual(redact_text(text), expected)

    def test_card_numbers_need_luhn(self):
        for card in (CARD_VISA, CARD_AMEX, CARD_MC, "4111111111111111"):
            self.assertEqual(redact_text(f"card {card}."), f"card {R('card-number')}.")
        # Same shape, wrong check digit: not a card.
        self.assertEqual(redact_text("4111 1111 1111 1112"), "4111 1111 1111 1112")
        self.assertTrue(luhn_valid(CARD_VISA))
        self.assertFalse(luhn_valid("4111111111111112"))

    def test_uk_national_insurance_number(self):
        self.assertEqual(redact_text(f"NI {NI_NUMBER}"), f"NI {R('uk-ni-number')}")
        self.assertEqual(redact_text("NI JG103772A"), f"NI {R('uk-ni-number')}")
        # Prefixes HMRC never issues.
        self.assertEqual(redact_text("GB123456A"), "GB123456A")

    def test_email(self):
        self.assertEqual(redact_text(f"contact {EMAIL}."), f"contact {R('email')}.")
        self.assertEqual(redact_text("rua=mailto:dmarc+r@example.com"),
                         f"rua=mailto:{R('email')}")

    def test_phone_numbers(self):
        for phone in (UK_MOBILE, UK_LANDLINE, "07700900123", "(020) 7946 0958",
                      "0161 496 0000", INTL_PHONE, "+44 (0)20 7946 0958", "+447700900123",
                      US_PHONE, "+33 1 23 45 67 89"):
            self.assertEqual(redact_text(f"tel {phone}."), f"tel {R('phone')}.", msg=phone)

    def test_idempotent(self):
        text = (f"{PRIVATE_KEY} {EMAIL} DB_PASSWORD={DB_PASSWORD} {CARD_VISA} "
                f"postgres://u:{DB_PASSWORD}@h/d {UK_MOBILE} {JWT}")
        once = redact_text(text)
        self.assertEqual(redact_text(once), once)

    def test_non_strings_pass_through(self):
        for value in (None, "", 0, 443, 2.5, True, False):
            self.assertEqual(redact_value(value), value)


class RedactNestedTests(SimpleTestCase):
    def test_nested_evidence(self):
        evidence = {
            "path": "/.env",
            "status_code": 200,
            "sample": {"lines": [f"STRIPE_KEY={STRIPE_KEY}", ("tuple", EMAIL)],
                       "deeper": {"x": [[{"owner": f"call {UK_MOBILE}"}]]}},
            "password": "plain-value",
            "Authorization": "Basic abc",
            "token_present": True,
            "count": 3,
            EMAIL: "key that is an email",
        }
        out = redact_value(evidence)
        dumped = json.dumps(out)
        for secret in (STRIPE_KEY, EMAIL, UK_MOBILE, "plain-value", "Basic abc"):
            self.assertNotIn(secret, dumped)
        self.assertEqual(out["path"], "/.env")
        self.assertEqual(out["status_code"], 200)
        self.assertEqual(out["password"], R("secret"))
        self.assertEqual(out["Authorization"], R("secret"))
        self.assertIs(out["token_present"], True)
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["sample"]["lines"][1], ["tuple", R("email")])
        self.assertIn(R("email"), out)
        # The input is not modified.
        self.assertEqual(evidence["password"], "plain-value")

    def test_secret_key_names(self):
        for key in ("password", "DB_PASSWORD", "api_key", "apiKey", "client_secret",
                    "access-token", "aws_secret_access_key", "Authorization", "Set-Cookie"):
            self.assertTrue(is_secret_key(key), key)
        for key in ("path", "token_present", "max_tokens", "passwordless", "reason",
                    "header", "observed", "status_codes", "key", "public_key"):
            self.assertFalse(is_secret_key(key), key)

    def test_card_number_stored_as_integer(self):
        self.assertEqual(redact_value({"n": 4111111111111111}), {"n": R("card-number")})

    def test_scan_result_every_field(self):
        result = ScanResult(
            findings=[FindingData(
                severity="high", code="stub.leak", title=f"Leak of {EMAIL}",
                description=f"Found {STRIPE_KEY}", location=f"https://u:{DB_PASSWORD}@x.example/",
                evidence={"nested": [{"jwt": JWT}]},
            )],
            metadata={"banner": f"admin {EMAIL}"},
            checks_run=["/.env"],
            checks_skipped=[{"check": "x", "reason": f"server said {GITHUB_TOKEN}"}],
            assets=[{"hostname": "a.example.com", "note": AWS_KEY}],
        )
        out = redact_scan_result(result)
        dumped = json.dumps({
            "findings": [vars(f) for f in out.findings], "metadata": out.metadata,
            "coverage": out.coverage, "assets": out.assets,
        })
        for secret in (EMAIL, STRIPE_KEY, DB_PASSWORD, JWT, GITHUB_TOKEN, AWS_KEY):
            self.assertNotIn(secret, dumped)
        self.assertEqual(out.findings[0].code, "stub.leak")
        self.assertEqual(out.findings[0].severity, "high")
        self.assertEqual(out.checks_run, ["/.env"])
        self.assertEqual(out.assets[0]["hostname"], "a.example.com")
        # The scanner's own object is left alone.
        self.assertIn(EMAIL, result.findings[0].title)


# --------------------------------------------------------------------------- #
# Normal values must not be touched
# --------------------------------------------------------------------------- #

NORMAL_VALUES = [
    "email-security.dmarc-no-rua",
    "exposed-files.env-file",
    "tls-certificate.expires-within-14-days",
    "3f786850e387550fdab836ed7e6dc881de23001b8f4c4fca1b5e3a1d2b0c6a9e",
    "sha256:3f786850e387550fdab836ed7e6dc881de23001b8f4c4fca1b5e3a1d2b0c6a9e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "123e4567-e89b-12d3-a456-426614174000",
    "11111111-1111-1111-1111-111111111111",
    "nginx/1.25.3", "Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13", "PHP/8.2.12", "v2.10.0-rc1",
    "TLSv1.2", "TLSv1.3",
    "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01",
    "5C:8B:0F:21:F1:7B:5C:4E:1A:3D:9C:2E:44:01:7A:6B:E3:90:12:AF:5C:8B:0F:21:F1:7B:5C:4E:1A:3D:9C:2E",
    "serial 04:A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F",
    "serial 330482893127408393870829153097438923765",
    "93.184.216.34", "192.168.1.10", "2606:2800:220:1:248:1893:25c8:1946", "::1",
    "2025-12-31T23:59:59+00:00", "2026-01-01 00:00:00.123456+01:00", "1700000000000",
    "example.com:443", "https://example.com/", "http://juice-shop:3000/ftp/",
    "max-age=31536000; includeSubDomains; preload",
    "default-src 'self'; script-src 'self' 'nonce-r4nd0mN0nce' "
    "'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='; report-uri /csp-report",
    "v=spf1 include:_spf.google.com ip4:192.0.2.0/24 ~all",
    "v=DMARC1; p=reject; pct=100; adkim=s; aspf=s",
    "v=STSv1; id=20240101000000Z",
    "mw-verify=abcDEF123_-xyz",
    "_mercuryward.example.com",
    "KEY=VALUE lines (environment file format)",
    "user:password-hash lines (htpasswd format)",
    "Framework .env files hold database passwords, API keys and app secrets.",
    "server answered HTTP 503; could not tell whether the file exists",
    "request failed or refused: Host other.example.com is outside the active scan scope",
    "selector unknown; DKIM cannot be verified without it",
    "max_tokens=4096", "token_type=bearer", "password_reset_enabled: true",
    "port 443 status 200 size 1048576 elapsed_ms=1234",
    "ref 1234567890", "order 12345678", "pi 3.14159265358979323",
    "@types/node", "pkg@1.2.3",
]


class NormalValuesTests(SimpleTestCase):
    def test_normal_values_unchanged(self):
        for value in NORMAL_VALUES:
            self.assertEqual(redact_text(value), value, msg=value)

    def test_normal_values_unchanged_in_structures(self):
        data = {"values": NORMAL_VALUES, "status_codes": {"/": 200, "/.env": 404},
                "flags": [True, None, 1.5]}
        self.assertEqual(redact_value(data), data)


# --------------------------------------------------------------------------- #
# URL-encoded values
# --------------------------------------------------------------------------- #

class EncodedValuesTests(SimpleTestCase):
    def test_encoded_email(self):
        for encoded in ("jane.doe%40example.co.uk", "jane%2Edoe%40example%2Eco%2Euk",
                        "JANE.DOE%40EXAMPLE.CO.UK", "jane%2bdoe%40example.com", "jane%2Bdoe%40example.com"):
            out = redact_text(f"https://t.example/p?em={encoded}&v=2")
            self.assertEqual(out, f"https://t.example/p?em={R('email')}&v=2", msg=encoded)

    def test_double_and_triple_encoded_email(self):
        self.assertEqual(redact_text("?em=jane%2540example.com&x=1"),
                         f"?em={R('email')}&x=1")
        self.assertEqual(redact_text("?em=jane%252540example%25252Ecom"),
                         f"?em={R('email')}")

    def test_encoded_phone(self):
        for encoded in ("%2B447700900123", "%2B44%207700%20900123", "%2b44%2D7700%2D900123",
                        "07700%20900123", "%2B1%20%28415%29%20555-2671", "%252B447700900123"):
            out = redact_text(f"https://t.example/c?ph={encoded}&id=7")
            self.assertEqual(out, f"https://t.example/c?ph={R('phone')}&id=7", msg=encoded)

    def test_encoded_card_and_ni_number(self):
        self.assertEqual(redact_text("card=4111%201111%201111%201111;"), f"card={R('card-number')};")
        self.assertEqual(redact_text("ni=AB%2012%2034%2056%20C&"), f"ni={R('uk-ni-number')}&")

    def test_encoded_secret_pairs_keep_their_key(self):
        self.assertEqual(redact_text("next=%2Flogin%3Ftoken%3DzX9qL2mN8pR4&lang=en"),
                         f"next=%2Flogin%3Ftoken%3D{R('secret')}&lang=en")
        self.assertEqual(redact_text("next=%252Fcb%253Fapi_key%253DzX9qL2mN8pR4"),
                         f"next=%252Fcb%253Fapi_key%253D{R('secret')}")
        self.assertEqual(redact_text("h=Authorization%3A%20Bearer%20abcdefghijkl12345"),
                         f"h=Authorization%3A%20Bearer%20{R('secret')}")

    def test_encoded_url_password_and_tokens(self):
        out = redact_text(f"u=postgres%3A%2F%2Fapp%3A{DB_PASSWORD}%40db.example%2Fmain")
        self.assertEqual(out, f"u=postgres%3A%2F%2Fapp%3A{R('password')}%40db.example%2Fmain")
        encoded_jwt = JWT.replace(".", "%2E")
        self.assertEqual(redact_text(f"t={encoded_jwt}"), f"t={R('jwt')}")
        self.assertEqual(redact_text(f"k=%22{STRIPE_KEY}%22"), f"k=%22{R('stripe-key')}%22")

    def test_plain_and_encoded_in_one_text(self):
        text = f"{EMAIL} and ?e=bob%40example.org and tel {UK_MOBILE}"
        self.assertEqual(redact_text(text),
                         f"{R('email')} and ?e={R('email')} and tel {R('phone')}")

    def test_idempotent_with_encoding(self):
        text = "?em=jane%2540example.com&ph=%2B447700900123&next=%2Fa%3Ftoken%3DzX9qL2mN8pR4"
        once = redact_text(text)
        self.assertNotIn("example.com", once)
        self.assertEqual(redact_text(once), once)

    def test_nested_values_and_scan_results(self):
        data = {"requests": [{"url": "https://t.example/p?em=jane%40example.com"}]}
        self.assertEqual(redact_value(data),
                         {"requests": [{"url": f"https://t.example/p?em={R('email')}"}]})

    def test_normal_encoded_urls_unchanged(self):
        for value in (
            "https://example.com/search?q=hello%20world&lang=en",
            "https://example.com/files/annual%20report%202024.pdf",
            "https://example.com/a%2Fb%2Fc?redirect=https%3A%2F%2Fexample.org%2Fhome",
            "/caf%C3%A9/men%C3%BC?x=%E2%9C%93",
            "?v=1.2.3%2Bbuild.5&sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "?id=550e8400%2De29b%2D41d4%2Da716%2D446655440000",
            "?ts=2024-01-15T10%3A00%3A00%2B01%3A00",
            "?ts=2024-01-15T10%3A00%3A00Z&tz=%2B0100",
            "?price=100%25&discount=50%25",
            "utm_source=news%26letter&utm_medium=email&utm_campaign=spring%2D2024",
            "?fp=AB%3ACD%3AEF%3A01%3A23%3A45&port=443&ip=93.184.216.34",
            "?code=privacy-notice.privacy-policy-unreachable&page=2%2F10",
            "?max_tokens%3D512&token_type%3Dbearer",
            "100% sure, %zz and %4 are not escapes",
            "?q=%5B1%2C2%2C3%5D&sort=%2Dcreated",
        ):
            self.assertEqual(redact_text(value), value, msg=value)


# --------------------------------------------------------------------------- #
# Existing scanners: their outputs are unchanged by redaction
# --------------------------------------------------------------------------- #

def _as_plain(result: ScanResult):
    return {
        "findings": [vars(f).copy() for f in result.findings],
        "metadata": result.metadata, "coverage": result.coverage, "assets": result.assets,
    }


class ExistingScannerOutputTests(SimpleTestCase):
    def assertUnchanged(self, result: ScanResult):
        self.assertEqual(_as_plain(redact_scan_result(result)), _as_plain(result))

    def test_http_headers(self):
        from scanners.http_headers import check_headers

        findings = check_headers({
            "Server": "Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13",
            "Strict-Transport-Security": "max-age=0",
            "Content-Security-Policy-Report-Only":
                "default-src 'self'; script-src 'nonce-r4nd0mN0nce'; report-uri /csp",
            "X-Frame-Options": "ALLOW-FROM https://partner.example.com/",
        }, url="https://example.com/")
        self.assertTrue(findings)
        self.assertUnchanged(ScanResult(
            findings=findings, checks_run=["hsts", "csp"],
            metadata={"requested_url": "https://example.com", "final_url": "https://example.com/",
                      "status_code": 200, "elapsed_ms": 87, "finding_count": len(findings)}))

    def test_tls_certificate(self):
        from scanners.tls_certificate import check_tls_certificate

        now = datetime(2026, 11, 27, tzinfo=timezone.utc)
        findings = check_tls_certificate(
            not_before=now - timedelta(days=80), not_after=now + timedelta(days=5),
            subject_cn="other.example.net", san=["other.example.net", "*.example.org"],
            issuer_cn="R11", is_self_signed=False, chain_trusted=False,
            protocol="TLSv1.1", hostname="example.com", now=now,
        )
        self.assertTrue(findings)
        self.assertUnchanged(ScanResult(
            findings=findings,
            checks_skipped=[{"check": "weak-ciphers", "reason": "needs active scan"}],
            metadata={"host": "example.com", "ip": "93.184.216.34", "port": 443,
                      "protocol": "TLSv1.1", "issuer": "R11",
                      "not_after": (now + timedelta(days=5)).isoformat()}))

    def test_email_security(self):
        from scanners.email_security import DKIM_SKIPPED, check_email_security

        spf = {"valid": True, "record": "v=spf1 include:_spf.google.com +all",
               "parsed": {"all": "pass"}, "dns_lookups": 12}
        dmarc = {"valid": True, "record": "v=DMARC1; p=none; pct=100",
                 "tags": {"p": {"value": "none"}}}
        findings = check_email_security(spf=spf, dmarc=dmarc, domain="example.com",
                                        mta_sts={"valid": True, "policy": {"mode": "testing"}})
        self.assertTrue(findings)
        self.assertUnchanged(ScanResult(
            findings=findings, checks_skipped=[dict(DKIM_SKIPPED)],
            metadata={"domain": "example.com", "spf_record": spf["record"],
                      "dmarc_record": dmarc["record"], "has_mx": True}))

    def test_email_security_rua_address_is_the_only_change(self):
        # A DMARC rua address is an e-mail address (often a person's); it is
        # redacted like any other. Nothing else in the record changes.
        record = "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; pct=100"
        self.assertEqual(redact_text(record),
                         f"v=DMARC1; p=none; rua=mailto:{R('email')}; pct=100")

    def test_exposed_files(self):
        from scanners.exposed_files import PROBES, classify

        env = next(p for p in PROBES if p.path == "/.env")
        finding = classify(env, 200, {"Content-Length": "120"},
                           b"APP_KEY=base64:abc\nDB_PASSWORD=" + DB_PASSWORD.encode() + b"\n",
                           url="https://example.com/.env")
        self.assertIsNotNone(finding)
        self.assertUnchanged(ScanResult(
            findings=[finding], checks_run=[p.path for p in PROBES],
            checks_skipped=[{"check": "/ftp/", "reason": "server answered HTTP 503; "
                             "could not tell whether the file exists"}],
            metadata={"base_url": "https://example.com", "requests_made": 15,
                      "status_codes": {p.path: 404 for p in PROBES}}))

    def test_admin_exposure(self):
        from scanners.admin_exposure import PROBES, classify
        from tests.test_scanner_admin_exposure import WP_LOGIN

        finding = classify(PROBES[0], 200, WP_LOGIN, url="https://example.com/wp-login.php")
        self.assertIsNotNone(finding)
        self.assertUnchanged(ScanResult(
            findings=[finding], checks_run=[p.path for p in PROBES],
            checks_skipped=[{"check": "/cpanel", "reason": "server answered HTTP 503; "
                             "could not tell whether a login page is there"}],
            metadata={"base_url": "https://example.com", "requests_made": 11,
                      "status_codes": {p.path: 404 for p in PROBES}}))

    def test_asset_discovery(self):
        self.assertUnchanged(ScanResult(
            findings=[FindingData(
                severity="info", code="asset-discovery.subdomain-found",
                title="Subdomain found: shop.example.com", location="shop.example.com",
                evidence={"hostname": "shop.example.com", "ip_addresses": ["93.184.216.34",
                          "2606:2800:220:1:248:1893:25c8:1946"], "source": "crt.sh"})],
            assets=[{"hostname": "shop.example.com", "ip_addresses": ["93.184.216.34"],
                     "is_public": True, "source": "crt.sh"}],
            metadata={"source": "crt.sh", "names_found": 1}))


# --------------------------------------------------------------------------- #
# Logs
# --------------------------------------------------------------------------- #

class LogRedactionTests(SimpleTestCase):
    def test_logger_message_args_and_exception_are_redacted(self):
        log = logging.getLogger("apps.scans.tests.redact")
        with self.assertLogs(log, level="INFO") as captured:
            log.info("connecting with %s as %s", f"postgres://u:{DB_PASSWORD}@db/x", EMAIL)
            try:
                raise RuntimeError(f"upstream said token={DB_PASSWORD}")
            except RuntimeError:
                log.exception("failed for %s", UK_MOBILE)
        text = "\n".join(captured.output)
        for record in captured.records:
            text += record.getMessage() + (record.exc_text or "")
        for secret in (DB_PASSWORD, EMAIL, UK_MOBILE):
            self.assertNotIn(secret, text)
        self.assertIn(R("password"), text)
        self.assertIn(R("email"), text)
        self.assertIn(R("phone"), text)

    def test_filter_on_a_handler(self):
        record = logging.LogRecord("x", logging.WARNING, __file__, 1,
                                   "key %s", (AWS_KEY,), None)
        self.assertTrue(RedactingFilter().filter(record))
        self.assertEqual(record.getMessage(), f"key {R('aws-key')}")


# --------------------------------------------------------------------------- #
# End to end: a leaking scanner through the worker
# --------------------------------------------------------------------------- #

def _leaky_text() -> str:
    return " ".join([
        f"aws={AWS_KEY}", GITHUB_TOKEN, GITHUB_PAT, SLACK_TOKEN, SLACK_WEBHOOK, STRIPE_KEY,
        STRIPE_WEBHOOK, GOOGLE_KEY, JWT, PRIVATE_KEY, f"postgres://app:{DB_PASSWORD}@db/app",
        CARD_VISA, CARD_AMEX, NI_NUMBER, EMAIL, UK_MOBILE, INTL_PHONE,
    ])


class LeakyScanner(BaseScanner):
    slug = "stub-leaky"
    name = "Stub scanner that leaks secrets"
    target_kinds = ("domain", "url")
    fail = False

    def validate(self, target):
        return None

    def run(self, target, *, scan=None):
        text = _leaky_text()
        if type(self).fail:
            raise RuntimeError(f"scanner crashed: {text}")
        return ScanResult(
            findings=[FindingData(
                severity="critical", code="stub-leaky.leak", title=f"Leak {EMAIL} {AWS_KEY}",
                description=text, location=f"https://admin:{DB_PASSWORD}@example.com/.env",
                evidence={"body": text, "nested": {"list": [text, {"deep": text}]},
                          "password": DB_PASSWORD},
            )],
            metadata={"banner": text, "headers": {"Authorization": f"Bearer {DB_PASSWORD}"}},
            checks_run=["/.env"],
            checks_skipped=[{"check": "/backup.sql", "reason": text}],
            assets=[{"hostname": "shop.example.com", "ip_addresses": ["93.184.216.34"],
                     "is_public": True, "source": f"crt.sh {EMAIL}"}],
        )


class LeakThroughWorkerTests(Fixtures, TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        scanners.register(LeakyScanner)

    @classmethod
    def tearDownClass(cls):
        scanners.unregister(LeakyScanner.slug)
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        LeakyScanner.fail = False

    def assertNoLeak(self, text: str, where: str):
        for secret in LEAKED:
            self.assertNotIn(secret, text, msg=f"{secret!r} leaked into {where}")

    def stored_text(self, scan: Scan) -> str:
        scan = Scan.objects.get(pk=scan.pk)
        parts = [scan.error, json.dumps(scan.metadata), json.dumps(scan.coverage)]
        for f in Finding.objects.filter(scan=scan):
            parts += [f.title, f.description, f.location, json.dumps(f.evidence)]
        for a in DiscoveredAsset.objects.filter(scan=scan):
            parts += [a.hostname, a.source, json.dumps(a.ip_addresses)]
        for entry in AuditLog.objects.all():
            parts += [entry.detail, json.dumps(entry.checks)]
        return "\n".join(parts)

    def make_scan(self) -> Scan:
        target = Target.objects.create(kind=Target.Kind.DOMAIN, value="example.com",
                                       name="example.com")
        return Scan.objects.create(target=target, scanner=LeakyScanner.slug, user=self.alice,
                                   requested_by="alice")

    def test_worker_redacts_before_the_database(self):
        scan = self.make_scan()
        with self.assertLogs(level="DEBUG") as logs:
            logging.getLogger("apps.scans.tasks").info("about to run %s", EMAIL)
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "succeeded")
        stored = self.stored_text(scan)
        self.assertNoLeak(stored, "database")
        for kind in ("aws-key", "github-token", "slack-token", "stripe-key", "google-key",
                     "jwt", "private-key", "password", "card-number", "uk-ni-number",
                     "email", "phone", "secret"):
            self.assertIn(R(kind), stored)

        finding = Finding.objects.get(scan=scan)
        self.assertEqual(finding.code, "stub-leaky.leak")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.evidence["password"], R("secret"))
        self.assertEqual(finding.location, f"https://admin:{R('password')}@example.com/.env")
        self.assertEqual(scan.assets.get().hostname, "shop.example.com")
        self.assertEqual(Scan.objects.get(pk=scan.pk).coverage["checks_run"], ["/.env"])

        # API response
        self.client.force_login(self.alice)
        response = self.client.get(f"/api/scans/{scan.id}/")
        self.assertEqual(response.status_code, 200)
        self.assertNoLeak(response.content.decode(), "API response")
        self.assertNoLeak(json.dumps(serialize_scan(Scan.objects.get(pk=scan.pk))), "serializer")

        # Logs
        self.assertNoLeak("\n".join(logs.output), "logs")

    def test_failed_scan_error_audit_and_logs_are_redacted(self):
        LeakyScanner.fail = True
        scan = self.make_scan()
        with self.assertLogs(level="DEBUG") as logs:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertNoLeak(json.dumps(outcome), "task result")
        scan.refresh_from_db()
        self.assertIn("RuntimeError: scanner crashed", scan.error)
        self.assertIn(R("private-key"), scan.error)
        self.assertNoLeak(self.stored_text(scan), "database")
        failed = AuditLog.objects.get(event=AuditLog.Event.SCAN_FAILED, scan=scan)
        self.assertEqual(failed.detail, scan.error)
        log_text = "\n".join(logs.output)
        self.assertIn("RuntimeError", log_text)  # the traceback is still logged
        self.assertNoLeak(log_text, "logs")

    def test_cli_scan_and_report_output(self):
        out, err = io.StringIO(), io.StringIO()
        call_command("scan", "example.com", scanner=LeakyScanner.slug, user="alice",
                     stdout=out, stderr=err)
        self.assertNoLeak(out.getvalue() + err.getvalue(), "CLI scan output")
        scan_id = json.loads(out.getvalue())["id"]
        out = io.StringIO()
        call_command("report", scan_id, format="json", user="alice", stdout=out,
                     stderr=io.StringIO())
        self.assertIn(R("email"), out.getvalue())
        self.assertNoLeak(out.getvalue(), "CLI report")

    def test_cli_failed_scan_output(self):
        LeakyScanner.fail = True
        out = io.StringIO()
        with self.assertRaises(CommandError) as ctx:
            call_command("scan", "example.com", scanner=LeakyScanner.slug, user="alice",
                         stdout=out, stderr=io.StringIO())
        self.assertNoLeak(out.getvalue() + str(ctx.exception), "CLI failure output")

    def test_audit_entries_written_anywhere_are_redacted(self):
        entry = AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value="example.com",
                                detail=f"rejected: {_leaky_text()}", checks=[EMAIL])
        entry.refresh_from_db()
        self.assertNoLeak(entry.detail + json.dumps(entry.checks), "audit log")
        direct = AuditLog.objects.create(event=AuditLog.Event.SCAN_FAILED,
                                         detail=f"api_key={DB_PASSWORD}")
        direct.refresh_from_db()
        self.assertEqual(direct.detail, f"api_key={R('secret')}")
