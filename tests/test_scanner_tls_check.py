"""S3-02: the tls-check active scanner (testssl.sh). No network, no real testssl.sh.

DNS is mocked and ``tools._execute`` is replaced by a fake that writes a
testssl.sh JSON result file (from ``tests/fixtures/testssl/``) to the path
given with ``--jsonfile``, so the real scope / public-address checks of
``tools.run_tool`` still run. One test runs a real (stand-in) process to
show it is killed at the time limit.
"""

import copy
import io
import json
import os
import shutil
import stat
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import AuditLog, Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners import tls_check, tools
from scanners.base import ScannerRunError, ScannerValidationError
from scanners.tls_check import (
    ALWAYS_SKIPPED,
    CHECKS,
    FINDING_CODES,
    FORBIDDEN_OPTIONS,
    TEST_OPTIONS,
    TlsCheckScanner,
    analyse,
    build_args,
    command_problems,
    load_json,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "testssl"
FIXTURE_IP = "203.0.113.10"
PUBLIC_IP = "93.184.216.34"
LAB_IP = "172.20.0.9"
NOW = datetime(2026, 11, 28, 16, 0, tzinfo=timezone.utc)
DNS = {"example.com": [PUBLIC_IP], "tls-lab": [LAB_IP], "internal.example.com": ["10.0.0.5"]}
LAB_ON = dict(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
              LAB_TARGETS=("tls-lab",))


def fixture(name, *, host=None, ip=FIXTURE_IP):
    """Fixture items, optionally moved to another host/address."""
    items = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    for item in items:
        if item["ip"] != "/":
            old_host, _, old_ip = item["ip"].rpartition("/")
            item["ip"] = f"{host or old_host}/{ip if old_ip == FIXTURE_IP else old_ip}"
    return items


def changed(items, **by_id):
    """Copy of ``items`` with ``finding`` (str) or full dict overrides per id."""
    out = copy.deepcopy(items)
    for item in out:
        new = by_id.get(item["id"])
        if isinstance(new, str):
            item["finding"] = new
        elif isinstance(new, dict):
            item.update(new)
    return out


def run_analyse(items, host="x.test", **kwargs):
    return analyse(load_json(json.dumps(items).encode()), host=host, ip=FIXTURE_IP,
                   now=NOW, **kwargs)


def codes(outcome):
    return {f.code.split(".", 1)[1] for f in outcome["findings"]}


def by_code(outcome, code):
    return [f for f in outcome["findings"] if f.code == f"tls-check.{code}"]


class FakeTestssl:
    """Fake DNS + a fake testssl.sh process that writes the JSON result file."""

    def __init__(self, items=None, *, raw=None, returncode=0, timeout=False, dns=None):
        self.items = items
        self.raw = raw
        self.returncode = returncode
        self.timeout = timeout
        self.dns = dict(DNS if dns is None else dns)
        self.calls = []
        self.resolved = []

    def resolve(self, host):
        self.resolved.append(host)
        answer = self.dns.get(host)
        if isinstance(answer, list) and answer and isinstance(answer[0], list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]  # rebinding
        if not answer:
            raise ScannerValidationError(f"Host {host!r} could not be resolved.")
        return list(answer)

    def execute(self, name, binary, argv, spec, *, timeout, max_output_bytes, stdin):
        self.calls.append({"name": name, "argv": list(argv), "timeout": timeout,
                           "max_output_bytes": max_output_bytes, "env": dict(spec.env)})
        path = argv[argv.index("--jsonfile") + 1]
        data = self.raw
        if data is None and self.items is not None:
            items = self.items(argv) if callable(self.items) else self.items
            data = json.dumps(items, indent=1).encode()
        if data is not None:
            with open(path, "wb") as fh:
                fh.write(data)
        if self.timeout:
            raise tools.ToolTimeoutError(f"Tool {name!r} timed out after {timeout:g} s.")
        return tools.ToolResult(tool=name, args=tuple(argv), returncode=self.returncode,
                                stdout=b"screen output", stderr=b"", duration=2.0)

    def __enter__(self):
        self._patches = [
            patch("scanners.netguard.resolve_host", side_effect=self.resolve),
            patch("scanners.tools.find_tool", return_value="/opt/mercuryward-tools/bin/testssl.sh"),
            patch("scanners.tools._execute", side_effect=self.execute),
            patch("scanners.tls_check.datetime", wraps=datetime, now=lambda tz=None: NOW),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()

    @property
    def argv(self):
        return self.calls[0]["argv"]


def _value_after(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


def _dump(result):
    return json.dumps({"findings": [f.__dict__ for f in result.findings],
                       "metadata": result.metadata, "coverage": result.coverage}, default=str)


# --------------------------------------------------------------------------
# Parsing real testssl.sh output
# --------------------------------------------------------------------------

class FixtureParseTests(SimpleTestCase):
    def test_good_site_has_no_findings_and_full_coverage(self):
        outcome = run_analyse(fixture("good"), host="good.test")
        self.assertEqual(outcome["findings"], [])
        self.assertEqual(outcome["checks_run"], list(CHECKS))
        self.assertEqual(outcome["checks_skipped"], [dict(i) for i in ALWAYS_SKIPPED])
        self.assertEqual(outcome["ignored_results"], 0)

    def test_old_protocols_weak_ciphers_key_and_signature(self):
        outcome = run_analyse(fixture("legacy"), host="legacy.test")
        self.assertEqual(codes(outcome), {"protocol-tls10", "protocol-tls11", "weak-ciphers",
                                          "cert-weak-key", "cert-weak-signature"})
        self.assertEqual(by_code(outcome, "protocol-tls10")[0].evidence["protocol"], "TLS 1.0")
        self.assertEqual(by_code(outcome, "protocol-tls11")[0].evidence["protocol"], "TLS 1.1")
        weak = by_code(outcome, "weak-ciphers")[0]
        self.assertEqual(weak.evidence["cipher_categories"], ["anonymous (no authentication)"])
        self.assertEqual(weak.severity, "high")
        self.assertEqual(by_code(outcome, "cert-weak-key")[0].evidence["key"], "RSA 1024 bits")
        self.assertEqual(by_code(outcome, "cert-weak-signature")[0].evidence[
            "signature_algorithm"], "SHA1 with RSA")
        # TLS 1.3 is off but TLS 1.2 is on: no "no-tls12-or-13".
        self.assertEqual(outcome["checks_run"], list(CHECKS))

    def test_expired_certificate_is_not_also_an_untrusted_chain(self):
        outcome = run_analyse(fixture("expired"), host="expired.test")
        self.assertEqual(codes(outcome), {"cert-expired"})
        finding = by_code(outcome, "cert-expired")[0]
        self.assertEqual(finding.evidence["not_after"], "2026-11-08 15:40 UTC")
        self.assertEqual(finding.evidence["issuer"], "Mercuryward Test CA")
        self.assertEqual(finding.location, "expired.test:443")
        self.assertEqual(finding.severity, "high")

    def test_hostname_mismatch(self):
        outcome = run_analyse(fixture("mismatch"), host="mismatch.test")
        self.assertEqual(codes(outcome), {"cert-hostname-mismatch"})
        finding = by_code(outcome, "cert-hostname-mismatch")[0]
        self.assertEqual(finding.evidence["certificate_names"], ["other.test"])
        self.assertEqual(finding.evidence["common_name"], "other.test")

    def test_self_signed_is_not_also_an_untrusted_chain(self):
        outcome = run_analyse(fixture("selfsigned"), host="selfsigned.test")
        self.assertEqual(codes(outcome), {"cert-self-signed"})
        self.assertEqual(by_code(outcome, "cert-self-signed")[0].evidence["issuer"],
                         "selfsigned.test")

    def test_evidence_is_short_and_has_no_raw_output(self):
        for name in ("good", "expired", "mismatch", "selfsigned", "legacy"):
            outcome = run_analyse(fixture(name))
            for finding in outcome["findings"]:
                for value in finding.evidence.values():
                    for part in value if isinstance(value, list) else [value]:
                        self.assertLessEqual(len(str(part)), tls_check.MAX_VALUE_CHARS)
            dumped = json.dumps([f.__dict__ for f in outcome["findings"]], default=str)
            for raw in ("BEGIN CERTIFICATE", "cipherlist_", "(NOT ok)", "exponent is"):
                self.assertNotIn(raw, dumped, name)


class SyntheticResultTests(SimpleTestCase):
    """Cases the local OpenSSL cannot produce (SSLv2/3, no TLS 1.2+, ...)."""

    def test_sslv2_sslv3_and_no_current_tls(self):
        items = changed(fixture("legacy"), SSLv2="offered (NOT ok)", SSLv3="offered (NOT ok)",
                        TLS1_2="not offered", TLS1_3="not offered")
        outcome = run_analyse(items)
        self.assertLessEqual({"protocol-sslv2", "protocol-sslv3", "protocol-tls10",
                              "protocol-tls11", "no-tls12-or-13"}, codes(outcome))
        self.assertEqual(by_code(outcome, "no-tls12-or-13")[0].evidence["protocols_offered"],
                         ["SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1"])
        self.assertEqual(by_code(outcome, "protocol-sslv3")[0].severity, "high")

    def test_no_forward_secrecy(self):
        outcome = run_analyse(changed(fixture("good"), FS="not offered"))
        self.assertEqual(codes(outcome), {"no-forward-secrecy"})

    def test_weak_cipher_categories_are_listed(self):
        items = changed(fixture("good"), cipherlist_3DES_IDEA="offered",
                        cipherlist_LOW="offered")
        finding = by_code(run_analyse(items), "weak-ciphers")[0]
        self.assertEqual(finding.evidence["cipher_categories"],
                         ["LOW (64-bit and DES)", "3DES/IDEA"])
        self.assertEqual(finding.severity, "medium")

    def test_obsolete_cbc_ciphers_alone_are_not_weak(self):
        # cipherlist_OBSOLETED is "offered" on the good fixture (CBC suites).
        self.assertNotIn("weak-ciphers", codes(run_analyse(fixture("good"))))

    def test_expires_soon_and_not_yet_valid(self):
        soon = run_analyse(changed(fixture("good"), cert_notAfter="2026-12-10 12:00"))
        self.assertEqual(codes(soon), {"cert-expires-soon"})
        self.assertEqual(by_code(soon, "cert-expires-soon")[0].evidence["days_remaining"], 11)
        later = run_analyse(changed(fixture("good"), cert_notAfter="2027-01-10 12:00"))
        self.assertEqual(codes(later), set())
        future = run_analyse(changed(fixture("good"), cert_notBefore="2026-12-01 00:00"))
        self.assertEqual(codes(future), {"cert-not-yet-valid"})

    def test_chain_failures(self):
        for text, expected in (
                ("failed (chain incomplete).", {"cert-untrusted-chain"}),
                ("failed (self signed CA in chain).", {"cert-untrusted-chain"}),
                ("Some certificate trust checks failed -> Mozilla (chain incomplete) "
                 "Apple (chain incomplete) , OK -> Linux Java", {"cert-untrusted-chain"}),
                ("Some certificate trust checks failed -> Java (chain incomplete) , "
                 "OK -> Mozilla Apple Linux Microsoft", set()),
                ("failed (not yet valid).", set())):
            outcome = run_analyse(changed(fixture("good"), cert_chain_of_trust={
                "finding": text, "severity": "CRITICAL"}))
            self.assertEqual(codes(outcome), expected, text)
        outcome = run_analyse(changed(fixture("good"), cert_chain_of_trust={
            "finding": "Some certificate trust checks failed -> Mozilla (chain incomplete) "
                       "Apple (chain incomplete) , OK -> Linux Java", "severity": "CRITICAL"}))
        evidence = by_code(outcome, "cert-untrusted-chain")[0].evidence
        self.assertEqual(evidence["failed_trust_stores"], ["Mozilla", "Apple"])
        self.assertEqual(evidence["reason"], "chain incomplete")

    def test_small_ec_key_and_md5_signature(self):
        outcome = run_analyse(changed(fixture("good"), cert_keySize="EC 160 bits",
                                      cert_signatureAlgorithm="MD5 with RSA"))
        self.assertEqual(codes(outcome), {"cert-weak-key", "cert-weak-signature"})
        self.assertEqual(by_code(outcome, "cert-weak-signature")[0].severity, "high")
        ok = run_analyse(changed(fixture("good"), cert_keySize="EC 256 bits"))
        self.assertEqual(codes(ok), set())

    def test_every_certificate_is_checked_when_there_are_several(self):
        items = []
        for item in fixture("good"):
            if item["id"].startswith("cert_"):
                second = dict(item, id=item["id"] + " <hostCert#2>")
                if item["id"] == "cert_notAfter":
                    second["finding"] = "2026-11-01 00:00"
                items.append(dict(item, id=item["id"] + " <hostCert#1>"))
                items.append(second)
            else:
                items.append(item)
        outcome = run_analyse(items)
        self.assertEqual(codes(outcome), {"cert-expired"})
        self.assertEqual(by_code(outcome, "cert-expired")[0].evidence["certificate"], 2)

    def test_results_for_another_address_or_port_are_ignored(self):
        items = fixture("good") + [
            {"id": "SSLv3", "ip": "evil.test/198.51.100.7", "port": "443",
             "severity": "HIGH", "finding": "offered"},
            {"id": "TLS1", "ip": f"good.test/{FIXTURE_IP}", "port": "8443",
             "severity": "LOW", "finding": "offered"},
        ]
        outcome = run_analyse(items)
        self.assertEqual(codes(outcome), set())
        self.assertEqual(outcome["ignored_results"], 2)

    def test_unknown_protocol_state_is_skipped_not_clean(self):
        outcome = run_analyse(changed(fixture("good"), TLS1={
            "finding": "check failed, connection problem", "severity": "WARN"}))
        self.assertNotIn("protocols", outcome["checks_run"])
        self.assertIn("protocols", [s["check"] for s in outcome["checks_skipped"]])

    def test_missing_certificate_section_is_skipped(self):
        items = [i for i in fixture("good") if not i["id"].startswith("cert_")]
        outcome = run_analyse(items)
        skipped = {s["check"] for s in outcome["checks_skipped"]}
        self.assertLessEqual({"certificate-dates", "certificate-chain", "certificate-key"},
                             skipped)
        self.assertEqual(outcome["checks_run"],
                         ["protocols", "cipher-categories", "forward-secrecy"])

    def test_vulnerability_tests_and_revocation_are_always_reported_skipped(self):
        skipped = {s["check"]: s["reason"] for s in run_analyse(fixture("good"))["checks_skipped"]}
        self.assertIn("RoE", skipped["tls-vulnerabilities"])
        self.assertIn("third parties", skipped["certificate-revocation"])


# --------------------------------------------------------------------------
# Untrusted JSON
# --------------------------------------------------------------------------

class JsonSafetyTests(SimpleTestCase):
    def test_broken_or_wrong_json_raises_without_quoting_it(self):
        for data in (b"{not json DB_PASSWORD=x", b'{"id": "x"}', b"\xff\xfe\x00",
                     b"", b"[1, 2"):
            with self.assertRaises(ScannerRunError) as ctx:
                load_json(data)
            self.assertNotIn("DB_PASSWORD", str(ctx.exception))

    def test_oversize_file_is_not_parsed(self):
        data = b"[" + b" " * tls_check.MAX_JSON_BYTES + b"]"
        with patch("scanners.tls_check.json.loads") as loads:
            with self.assertRaises(ScannerRunError):
                load_json(data)
        loads.assert_not_called()

    def test_too_many_entries(self):
        data = json.dumps([{"id": "x", "finding": "y"}] * (tls_check.MAX_JSON_ITEMS + 1))
        with self.assertRaises(ScannerRunError):
            load_json(data.encode())

    def test_odd_entries_are_dropped_and_values_cut(self):
        items = load_json(json.dumps([
            1, "x", None, {"id": 5, "finding": "x"}, {"id": "TLS1"},
            {"id": "TLS1", "finding": "x" * 10_000, "ip": ["a"], "port": 443},
        ]).encode())
        self.assertEqual(len(items), 1)
        self.assertEqual(len(items[0]["finding"]), 2000)
        self.assertEqual(items[0]["port"], "443")

    def test_partial_file_keeps_complete_entries_only(self):
        good = json.dumps(fixture("good")[:5], indent=1)
        cut = good[:-2] + ',\n {"id": "TLS1_1", "ip": "x/'
        self.assertEqual(len(load_json(cut.encode(), partial=True)), 5)
        with self.assertRaises(ScannerRunError):
            load_json(cut.encode())  # not after a time-out: refused
        self.assertEqual(load_json(b"", partial=True), [])


# --------------------------------------------------------------------------
# How testssl.sh is started
# --------------------------------------------------------------------------

@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class CommandLineTests(SimpleTestCase):
    def _run(self, target="https://example.com/", items=None, **kwargs):
        fake = FakeTestssl(items=items or (lambda argv: fixture("good", host="example.com",
                                                                ip=PUBLIC_IP)), **kwargs)
        with fake:
            result = TlsCheckScanner().run(target)
        return fake, result

    def test_testssl_is_pinned_to_the_checked_ip_without_dns(self):
        fake, result = self._run()
        argv = fake.argv
        self.assertEqual(fake.calls[0]["name"], "testssl")
        self.assertEqual(_value_after(argv, "--ip"), [PUBLIC_IP])
        self.assertEqual(_value_after(argv, "--nodns"), ["none"])
        self.assertEqual(argv[-1], "example.com:443")  # SNI / name check = verified host
        self.assertEqual(argv[-2], "--")  # end of options: the URI is never an option
        self.assertEqual(fake.resolved, ["example.com", "example.com"])  # pin + run_tool check
        self.assertEqual(result.metadata["pinned_ip"], PUBLIC_IP)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.checks_run, list(CHECKS))

    def test_only_the_agreed_tests_and_no_forbidden_option(self):
        fake, _ = self._run()
        argv = fake.argv
        for option in TEST_OPTIONS:
            self.assertIn(option, argv)
        for option in FORBIDDEN_OPTIONS:
            self.assertNotIn(option, argv)
        for required in ("-U", "--vulnerable", "-H", "--heartbleed", "--BB", "--robot",
                         "-R", "--renegotiation", "-B", "--breach", "-O", "--poodle",
                         "--phone-out", "-c", "-h", "-e", "-E", "-g", "--add-ca", "--proxy"):
            self.assertIn(required, FORBIDDEN_OPTIONS)
        self.assertFalse([a for a in argv if a.startswith("--phone")])
        self.assertEqual(command_problems(argv, host="example.com", ip=PUBLIC_IP), [])
        self.assertEqual(fake.calls[0]["env"], {"PHONE_OUT": "false"})

    def test_output_timeouts_and_time_limit(self):
        fake, _ = self._run()
        argv = fake.argv
        self.assertEqual(_value_after(argv, "--color"), ["0"])
        self.assertEqual(_value_after(argv, "--warnings"), ["off"])
        self.assertIn("--quiet", argv)
        self.assertEqual(_value_after(argv, "--connect-timeout"), ["10"])
        self.assertEqual(_value_after(argv, "--openssl-timeout"), ["10"])
        self.assertTrue(os.path.isabs(_value_after(argv, "--jsonfile")[0]))
        self.assertEqual(fake.calls[0]["timeout"], tls_check.MAX_SCAN_SECONDS)
        self.assertEqual(fake.calls[0]["timeout"], 180)

    def test_result_file_is_deleted_afterwards(self):
        fake, _ = self._run()
        path = _value_after(fake.argv, "--jsonfile")[0]
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.dirname(path)))

    def test_ipv6_only_host_gets_dash_6(self):
        dns = dict(DNS, **{"example.com": ["2606:2800:220:1:248:1893:25c8:1946"]})
        fake, _ = self._run(dns=dns, items=lambda argv: fixture(
            "good", host="example.com", ip="2606:2800:220:1:248:1893:25c8:1946"))
        self.assertIn("-6", fake.argv)

    def test_command_problems_refuses_every_forbidden_option(self):
        base = build_args(host="example.com", ip=PUBLIC_IP, json_path="/tmp/x/r.json",
                          user_agent="UA")
        self.assertEqual(command_problems(base, host="example.com", ip=PUBLIC_IP), [])
        for option in sorted(FORBIDDEN_OPTIONS):
            args = base[:-2] + [option] + base[-2:]
            self.assertTrue(command_problems(args, host="example.com", ip=PUBLIC_IP), option)
        for bad in (["--ip", "198.51.100.1"], ["--nodns", "min"], ["--color", "2"],
                    ["--jsonfile", "relative.json"], ["--connect-timeout", "0"],
                    ["--unknown"], ["-9"], ["--phone-out=true"]):
            args = base[:-2] + bad + base[-2:]
            problems = command_problems(args, host="example.com", ip=PUBLIC_IP)
            self.assertTrue(problems, bad)
            self.assertFalse([p for p in problems if '"--"' in p], bad)
        # Wrong / missing target, missing pin.
        self.assertTrue(command_problems(base[:-1] + ["other.example:443"],
                                         host="example.com", ip=PUBLIC_IP))
        no_ip = [a for a in base if a not in ("--ip", PUBLIC_IP)]
        self.assertTrue(command_problems(no_ip, host="example.com", ip=PUBLIC_IP))

    def test_target_can_never_be_read_as_an_option(self):
        # testssl.sh would read e.g. "--proxy=evil.example:443" as --proxy, not as the URI.
        for value in ("--file=x", "--proxy=evil.example", "--openssl=/tmp/x",
                      "-oA.example.com", "-x.example.com", "*.example.com",
                      "exa=mple.com", "ex_ample.com", "example-.com"):
            for target in (value, f"https://{value}/"):
                fake = FakeTestssl(items=[])
                with fake, self.assertRaises(ScannerValidationError, msg=target):
                    TlsCheckScanner().run(target)
                self.assertEqual(fake.calls, [], target)
                self.assertEqual(fake.resolved, [], target)  # refused before DNS
                with fake, self.assertRaises(ScannerValidationError, msg=target):
                    TlsCheckScanner().validate(Target(kind="domain", value=value))

    def test_plain_hostnames_and_addresses_are_accepted(self):
        for host in ("example.com", "tls-lab", "xn--bcher-kva.example", "a1.b-2.example.co.uk",
                     PUBLIC_IP, "2606:2800:220:1:248:1893:25c8:1946"):
            self.assertIsNone(tls_check.host_problem(host), host)

    def test_command_problems_require_end_of_options_before_target(self):
        base = build_args(host="example.com", ip=PUBLIC_IP, json_path="/tmp/x/r.json",
                          user_agent="UA")
        self.assertEqual(base[-2:], ["--", "example.com:443"])
        without = base[:-2] + base[-1:]
        self.assertIn('"--" must come right before the target',
                      command_problems(without, host="example.com", ip=PUBLIC_IP))
        for host in ("--file=x", "-oa.example.com"):
            args = build_args(host=host, ip=PUBLIC_IP, json_path="/tmp/x/r.json",
                              user_agent="UA")
            self.assertTrue(command_problems(args, host=host, ip=PUBLIC_IP), host)

    def test_refused_command_line_never_starts_testssl(self):
        with patch.object(tls_check, "TEST_OPTIONS", ("-p", "-U")):
            fake = FakeTestssl(items=[])
            with fake, self.assertRaises(ScannerRunError) as ctx:
                TlsCheckScanner().run("https://example.com/")
        self.assertIn("forbidden option -U", str(ctx.exception))
        self.assertEqual(fake.calls, [])

    def test_private_address_is_refused_before_testssl(self):
        fake = FakeTestssl(items=[])
        with fake, self.assertRaises(ScannerValidationError):
            TlsCheckScanner().run("https://internal.example.com/")
        self.assertEqual(fake.calls, [])

    def test_rebinding_between_pin_and_start_is_refused(self):
        dns = dict(DNS, **{"example.com": [[PUBLIC_IP], ["10.0.0.5"]]})
        fake = FakeTestssl(items=[], dns=dns)
        with fake, self.assertRaises(ScannerRunError):
            TlsCheckScanner().run("https://example.com/")
        self.assertEqual(fake.calls, [])

    def test_port_other_than_443_is_refused(self):
        for target in ("https://example.com:8443/", "example.com:8443", "http://example.com:8080/"):
            fake = FakeTestssl(items=[])
            with fake, self.assertRaises(ScannerValidationError):
                TlsCheckScanner().run(target)
            self.assertEqual(fake.calls, [], target)
            with fake, self.assertRaises(ScannerValidationError):
                TlsCheckScanner().validate(Target(kind="url", value=target))

    def test_outside_an_active_scope_testssl_is_refused(self):
        with FakeTestssl(items=[]) as fake, self.assertRaises(ScannerRunError):
            tools.run_tool("testssl", ["example.com:443"], target_host="example.com")
        self.assertEqual(fake.calls, [])

    def test_broken_or_oversize_result_file_fails_the_scan(self):
        for raw in (b"[{broken", b"[" + b" " * (tls_check.MAX_JSON_BYTES + 10) + b"]"):
            fake = FakeTestssl(raw=raw)
            with fake, self.assertRaises(ScannerRunError):
                TlsCheckScanner().run("https://example.com/")

    def test_no_result_file_or_connection_problem_fails_the_scan(self):
        with FakeTestssl(items=None, returncode=246), self.assertRaises(ScannerRunError):
            TlsCheckScanner().run("https://example.com/")
        problem = [{"id": "scanProblem", "ip": f"example.com/{PUBLIC_IP}", "port": "443",
                    "severity": "FATAL", "finding": "Can't connect to 93.184.216.34:443"}]
        with FakeTestssl(items=problem, returncode=246), self.assertRaises(ScannerRunError) as ctx:
            TlsCheckScanner().run("https://example.com/")
        self.assertIn("connection problem", str(ctx.exception))
        self.assertNotIn("Can't connect", str(ctx.exception))


# --------------------------------------------------------------------------
# Time limit
# --------------------------------------------------------------------------

def _partial_items():
    """Protocols complete, then cut off inside the cipher categories."""
    items = fixture("good", host="example.com", ip=PUBLIC_IP)
    end = next(i for i, item in enumerate(items) if item["id"] == "cipherlist_LOW")
    return items[:end + 1]


def _partial_text():
    text = json.dumps(_partial_items(), indent=1)
    return text[:-2] + ',\n {"id": "cipherlist_3DES_IDEA", "ip": "exa'


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class TimeLimitTests(SimpleTestCase):
    def _assert_partial(self, result):
        self.assertEqual(result.checks_run, ["protocols"])
        skipped = {s["check"]: s["reason"] for s in result.checks_skipped}
        for name in CHECKS[1:]:
            self.assertIn("time limit", skipped[name], name)
        self.assertTrue(result.metadata["stopped_at_time_limit"])
        self.assertEqual(result.findings, [])

    def test_timeout_keeps_finished_checks_and_skips_the_rest(self):
        fake = FakeTestssl(raw=_partial_text().encode(), timeout=True)
        with fake:
            result = TlsCheckScanner().run("https://example.com/")
        self._assert_partial(result)

    def test_timeout_without_any_result_skips_everything(self):
        with FakeTestssl(items=None, timeout=True):
            result = TlsCheckScanner().run("https://example.com/")
        self.assertEqual(result.checks_run, [])
        self.assertEqual({s["check"] for s in result.checks_skipped},
                         set(CHECKS) | {i["check"] for i in ALWAYS_SKIPPED})

    @unittest.skipUnless(os.name == "posix", "needs POSIX process groups")
    def test_real_process_is_killed_at_the_time_limit(self):
        """A stand-in for testssl.sh writes part of its file, then hangs."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        partial, pidfile = os.path.join(tmp, "partial.json"), os.path.join(tmp, "pid")
        with open(partial, "w", encoding="utf-8") as fh:
            fh.write(_partial_text())
        script = os.path.join(tmp, "testssl.sh")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n"
                     'while [ $# -gt 0 ]; do [ "$1" = "--jsonfile" ] && out="$2"; shift; done\n'
                     f'cat "{partial}" > "$out"\n'
                     f'echo $$ > "{pidfile}"\n'
                     "exec sleep 60\n")
        os.chmod(script, stat.S_IRWXU)
        with patch("scanners.netguard.resolve_host", return_value=[PUBLIC_IP]), \
                patch("scanners.tools.find_tool", return_value=script), \
                patch.object(tls_check, "MAX_SCAN_SECONDS", 2):
            started = time.monotonic()
            result = TlsCheckScanner().run("https://example.com/")
        self.assertLess(time.monotonic() - started, 20)
        self._assert_partial(result)
        with open(pidfile, encoding="utf-8") as fh:
            pid = int(fh.read())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)


# --------------------------------------------------------------------------
# Policy gate and storage
# --------------------------------------------------------------------------

class PolicyAndPersistenceTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="test-pass-1")

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_unverified_target_never_starts_testssl(self):
        fake = FakeTestssl(items=fixture("good", host="example.com", ip=PUBLIC_IP))
        with fake, self.assertRaises(CommandError) as ctx:
            call_command("scan", "example.com", "--scanner", "tls-check",
                         "--user", "alice", stdout=io.StringIO())
        self.assertIn("verified ownership", str(ctx.exception))
        self.assertEqual(fake.calls, [])
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED).exists())

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_unverified_scan_row(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="tls-check", user=self.user)
        fake = FakeTestssl(items=[])
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(fake.calls, [])

    @override_settings(ACTIVE_SCANS_ENABLED=False, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_when_active_scans_disabled(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="tls-check", user=self.user)
        fake = FakeTestssl(items=[])
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(fake.calls, [])

    @override_settings(**LAB_ON)
    def test_lab_scan_is_stored_with_coverage(self):
        target = Target.objects.create(kind="domain", value="tls-lab", name="lab")
        scan = Scan.objects.create(target=target, scanner="tls-check", user=self.user)
        fake = FakeTestssl(items=fixture("selfsigned", host="tls-lab", ip=LAB_IP))
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "succeeded", outcome)
        codes_stored = set(Finding.objects.filter(scan=scan).values_list("code", flat=True))
        self.assertEqual(codes_stored, {"tls-check.cert-self-signed"})
        scan.refresh_from_db()
        self.assertEqual(scan.coverage["checks_run"], list(CHECKS))
        self.assertEqual(_value_after(fake.argv, "--ip"), [LAB_IP])
        self.assertEqual(fake.argv[-1], "tls-lab:443")


class CodeListTests(SimpleTestCase):
    def test_codes(self):
        self.assertEqual(len(FINDING_CODES), 15)
        self.assertTrue(all(c.startswith("tls-check.") for c in FINDING_CODES))
