"""S2-05: the nuclei-checks active scanner (no network, no real nuclei).

DNS is mocked and ``tools._execute`` is replaced by a fake that records the
arguments and returns canned JSONL, so the real scope / public-address checks
of ``tools.run_tool`` still run. Covers: the template list is pinned and safe
(no forbidden tags, GET/HEAD only); an unverified target never starts nuclei;
the rate, concurrency and pinning arguments; results for another host are
ignored; response content never reaches evidence or the database.
"""

import hashlib
import io
import json
import shutil
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase, override_settings

from apps.scans.models import AuditLog, Finding, Scan, Target
from apps.scans.tasks import run_scan
from scanners import netguard, nuclei_checks, tools
from scanners.base import ScannerRunError
from scanners.nuclei_checks import (
    FINDING_CODES,
    FORBIDDEN_TAGS,
    TEMPLATE_DIR,
    TEMPLATES,
    NucleiChecksScanner,
    analyse,
    load_templates,
    parse_output,
    template_problems,
)

SECRET = "s3cr3t-Value-9f8e7d"
PUBLIC_IP = "93.184.216.34"
LAB_IP = "172.20.0.5"
DNS = {
    "example.com": [PUBLIC_IP],
    "shop.example.com": ["93.184.216.35"],
    "juice-shop": [LAB_IP],
}
SIGNED_SUFFIX = "\n# digest: 4a0a00473045:922c64590222798bb761d5b6d8e72950"


def _line(template_id, ip, *, scheme="http", matched=None, status=False, **extra):
    """One nuclei -jsonl -ms output line, with response-derived junk added."""
    base = f"{scheme}://{ip}"
    data = {
        "template-id": template_id,
        "template-path": f"/app/scanners/nuclei_templates/{template_id}.yaml",
        "info": {"name": "x", "description": f"desc {SECRET}", "severity": "info"},
        "type": "http", "host": ip, "port": "443" if scheme == "https" else "80",
        "scheme": scheme, "url": base, "ip": ip, "timestamp": "2026-11-28T10:00:00Z",
        "matcher-status": status,
    }
    if matched is not None:
        data["matched-at"] = base + matched
        data["extracted-results"] = [SECRET, "nginx/1.25.3"]
        data["curl-command"] = f"curl -H 'Cookie: session={SECRET}' '{base}{matched}'"
        data["response"] = f"HTTP/1.1 200 OK\r\n\r\nDB_PASSWORD={SECRET}"
        data["request"] = f"GET {matched} HTTP/1.1\r\nHost: x\r\n\r\n"
    data.update(extra)
    return json.dumps(data)


def _all_unmatched(ip, scheme="http"):
    return [_line(t.template_id, ip, scheme=scheme) for t in TEMPLATES]


class FakeNuclei:
    """Fake DNS + a fake nuclei process (``tools._execute``)."""

    def __init__(self, lines=None, *, returncode=0, dns=None, https_ok=True):
        self.lines = lines
        self.returncode = returncode
        self.dns = dict(DNS if dns is None else dns)
        self.https_ok = https_ok
        self.calls = []
        self.resolved = []
        self.http_requests = []

    def resolve(self, host):
        self.resolved.append(host)
        answer = self.dns.get(host)
        if isinstance(answer, list) and answer and isinstance(answer[0], list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]  # rebinding
        if not answer:
            from scanners.base import ScannerValidationError
            raise ScannerValidationError(f"Host {host!r} could not be resolved.")
        return list(answer)

    def execute(self, name, binary, argv, spec, *, timeout, max_output_bytes, stdin):
        self.calls.append({"name": name, "argv": list(argv), "timeout": timeout,
                           "max_output_bytes": max_output_bytes, "env": dict(spec.env)})
        lines = self.lines
        if callable(lines):
            lines = lines(argv)
        out = ("\n".join(lines) + "\n").encode() if lines else b""
        return tools.ToolResult(tool=name, args=tuple(argv), returncode=self.returncode,
                                stdout=out, stderr=b"[INF] done", duration=1.0)

    def open(self, scheme, ip, host, port, path, **kwargs):
        self.http_requests.append((scheme, host, path))
        if scheme == "https" and not self.https_ok:
            import urllib3
            raise urllib3.exceptions.NewConnectionError(None, "refused")
        raw = MagicMock()
        raw.status = 200
        raw.headers.items.return_value = []
        raw.read.side_effect = [b""]
        return MagicMock(), raw

    def __enter__(self):
        self._patches = [
            patch("scanners.netguard.resolve_host", side_effect=self.resolve),
            patch("scanners.netguard._open", side_effect=self.open),
            patch("scanners.tools.find_tool", return_value="/opt/mercuryward-tools/bin/nuclei"),
            patch("scanners.tools._execute", side_effect=self.execute),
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
# The template list
# --------------------------------------------------------------------------

class TemplateListTests(SimpleTestCase):
    def _docs(self):
        for template in TEMPLATES:
            text = template.path.read_text(encoding="utf-8")
            yield template, text, yaml.safe_load(text)

    def test_directory_holds_exactly_the_listed_files_with_pinned_hashes(self):
        on_disk = {p.name for p in TEMPLATE_DIR.glob("*.yaml")}
        self.assertEqual(on_disk, {t.file for t in TEMPLATES})
        self.assertEqual(len({t.template_id for t in TEMPLATES}), len(TEMPLATES))
        for template in TEMPLATES:
            digest = hashlib.sha256(template.path.read_bytes()).hexdigest()
            self.assertEqual(digest, template.sha256, template.file)
            self.assertTrue(template.upstream_path.startswith("http/"), template.file)
            self.assertTrue(template.upstream_path.endswith("/" + template.file), template.file)

    def test_no_selected_template_has_a_forbidden_tag(self):
        required = {"intrusive", "dos", "fuzz", "bruteforce", "default-login", "sqli",
                    "xss", "rce", "lfi", "ssrf"}
        self.assertLessEqual(required, FORBIDDEN_TAGS)
        for template, _text, doc in self._docs():
            tags = {t.strip().lower() for t in str(doc["info"].get("tags", "")).split(",")}
            self.assertFalse(tags & FORBIDDEN_TAGS, f"{template.file}: {tags & FORBIDDEN_TAGS}")

    def test_selected_templates_only_send_get_or_head_to_fixed_paths(self):
        for template, text, doc in self._docs():
            self.assertEqual(set(doc), {"id", "info", "http"}, template.file)
            for req in doc["http"]:
                self.assertIn(req.get("method"), {"GET", "HEAD"}, template.file)
                for key in ("raw", "payloads", "body", "headers", "fuzzing", "attack",
                            "redirects", "host-redirects", "max-redirects"):
                    self.assertNotIn(key, req, template.file)
                for path in req["path"]:
                    self.assertTrue(path.startswith("{{BaseURL}}"), path)
                    self.assertNotRegex(path[len("{{BaseURL}}"):], r"[%;]|\.\.|\{\{")
            self.assertNotIn("interactsh", text.lower(), template.file)

    def test_every_template_passes_the_safety_check_and_keeps_its_signature(self):
        for template, text, doc in self._docs():
            self.assertEqual(template_problems(doc, text), [], template.file)
            self.assertEqual(doc["id"], template.template_id)
            self.assertEqual(doc["info"]["severity"], template.severity, template.file)
            self.assertRegex(text, r"(?m)^# digest: ")
        self.assertEqual(len(load_templates()), len(TEMPLATES))

    def test_codes_follow_template_ids(self):
        self.assertEqual(FINDING_CODES, sorted(f"nuclei-checks.{t.template_id}" for t in TEMPLATES))

    def test_source_and_licence_are_recorded(self):
        self.assertRegex(nuclei_checks.SOURCE_COMMIT, r"^[0-9a-f]{40}$")
        self.assertTrue(nuclei_checks.SOURCE_TAG.startswith("v"))
        licence = (TEMPLATE_DIR / "LICENSE.nuclei-templates.md").read_text(encoding="utf-8")
        self.assertIn("MIT License", licence)
        readme = (TEMPLATE_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn(nuclei_checks.SOURCE_COMMIT, readme)
        self.assertIn(nuclei_checks.SOURCE_TAG, readme)
        for template in TEMPLATES:
            self.assertIn(template.upstream_path, readme)
            self.assertIn(template.sha256, readme)
        docs = (Path(__file__).resolve().parent.parent / "docs" / "scanners.md").read_text(
            encoding="utf-8")
        for template in TEMPLATES:
            self.assertIn(f"`{template.template_id}`", docs)


class TemplateSafetyCheckTests(SimpleTestCase):
    """template_problems() refuses everything outside the harmless subset."""

    def _doc(self, *, tags="panel,discovery", method="GET", paths=("{{BaseURL}}/login",),
             top=None, **req_extra):
        req = {"method": method, "path": list(paths),
               "matchers": [{"type": "word", "words": ["x"]}]}
        req.update(req_extra)
        doc = {"id": "t", "info": {"name": "t", "severity": "info", "tags": tags},
               "http": [req]}
        doc.update(top or {})
        return doc

    def test_a_minimal_safe_template_passes(self):
        self.assertEqual(template_problems(self._doc(), "id: t" + SIGNED_SUFFIX), [])

    def test_forbidden_tags_are_rejected(self):
        for tag in ("intrusive", "dos", "fuzz", "bruteforce", "default-login", "sqli",
                    "xss", "rce", "lfi", "ssrf", "cve", "takeover"):
            problems = template_problems(self._doc(tags=f"panel,{tag}"))
            self.assertTrue(any("forbidden tags" in p for p in problems), tag)
        problems = template_problems(self._doc(tags=["Panel", "XSS"]))
        self.assertTrue(any("forbidden tags" in p for p in problems))

    def test_methods_other_than_get_and_head_are_rejected(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", ""):
            self.assertTrue(template_problems(self._doc(method=method)), method)
        self.assertEqual(template_problems(self._doc(method="HEAD")), [])

    def test_payloads_raw_requests_bodies_and_redirects_are_rejected(self):
        for extra in ({"raw": ["POST / HTTP/1.1\nHost: {{Hostname}}\n\nx=1"]},
                      {"payloads": {"p": ["' OR 1=1--"]}},
                      {"body": "a=b"},
                      {"headers": {"X-Forwarded-For": "127.0.0.1"}},
                      {"redirects": True}, {"host-redirects": True},
                      {"fuzzing": [{"part": "query"}]}, {"attack": "clusterbomb"}):
            self.assertTrue(template_problems(self._doc(**extra)), extra)

    def test_other_protocols_are_rejected(self):
        for key in ("code", "javascript", "network", "dns", "headless", "flow", "tcp"):
            self.assertTrue(template_problems(self._doc(top={key: [{}]})), key)

    def test_path_tricks_and_other_hosts_are_rejected(self):
        for path in ("{{BaseURL}}/actuator;/env", "{{BaseURL}}/actuator%72",
                     "{{BaseURL}}/../etc/passwd", "{{BaseURL}}/a/..", "{{BaseURL}}//x",
                     "{{BaseURL}}/{{randstr}}",
                     "http://evil.example.net/x", "{{RootURL}}/x",
                     "{{BaseURL}}/a?u=http://evil.example.net", "{{BaseURL}}@evil.example.net"):
            self.assertTrue(template_problems(self._doc(paths=(path,))), path)

    def test_interactsh_and_unsigned_files_are_rejected(self):
        self.assertTrue(template_problems(self._doc(), "{{interactsh-url}}" + SIGNED_SUFFIX))
        self.assertIn("not signed (no digest line)", template_problems(self._doc(), "id: t"))

    def test_tampered_template_stops_the_scan_before_nuclei_starts(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        for template in TEMPLATES:
            shutil.copy(template.path, tmp / template.file)
        target = tmp / TEMPLATES[0].file
        target.write_text(target.read_text(encoding="utf-8").replace(
            "method: GET", "method: POST"), encoding="utf-8")
        fake = FakeNuclei(lines=[])
        with patch.object(nuclei_checks, "TEMPLATE_DIR", tmp), fake:
            with self.assertRaises(ScannerRunError) as ctx:
                NucleiChecksScanner().run("https://example.com/")
        self.assertIn("SHA-256", str(ctx.exception))
        self.assertEqual(fake.calls, [])
        self.assertEqual(fake.resolved, [])  # checked before any traffic


# --------------------------------------------------------------------------
# How nuclei is started
# --------------------------------------------------------------------------

@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class InvocationTests(SimpleTestCase):
    def _run(self, target="https://example.com/", **kwargs):
        fake = FakeNuclei(lines=kwargs.pop("lines", None) or (
            lambda argv: _all_unmatched(PUBLIC_IP, "https")), **kwargs)
        with fake:
            result = NucleiChecksScanner().run(target)
        return fake, result

    def test_rate_and_concurrency_limits(self):
        fake, _ = self._run()
        argv = fake.argv
        self.assertEqual(_value_after(argv, "-rl"), ["5"])
        self.assertEqual(_value_after(argv, "-rld"), ["1s"])
        self.assertEqual(_value_after(argv, "-c"), ["2"])
        self.assertEqual(_value_after(argv, "-bs"), ["1"])
        self.assertEqual(_value_after(argv, "-pc"), ["1"])
        self.assertEqual(_value_after(argv, "-retries"), ["0"])
        self.assertEqual(_value_after(argv, "-timeout"), ["10"])
        self.assertEqual(_value_after(argv, "-mt"), ["180s"])
        # The process itself is killed shortly after the scan time limit.
        self.assertEqual(fake.calls[0]["timeout"], 180 + 30)
        self.assertEqual(fake.calls[0]["max_output_bytes"], nuclei_checks.MAX_OUTPUT_BYTES)

    def test_no_redirects_updates_oast_or_other_templates(self):
        fake, _ = self._run()
        argv = fake.argv
        self.assertEqual(argv[0], "-duc")  # fixed arg from tools.TOOLS
        for flag in ("-dr", "-ni", "-dut", "-or", "-ot", "-ms", "-jsonl", "-nh", "-dc", "-lna"):
            self.assertIn(flag, argv)
        for flag in ("-fr", "-fhr", "-up", "-ut", "-pd", "-dashboard", "-cup", "-headless",
                     "-code", "-dast", "-fuzz", "-as", "-tags", "-w", "-turl", "-esc", "-file",
                     "-sresp", "-debug", "-proxy", "-p", "-r", "-sr"):
            self.assertNotIn(flag, argv)
        templates = _value_after(argv, "-t")
        self.assertEqual(sorted(templates), sorted(str(t.path) for t in TEMPLATES))
        for path in templates:
            self.assertTrue(path.endswith(".yaml"))
            self.assertEqual(Path(path).parent, TEMPLATE_DIR)
        env = fake.calls[0]["env"]
        for name in ("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "DISABLE_CLOUD_UPLOAD",
                     "DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD",
                     "DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD",
                     "DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD"):
            self.assertEqual(env[name], "true", name)

    def test_nuclei_gets_the_checked_ip_with_host_header_and_sni(self):
        fake, result = self._run()
        argv = fake.argv
        self.assertEqual(_value_after(argv, "-u"), [f"https://{PUBLIC_IP}"])
        self.assertIn("Host: example.com", _value_after(argv, "-H"))
        self.assertTrue(any(h.startswith("User-Agent: ") for h in _value_after(argv, "-H")))
        self.assertEqual(_value_after(argv, "-sni"), ["example.com"])
        self.assertNotIn("example.com", " ".join(_value_after(argv, "-u")))
        self.assertEqual(result.metadata["pinned_ip"], PUBLIC_IP)
        self.assertEqual(set(fake.resolved), {"example.com"})

    def test_ipv6_address_is_bracketed(self):
        dns = dict(DNS, **{"example.com": ["2606:2800:220:1:248:1893:25c8:1946"]})
        fake, _ = self._run(dns=dns, lines=[])
        self.assertEqual(_value_after(fake.argv, "-u"),
                         ["https://[2606:2800:220:1:248:1893:25c8:1946]"])

    def test_http_target_has_no_sni(self):
        fake, _ = self._run("http://example.com/", lines=[])
        self.assertEqual(_value_after(fake.argv, "-u"), [f"http://{PUBLIC_IP}"])
        self.assertEqual(_value_after(fake.argv, "-sni"), [])

    def test_domain_target_probes_https_once_then_falls_back_to_http(self):
        fake, result = self._run("example.com", lines=[])
        self.assertEqual(fake.http_requests, [("https", "example.com", "/")])
        self.assertEqual(_value_after(fake.argv, "-u"), [f"https://{PUBLIC_IP}"])
        fake, result = self._run("example.com", lines=[], https_ok=False)
        self.assertEqual(_value_after(fake.argv, "-u"), [f"http://{PUBLIC_IP}"])
        self.assertTrue(result.metadata["scheme_probed"])

    @override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True)
    def test_lab_run_does_not_block_local_network(self):
        fake, _ = self._run("http://juice-shop/", lines=[])
        self.assertNotIn("-lna", fake.argv)
        self.assertEqual(_value_after(fake.argv, "-u"), [f"http://{LAB_IP}"])
        self.assertIn("Host: juice-shop", _value_after(fake.argv, "-H"))

    def test_internal_target_is_refused_before_nuclei(self):
        dns = dict(DNS, **{"example.com": ["10.0.0.5"]})
        fake = FakeNuclei(lines=[], dns=dns)
        with fake, self.assertRaises(Exception):
            NucleiChecksScanner().run("https://example.com/")
        self.assertEqual(fake.calls, [])

    def test_rebinding_between_pin_and_start_is_refused(self):
        # First answer public (pinned), the re-check right before nuclei
        # starts gets an internal address: nuclei is not started.
        dns = dict(DNS, **{"example.com": [[PUBLIC_IP], ["10.0.0.5"]]})
        fake = FakeNuclei(lines=[], dns=dns)
        with fake, self.assertRaises(ScannerRunError):
            NucleiChecksScanner().run("https://example.com/")
        self.assertEqual(fake.calls, [])

    def test_nuclei_failure_without_output_fails_the_scan(self):
        fake = FakeNuclei(lines=[], returncode=1)
        with fake, self.assertRaises(ScannerRunError) as ctx:
            NucleiChecksScanner().run("https://example.com/")
        self.assertIn("exited with code 1", str(ctx.exception))
        self.assertNotIn("[INF]", str(ctx.exception))  # stderr is not copied

    def test_outside_an_active_scope_nuclei_is_refused(self):
        with FakeNuclei(lines=[]) as fake:
            with self.assertRaises(ScannerRunError):
                tools.run_tool("nuclei", ["-u", f"https://{PUBLIC_IP}"], target_host="example.com")
            with netguard.active_scan_scope("example.com"):
                with self.assertRaises(ScannerRunError):
                    tools.run_tool("nuclei", [], target_host="shop.example.com")
        self.assertEqual(fake.calls, [])


# --------------------------------------------------------------------------
# Output handling
# --------------------------------------------------------------------------

@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ResultTests(SimpleTestCase):
    def setUp(self):
        self.loaded = load_templates()

    def _analyse(self, lines, scheme="https"):
        return analyse(parse_output(("\n".join(lines)).encode()), scheme=scheme,
                       ip=PUBLIC_IP, host="example.com", loaded=self.loaded)

    def test_match_becomes_finding_with_minimal_evidence(self):
        out = self._analyse([_line("prometheus-metrics", PUBLIC_IP, scheme="https",
                                   matched="/metrics", status=True)])
        self.assertEqual(len(out["findings"]), 1)
        finding = out["findings"][0]
        self.assertEqual(finding.code, "nuclei-checks.prometheus-metrics")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.location, "https://example.com/metrics")
        self.assertEqual(finding.evidence, {"template_id": "prometheus-metrics",
                                            "path": "/metrics", "status_code": 200,
                                            "match_type": "status+word"})
        self.assertIn("prometheus-metrics", out["checks_run"])

    def test_status_code_is_none_when_the_template_does_not_check_it(self):
        out = self._analyse([_line("wordpress-login", PUBLIC_IP, scheme="https",
                                   matched="/wp-login.php", status=True)])
        self.assertIsNone(out["findings"][0].evidence["status_code"])

    def test_query_path_of_template_is_kept(self):
        out = self._analyse([_line("wp-install", PUBLIC_IP, scheme="https",
                                   matched="/wp-admin/install.php?step=1", status=True)])
        self.assertEqual(out["findings"][0].evidence["path"], "/wp-admin/install.php?step=1")

    def test_results_for_another_host_are_ignored(self):
        lines = [
            # another address
            _line("prometheus-metrics", "1.1.1.1", scheme="https", matched="/metrics",
                  status=True),
            # pinned ip in "ip" but matched on another host
            _line("prometheus-metrics", PUBLIC_IP, scheme="https", matched="/metrics",
                  status=True, **{"matched-at": "https://evil.example.net/metrics"}),
            # hostname instead of the pinned ip (nuclei resolved a name itself)
            _line("grafana-detect", PUBLIC_IP, scheme="https", matched="/login", status=True,
                  host="shop.example.com"),
            # other port / scheme
            _line("jenkins-login", PUBLIC_IP, scheme="https", matched="/login", status=True,
                  port="8443", **{"matched-at": f"https://{PUBLIC_IP}:8443/login"}),
            _line("jenkins-login", PUBLIC_IP, scheme="http", matched="/login", status=True),
            # a path the template does not have
            _line("prometheus-metrics", PUBLIC_IP, scheme="https", matched="/metrics/../admin",
                  status=True),
            # a template that is not on the list
            _line("springboot-env", PUBLIC_IP, scheme="https", matched="/actuator/env",
                  status=True),
        ]
        out = self._analyse(lines)
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["ignored_results"], len(lines))
        # Ignored lines do not count as checked either.
        self.assertNotIn("prometheus-metrics", out["checks_run"])

    def test_content_never_reaches_evidence_metadata_or_coverage(self):
        lines = [_line(t.template_id, PUBLIC_IP, scheme="https", matched=None)
                 for t in TEMPLATES]
        lines.append(_line("nginx-version", PUBLIC_IP, scheme="https", matched="/",
                           status=True, **{"matcher-name": SECRET}))
        lines.append(_line("joomla-panel", PUBLIC_IP, scheme="https",
                           error=f"read failed: body={SECRET}"))
        fake = FakeNuclei(lines=lines)
        with fake:
            result = NucleiChecksScanner().run("https://example.com/")
        dump = _dump(result)
        for leaked in (SECRET, "DB_PASSWORD", "nginx/1.25.3", "Cookie", "HTTP/1.1"):
            self.assertNotIn(leaked, dump)
        for finding in result.findings:
            self.assertEqual(set(finding.evidence),
                             {"template_id", "path", "status_code", "match_type"})
        self.assertEqual([f.code for f in result.findings], ["nuclei-checks.nginx-version"])

    def test_parse_output_keeps_only_whitelisted_fields(self):
        events = parse_output((_line("nginx-version", PUBLIC_IP, matched="/", status=True)
                               + "\nnot json\n{broken\n[INF] x\n").encode())
        self.assertEqual(len(events), 1)
        self.assertLessEqual(set(events[0]), set(nuclei_checks._READ_FIELDS))
        self.assertNotIn(SECRET, json.dumps(events))

    def test_coverage_lists_unchecked_templates_with_reason(self):
        lines = [_line("apache-detect", PUBLIC_IP, scheme="https"),
                 _line("joomla-panel", PUBLIC_IP, scheme="https", error="port closed or filtered")]
        out = self._analyse(lines)
        self.assertEqual(out["checks_run"], ["apache-detect"])
        skipped = {item["check"]: item["reason"] for item in out["checks_skipped"]}
        self.assertEqual(set(skipped), {t.template_id for t in TEMPLATES} - {"apache-detect"})
        self.assertEqual(skipped["joomla-panel"], "request failed: port closed or filtered")
        self.assertIn("no result from nuclei", skipped["wp-install"])

    def test_duplicate_matches_give_one_finding(self):
        line = _line("grafana-detect", PUBLIC_IP, scheme="https", matched="/login", status=True)
        self.assertEqual(len(self._analyse([line, line])["findings"]), 1)


# --------------------------------------------------------------------------
# Policy gate and persistence
# --------------------------------------------------------------------------

LAB_ON = dict(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=True,
              LAB_TARGETS=("juice-shop",))


class PolicyAndPersistenceTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="test-pass-1")

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_unverified_target_never_starts_nuclei(self):
        fake = FakeNuclei(lines=_all_unmatched(PUBLIC_IP, "https"))
        with fake, self.assertRaises(CommandError) as ctx:
            call_command("scan", "example.com", "--scanner", "nuclei-checks",
                         "--user", "alice", stdout=io.StringIO())
        self.assertIn("verified ownership", str(ctx.exception))
        self.assertEqual(fake.calls, [])
        self.assertEqual(fake.http_requests, [])
        self.assertFalse(Scan.objects.exists())
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.SCAN_REJECTED).exists())

    @override_settings(ACTIVE_SCANS_ENABLED=True, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_unverified_scan_row(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="nuclei-checks", user=self.user)
        fake = FakeNuclei(lines=_all_unmatched(PUBLIC_IP, "https"))
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(fake.calls, [])

    @override_settings(ACTIVE_SCANS_ENABLED=False, SCAN_ALLOW_PRIVATE_TARGETS=False)
    def test_worker_refuses_when_active_scans_disabled(self):
        target = Target.objects.create(kind="domain", value="example.com", name="x")
        scan = Scan.objects.create(target=target, scanner="nuclei-checks", user=self.user)
        fake = FakeNuclei(lines=[])
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(fake.calls, [])

    @override_settings(**LAB_ON)
    def test_lab_scan_stores_no_contents_anywhere(self):
        target = Target.objects.create(kind="url", value="http://juice-shop/", name="lab")
        scan = Scan.objects.create(target=target, scanner="nuclei-checks", user=self.user)
        lines = _all_unmatched(LAB_IP) + [
            _line("owasp-juice-shop-detect", LAB_IP, matched="", status=True),
            _line("prometheus-metrics", LAB_IP, matched="/metrics", status=True),
            _line("prometheus-metrics", "1.1.1.1", matched="/metrics", status=True),
        ]
        fake = FakeNuclei(lines=lines)
        with fake:
            outcome = run_scan(str(scan.id))
        self.assertEqual(outcome["status"], "succeeded", outcome)
        codes = set(Finding.objects.filter(scan=scan).values_list("code", flat=True))
        self.assertEqual(codes, {"nuclei-checks.owasp-juice-shop-detect",
                                 "nuclei-checks.prometheus-metrics"})
        scan.refresh_from_db()
        self.assertEqual(scan.metadata["ignored_results"], 1)
        self.assertEqual(len(scan.coverage["checks_run"]), len(TEMPLATES))
        stored = json.dumps([
            list(Finding.objects.filter(scan=scan).values()),
            scan.metadata, scan.coverage, scan.error,
            list(AuditLog.objects.values()),
        ], default=str)
        for leaked in (SECRET, "DB_PASSWORD", "nginx/1.25.3", "curl"):
            self.assertNotIn(leaked, stored)
        self.assertEqual(_value_after(fake.argv, "-u"), [f"http://{LAB_IP}"])
