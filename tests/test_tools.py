"""S2-02: the subprocess runner for external scanning tools.

The runner tests use the Python interpreter as a stand-in tool, so they need
neither the real binaries nor the internet. The version checks at the end run
the real tools and are skipped where they are not installed (outside Docker).
"""

import json
import os
import sys
import time
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from scanners import netguard, tools
from scanners.base import ScannerRunError


def _fake(code, *, active=False, env=None):
    """A ToolSpec that runs ``python -I -c <code>``; extra args reach sys.argv."""
    return tools.ToolSpec(binary=sys.executable, active=active,
                          fixed_args=("-I", "-c", code), env=env or {})


def _with_tools(**specs):
    return patch.dict(tools.TOOLS, specs)


class RunToolTests(SimpleTestCase):
    def test_returns_exit_code_and_output(self):
        code = "import sys; print('out', sys.argv[1:]); print('err', file=sys.stderr); sys.exit(3)"
        with _with_tools(fake=_fake(code)):
            result = tools.run_tool("fake", ["a", "b c; rm -rf /"])
        self.assertEqual(result.returncode, 3)
        self.assertFalse(result.ok)
        # Arguments are passed as they are, never through a shell.
        self.assertEqual(result.stdout.strip(), b"out ['a', 'b c; rm -rf /']")
        self.assertEqual(result.stderr.strip(), b"err")

    def test_stdin_is_passed(self):
        code = "import sys; sys.stdout.write(sys.stdin.read().upper())"
        with _with_tools(fake=_fake(code)):
            result = tools.run_tool("fake", [], stdin=b"example.com\n")
        self.assertEqual(result.stdout, b"EXAMPLE.COM\n")

    def test_string_args_refused(self):
        with _with_tools(fake=_fake("pass")):
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", "-u example.com")
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", ["ok", "bad\x00arg"])
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", ["ok", 5])

    def test_unknown_tool_refused(self):
        with self.assertRaises(ScannerRunError):
            tools.run_tool("not-a-registered-tool", [])

    def test_missing_binary_raises(self):
        spec = tools.ToolSpec(binary="mw-no-such-tool-binary", active=False)
        with _with_tools(missing=spec):
            with patch("subprocess.Popen") as popen:
                with self.assertRaises(ScannerRunError) as ctx:
                    tools.run_tool("missing", [])
            popen.assert_not_called()
            self.assertIn("not installed", str(ctx.exception))
            self.assertFalse(tools.tool_available("missing"))

    def test_binary_is_not_looked_up_on_the_callers_path(self):
        with patch.dict(os.environ, {"PATH": "/tmp/evil:" + os.environ.get("PATH", "")}):
            with patch("shutil.which", return_value=None) as which:
                with self.assertRaises(ScannerRunError):
                    tools.find_tool("dnsx")
        self.assertEqual(which.call_args.kwargs["path"], tools.TOOL_DIR)

    def test_pip_console_scripts_cannot_shadow_tools(self):
        # The Python "httpx" package installs /usr/local/bin/httpx.
        self.assertNotIn("/usr/local/bin", tools.TOOL_DIR.split(":"))
        self.assertNotIn("/usr/local/bin", tools.TOOL_PATH.split(":"))

    def test_timeout_kills_the_tool(self):
        with _with_tools(fake=_fake("import time; time.sleep(60)")):
            started = time.monotonic()
            with self.assertRaises(ScannerRunError) as ctx:
                tools.run_tool("fake", [], timeout=0.5)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("timed out", str(ctx.exception))

    def test_timeout_also_kills_child_processes(self):
        # The tool starts a child that inherits stdout and sleeps; without the
        # process-group kill the runner would wait for the child to exit.
        code = ("import subprocess, sys, time; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                "time.sleep(60)")
        with _with_tools(fake=_fake(code)):
            started = time.monotonic()
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", [], timeout=0.5)
        self.assertLess(time.monotonic() - started, 10)

    def test_output_limit_stops_the_tool(self):
        code = "import sys\nwhile True: sys.stdout.write('x' * 4096); sys.stdout.flush()"
        with _with_tools(fake=_fake(code)):
            started = time.monotonic()
            with self.assertRaises(ScannerRunError) as ctx:
                tools.run_tool("fake", [], max_output_bytes=10_000, timeout=30)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("more than 10000 bytes", str(ctx.exception))

    def test_output_limit_counts_stderr_too(self):
        code = "import sys\nwhile True: sys.stderr.write('e' * 4096); sys.stderr.flush()"
        with _with_tools(fake=_fake(code)):
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", [], max_output_bytes=10_000, timeout=30)

    def test_output_under_the_limit_is_returned(self):
        with _with_tools(fake=_fake("print('x' * 999, end='')")):
            result = tools.run_tool("fake", [], max_output_bytes=1000)
        self.assertEqual(len(result.stdout), 999)

    def test_minimal_environment_and_temporary_workdir(self):
        code = ("import json, os; print(json.dumps({'env': dict(os.environ), "
                "'cwd': os.getcwd()}))")
        secrets = {"SECRET_KEY": "s3cret", "DATABASE_URL": "postgres://u:p@db/x",
                   "HTTPS_PROXY": "http://proxy:3128", "PDCP_API_KEY": "k"}
        with patch.dict(os.environ, secrets):
            with _with_tools(fake=_fake(code, env={"TOOL_SETTING": "1"})):
                result = tools.run_tool("fake", [])
        data = json.loads(result.stdout)
        env, cwd = data["env"], data["cwd"]
        for name in secrets:
            self.assertNotIn(name, env)
        self.assertEqual(env["PATH"], tools.TOOL_PATH)
        self.assertEqual(env["TOOL_SETTING"], "1")
        self.assertEqual(os.path.realpath(env["HOME"]), os.path.realpath(cwd))
        self.assertEqual(os.path.realpath(env["TMPDIR"]), os.path.realpath(cwd))
        self.assertTrue(os.path.basename(cwd).startswith("mw-fake-"))
        self.assertFalse(os.path.exists(cwd))  # deleted afterwards

    def test_bad_limits_refused(self):
        with _with_tools(fake=_fake("pass")):
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", [], timeout=0)
            with self.assertRaises(ScannerRunError):
                tools.run_tool("fake", [], max_output_bytes=0)


@override_settings(SCAN_ALLOW_PRIVATE_TARGETS=False)
class ActiveToolScopeTests(SimpleTestCase):
    """Active tools only inside active_scan_scope, only against its host."""

    DNS = {"example.com": ["93.184.216.34"], "shop.example.com": ["93.184.216.35"],
           "internal.example.com": ["10.0.0.5"]}

    def setUp(self):
        resolver = patch("scanners.netguard.resolve_host",
                         side_effect=lambda host: list(self.DNS[host]))
        self.resolve = resolver.start()
        self.addCleanup(resolver.stop)

    def _active(self):
        return _with_tools(active_fake=_fake("print('ran')", active=True))

    def test_registered_tools_are_classified(self):
        for name in ("nuclei", "httpx", "testssl"):
            self.assertTrue(tools.TOOLS[name].active, name)
        for name in ("dnsx", "subfinder"):
            self.assertFalse(tools.TOOLS[name].active, name)
        # No template download / update check for nuclei.
        self.assertIn("-duc", tools.TOOLS["nuclei"].fixed_args)
        self.assertEqual(tools.TOOLS["nuclei"].env["DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD"],
                         "true")

    def test_active_tool_refused_outside_scope(self):
        with self._active(), patch("subprocess.Popen") as popen:
            with self.assertRaises(ScannerRunError) as ctx:
                tools.run_tool("active_fake", ["-u", "example.com"], target_host="example.com")
        popen.assert_not_called()
        self.resolve.assert_not_called()
        self.assertIn("only run inside an active scan", str(ctx.exception))

    def test_real_active_tools_refused_outside_scope_before_lookup(self):
        for name in ("nuclei", "httpx", "testssl"):
            with patch("shutil.which") as which, patch("subprocess.Popen") as popen:
                with self.assertRaises(ScannerRunError):
                    tools.run_tool(name, ["-u", "https://example.com"],
                                   target_host="example.com")
            which.assert_not_called()
            popen.assert_not_called()

    def test_active_tool_runs_on_the_verified_host(self):
        with self._active(), netguard.active_scan_scope("example.com"):
            result = tools.run_tool("active_fake", [], target_host="example.com")
        self.assertEqual(result.stdout.strip(), b"ran")

    def test_active_tool_refused_for_another_host_or_subdomain(self):
        for other in ("shop.example.com", "evil.example.net"):
            with self._active(), patch("subprocess.Popen") as popen:
                with netguard.active_scan_scope("example.com"):
                    with self.assertRaises(ScannerRunError):
                        tools.run_tool("active_fake", [], target_host=other)
            popen.assert_not_called()
        self.resolve.assert_not_called()  # refused before DNS

    def test_active_tool_needs_target_host(self):
        with self._active(), patch("subprocess.Popen") as popen:
            with netguard.active_scan_scope("example.com"):
                with self.assertRaises(ScannerRunError):
                    tools.run_tool("active_fake", [])
        popen.assert_not_called()

    def test_active_tool_refused_when_target_resolves_internal(self):
        with self._active(), patch("subprocess.Popen") as popen:
            with netguard.active_scan_scope("internal.example.com"):
                with self.assertRaises(ScannerRunError):
                    tools.run_tool("active_fake", [], target_host="internal.example.com")
        popen.assert_not_called()

    def test_empty_scope_refuses_active_tool(self):
        with self._active(), patch("subprocess.Popen") as popen:
            with netguard.active_scan_scope(""):
                with self.assertRaises(ScannerRunError):
                    tools.run_tool("active_fake", [], target_host="example.com")
        popen.assert_not_called()

    def test_passive_tool_refused_inside_active_scope(self):
        with _with_tools(passive_fake=_fake("print('ran')")), patch("subprocess.Popen") as popen:
            with netguard.active_scan_scope("example.com"):
                with self.assertRaises(ScannerRunError):
                    tools.run_tool("passive_fake", [])
        popen.assert_not_called()

    def test_passive_tool_runs_outside_scope(self):
        with _with_tools(passive_fake=_fake("print('ran')")):
            self.assertEqual(tools.run_tool("passive_fake", []).stdout.strip(), b"ran")


class ToolImageTests(SimpleTestCase):
    """The pinned tools in the Docker image start and report their version.

    Only the fixed version arguments are run (no target, update checks off).
    Skipped where a tool is not installed, e.g. outside the Docker image.
    """

    EXPECTED = {
        "nuclei": "3.11.1",
        "httpx": "1.12.0",
        "dnsx": "1.3.1",
        "subfinder": "2.17.0",
        "testssl": "3.2.5",
    }

    def test_tools_report_pinned_versions(self):
        for name, version in self.EXPECTED.items():
            with self.subTest(tool=name):
                if not tools.tool_available(name):
                    self.skipTest(f"{name} is not installed here (run the tests in Docker)")
                output = tools.tool_version(name)
                self.assertIn(version, output)
