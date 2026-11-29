"""Run the external scanning tools (nuclei, httpx, dnsx, subfinder, testssl.sh).

This is the only place a scanner may start a subprocess. :func:`run_tool`:

* takes a fixed argument list (never a string, never ``shell=True``) for a
  tool listed in :data:`TOOLS`; the binary is looked up only in
  :data:`TOOL_DIR`, not on the caller's ``PATH``, and a missing tool raises
  ``ScannerRunError``;
* kills the tool (and every process it started) after ``timeout`` seconds or
  once stdout + stderr pass ``max_output_bytes``, and raises
  ``ScannerRunError`` in both cases: a half-written report is never parsed;
* gives the tool a minimal environment (fixed ``PATH``, ``HOME``/``TMPDIR`` in
  the working directory, locale, plus the tool's own fixed settings), so no
  secret from the web/worker environment (``SECRET_KEY``, ``DATABASE_URL``,
  API keys, proxies) reaches it;
* runs it in a fresh temporary directory that is deleted afterwards.

Active tools (they send traffic to the target: nuclei, testssl.sh, httpx) only
run inside ``netguard.active_scan_scope`` and only against its verified host:
the caller passes ``target_host`` and it must be the scope's host, which is
also checked to resolve to public addresses (subdomains are other hosts).
Passive tools (dnsx, subfinder) are refused inside an active scope, because
they contact hosts other than the verified one.

Limit: the tools resolve DNS themselves, so the DNS pinning of ``safe_get``
does not apply to them. The target is checked right before the tool starts;
scanners that use active tools must also keep the tool on that host. The
nuclei scanner (``scanners/nuclei_checks.py``, S2-05) does this by resolving
the host through netguard and handing nuclei the checked IP address (Host
header and TLS SNI carry the hostname), so nuclei makes no DNS lookup of its
own. The tls-check scanner (``scanners/tls_check.py``, S3-02) does the same
for testssl.sh with ``--ip <checked ip> --nodns none``.

``tool_version`` runs only a tool's fixed version arguments (no target, no
network), so the image can be checked without a scan scope.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Mapping, Optional, Sequence, Tuple

from . import netguard
from .base import ScannerRunError, ScannerValidationError

#: The only directory tools are looked up in (see Dockerfile). Not
#: /usr/local/bin: pip puts Python console scripts there, and the Python
#: "httpx" package ships an "httpx" command of its own.
TOOL_DIR = "/opt/mercuryward-tools/bin"
#: PATH the tools get: their own directory plus the system tools testssl.sh
#: needs (bash, openssl, dig, hexdump). /usr/local/bin is left out.
TOOL_PATH = f"{TOOL_DIR}:/usr/bin:/bin"
DEFAULT_TIMEOUT_SECONDS = 300
DEFAULT_MAX_OUTPUT_BYTES = 10_000_000
_CHUNK = 64 * 1024


class ToolTimeoutError(ScannerRunError):
    """The tool ran past its timeout and was killed (with its process group).

    A subclass of ``ScannerRunError``, so callers that do not care keep
    working; a scanner that wrote its own result file (testssl.sh) can catch
    it and report the unfinished checks as skipped.
    """


@dataclass(frozen=True)
class ToolSpec:
    #: Binary name (looked up on TOOL_PATH) or absolute path.
    binary: str
    #: True if the tool sends traffic to the scan target.
    active: bool
    #: Always placed before the caller's arguments.
    fixed_args: Tuple[str, ...] = ()
    #: Arguments that print the version and exit, without any network access.
    version_args: Tuple[str, ...] = ("-version",)
    #: Extra environment variables the tool always gets.
    env: Mapping[str, str] = field(default_factory=dict)


# -duc: no update check (the ProjectDiscovery tools otherwise contact GitHub).
# nuclei: no template download from any source and no result upload to
# ProjectDiscovery Cloud (no PDCP_API_KEY reaches it either: minimal env).
_PD_ENV = {
    "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true",
    "DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD": "true",
    "DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD": "true",
    "DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD": "true",
    "DISABLE_CLOUD_UPLOAD": "true",
    "DISABLE_CLOUD_UPLOAD_WRN": "true",
}

TOOLS: Dict[str, ToolSpec] = {
    # Templates come from the repo (S2-05); no public template download, no
    # template or engine update check.
    "nuclei": ToolSpec("nuclei", active=True, fixed_args=("-duc",),
                       version_args=("-duc", "-version"), env=_PD_ENV),
    "httpx": ToolSpec("httpx", active=True, fixed_args=("-duc",),
                      version_args=("-duc", "-version")),
    # PHONE_OUT=false: no CRL/OCSP/pwnedkeys requests to third parties (the
    # default; set explicitly). The --phone-out flag would override it, so
    # scanners/tls_check.py refuses any command line that contains it.
    "testssl": ToolSpec("testssl.sh", active=True, version_args=("--version",),
                        env={"PHONE_OUT": "false"}),
    "dnsx": ToolSpec("dnsx", active=False, fixed_args=("-duc",),
                     version_args=("-duc", "-version")),
    "subfinder": ToolSpec("subfinder", active=False, fixed_args=("-duc",),
                          version_args=("-duc", "-version")),
}


@dataclass
class ToolResult:
    tool: str
    args: Tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _spec(name: str) -> ToolSpec:
    spec = TOOLS.get(name)
    if spec is None:
        raise ScannerRunError(f"Unknown tool {name!r}.")
    return spec


def find_tool(name: str) -> str:
    """Absolute path of ``name``'s binary, or ``ScannerRunError`` if missing."""
    spec = _spec(name)
    path = shutil.which(spec.binary, path=TOOL_DIR)
    if path is None:
        raise ScannerRunError(
            f"Tool {name!r} ({spec.binary}) is not installed in this image."
        )
    return path


def tool_available(name: str) -> bool:
    try:
        find_tool(name)
    except ScannerRunError:
        return False
    return True


def _check_args(args: Sequence[str]) -> Tuple[str, ...]:
    if isinstance(args, (str, bytes)):
        raise ScannerRunError("Tool arguments must be a list, not a string.")
    checked = tuple(args)
    for arg in checked:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ScannerRunError(f"Invalid tool argument: {arg!r}")
    return checked


def _check_scope(name: str, spec: ToolSpec, target_host: Optional[str]) -> None:
    scope_host = netguard.active_scan_host()
    if not spec.active:
        if scope_host is not None:
            raise ScannerRunError(
                f"Passive tool {name!r} cannot run inside an active scan "
                f"(limited to {scope_host or '(none)'})."
            )
        return
    if scope_host is None:
        raise ScannerRunError(
            f"Active tool {name!r} may only run inside an active scan of a "
            "verified target."
        )
    if not target_host:
        raise ScannerRunError(f"Active tool {name!r} needs the target host.")
    # Refuses any host but the verified one (before DNS), then checks that it
    # resolves to public addresses only.
    try:
        netguard.public_addresses(target_host)
    except ScannerValidationError as exc:
        raise ScannerRunError(f"Active tool {name!r} refused: {exc}") from exc


def _minimal_env(spec: ToolSpec, workdir: str) -> Dict[str, str]:
    env = {
        "PATH": TOOL_PATH,
        "HOME": workdir,
        "TMPDIR": workdir,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    env.update(spec.env)
    return env


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    except AttributeError:  # pragma: no cover - non-POSIX
        proc.kill()


def _execute(name: str, binary: str, argv: Tuple[str, ...], spec: ToolSpec, *,
             timeout: float, max_output_bytes: int,
             stdin: Optional[bytes]) -> ToolResult:
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"mw-{name}-") as workdir:
        proc = subprocess.Popen(
            [binary, *argv],
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=workdir,
            env=_minimal_env(spec, workdir),
            shell=False,
            close_fds=True,
            start_new_session=True,  # own process group: kill takes children too
        )
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        lock = threading.Lock()
        over_limit = threading.Event()

        def reader(stream, key):
            try:
                while True:
                    chunk = stream.read1(_CHUNK) if hasattr(stream, "read1") else stream.read(_CHUNK)
                    if not chunk:
                        return
                    with lock:
                        if over_limit.is_set():
                            continue
                        buffers[key].extend(chunk)
                        if len(buffers["stdout"]) + len(buffers["stderr"]) > max_output_bytes:
                            over_limit.set()
                    if over_limit.is_set():
                        _kill_group(proc)
            finally:
                stream.close()

        def writer():
            try:
                proc.stdin.write(stdin)
            except (BrokenPipeError, OSError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        threads = [
            threading.Thread(target=reader, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=reader, args=(proc.stderr, "stderr"), daemon=True),
        ]
        if stdin is not None:
            threads.append(threading.Thread(target=writer, daemon=True))
        for thread in threads:
            thread.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            proc.wait()
        # Children of the tool may still hold the pipes open; the group kill
        # above (or below) closes them so the readers can finish.
        if over_limit.is_set() or timed_out:
            _kill_group(proc)
        for thread in threads:
            thread.join(timeout=5)

        if timed_out:
            raise ToolTimeoutError(f"Tool {name!r} timed out after {timeout:g} s.")
        if over_limit.is_set():
            raise ScannerRunError(
                f"Tool {name!r} produced more than {max_output_bytes} bytes of output "
                "and was stopped."
            )
        return ToolResult(
            tool=name, args=argv, returncode=proc.returncode,
            stdout=bytes(buffers["stdout"]), stderr=bytes(buffers["stderr"]),
            duration=time.monotonic() - started,
        )


def run_tool(name: str, args: Sequence[str], *, target_host: Optional[str] = None,
             timeout: float = DEFAULT_TIMEOUT_SECONDS,
             max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
             stdin: Optional[bytes] = None) -> ToolResult:
    """Run tool ``name`` with ``args`` and return its exit code and output.

    A non-zero exit code is returned, not raised; the caller decides what it
    means. Timeouts, oversize output, a missing binary, a refused scope and
    bad arguments raise ``ScannerRunError``.
    """
    spec = _spec(name)
    argv = spec.fixed_args + _check_args(args)
    if timeout <= 0 or max_output_bytes <= 0:
        raise ScannerRunError("Tool timeout and output limit must be positive.")
    _check_scope(name, spec, target_host)
    binary = find_tool(name)
    return _execute(name, binary, argv, spec, timeout=timeout,
                    max_output_bytes=max_output_bytes, stdin=stdin)


def tool_version(name: str, *, timeout: float = 30) -> str:
    """Run the tool's fixed version arguments and return what it printed."""
    spec = _spec(name)
    binary = find_tool(name)
    result = _execute(name, binary, spec.version_args, spec, timeout=timeout,
                      max_output_bytes=100_000, stdin=None)
    if not result.ok:
        raise ScannerRunError(
            f"Tool {name!r} version check failed (exit {result.returncode})."
        )
    return (result.stdout + result.stderr).decode("utf-8", "replace").strip()
