"""Check that Chromium really runs sandboxed on this host.

Starts Chrome Headless Shell the way scanners/browser.py does
(``chromium_sandbox=True``, never ``--no-sandbox``), opens a page and reads
``/proc/<pid>/status`` of every Chromium renderer:

* ``NSpid`` with more than one number: the renderer lives in its own PID
  namespace (the namespace layer of the sandbox);
* ``Seccomp_filters`` above this process's own count: Chromium installed its
  seccomp-bpf filter on top of whatever the host applies (the second layer).

Prints the Chromium processes and ``SANDBOXED`` (exit 0) or what is missing
(exit 1). Needs the full image. Usage (docs/deploy-railway.md):

    python /app/docker/browser_sandbox_check.py            # e.g. via railway ssh
    python /app/docker/browser_sandbox_check.py --wait 600 # as a start command,
                                                           # so the log can be read
"""

from __future__ import annotations

import glob
import sys
import time

FIELDS = ("NSpid", "Seccomp", "Seccomp_filters", "NoNewPrivs")


def _status(pid_dir: str) -> dict:
    try:
        with open(pid_dir + "/status") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return {}
    pairs = (line.split(":", 1) for line in lines if ":" in line)
    return {k: v.strip() for k, v in pairs if k in FIELDS}


def _chromium_processes() -> list:
    found = []
    for pid_dir in glob.glob("/proc/[0-9]*"):
        try:
            with open(pid_dir + "/cmdline", "rb") as fh:
                args = fh.read().split(b"\0")
        except OSError:
            continue
        if not args or b"chrome" not in args[0]:
            continue
        kind = next((a.split(b"=", 1)[1].decode() for a in args if a.startswith(b"--type=")),
                    "browser")
        found.append((int(pid_dir.rsplit("/", 1)[1]), kind, _status(pid_dir)))
    return sorted(found)


def check() -> bool:
    from playwright.sync_api import sync_playwright

    own = _status("/proc/self")
    own_filters = int(own.get("Seccomp_filters") or 0)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, chromium_sandbox=True)
        try:
            print("Chromium", browser.version)
            page = browser.new_page()
            page.goto("data:text/html,<p>sandbox check</p>")
            page.inner_text("p")
            time.sleep(1)
            processes = _chromium_processes()
        finally:
            browser.close()
    for pid, kind, status in processes:
        print(f"  {pid:>6} {kind:<12} {status}")

    renderers = [status for _, kind, status in processes if kind == "renderer"]
    own_namespace = bool(renderers) and all(len(s.get("NSpid", "").split()) > 1
                                            for s in renderers)
    own_filter = bool(renderers) and all(s.get("Seccomp") == "2"
                                         and int(s.get("Seccomp_filters") or 0) > own_filters
                                         for s in renderers)
    print(f"Renderers: {len(renderers)}; own PID namespace: {own_namespace}; "
          f"own seccomp-bpf filter: {own_filter} (host filters on this process: {own_filters})")
    return own_namespace and own_filter


def main(argv: list) -> int:
    wait = int(argv[argv.index("--wait") + 1]) if "--wait" in argv else 0
    try:
        ok = check()
        print("SANDBOXED" if ok else "NOT SANDBOXED: keep BROWSER_SCANS=off on this host")
    except Exception as exc:  # noqa: BLE001 - a launch failure is a result too
        ok = False
        print(f"NOT SANDBOXED: Chromium did not start with its sandbox "
              f"({type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''})")
    sys.stdout.flush()
    if wait:
        time.sleep(wait)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
