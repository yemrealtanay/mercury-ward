"""TLS protocol, cipher and certificate checks with testssl.sh (ACTIVE).

testssl.sh opens many TLS connections to the server (one or more per
protocol and cipher group), which is more than a normal visitor does, so
this scanner is active: verified owner of the exact host (or the local lab)
only, like every active scanner.

Rules this module keeps:

* **Only the pinned, checked address on port 443.** ``BaseScanner`` runs
  :meth:`TlsCheckScanner.run` inside ``netguard.active_scan_scope``. The host
  is resolved once through ``netguard.public_addresses`` (public addresses
  only, verified host only) and testssl.sh gets that address with
  ``--ip <ip>`` and ``--nodns none``: it makes no DNS lookup of its own and
  connects to nothing else. The hostname is the URI (``<host>:443``), so SNI
  and the certificate name check use the verified host. A result line for
  another address or port is ignored (``metadata["ignored_results"]``).
  The host must be a plain hostname (letters, digits, inner hyphens) or an
  IP address, and ``--`` ends the options before the URI, so a target can
  never be read as a testssl.sh option (``--proxy=...``, ``--file=...``).
* **No third parties.** No ``--phone-out`` (no CRL, OCSP or pwnedkeys
  requests; ``PHONE_OUT=false`` in the tool's environment as well), no
  ``--add-ca``/``--proxy``; testssl.sh 3.2.5 has no update check of its own.
* **Only the agreed tests.** ``-p`` (protocols), ``-s`` (cipher categories),
  ``-f`` (forward secrecy), ``-S`` (server defaults: certificate dates,
  name, chain, key, signature). No vulnerability test (``-U`` and every
  single one: Heartbleed, CCS, ROBOT, renegotiation, CRIME, BREACH, POODLE,
  ...), no ``-e``/``-E``/``-g``/``-c``/``-h``. :func:`command_problems`
  checks the whole command line against an allow-list before every run.
* **Time limits.** ``--connect-timeout`` and ``--openssl-timeout`` per
  connection; the whole run is killed (with its process group) after
  :data:`MAX_SCAN_SECONDS`. Results written before that are used, and every
  check without a complete result goes to ``checks_skipped``.
* **Untrusted output.** testssl.sh writes a flat JSON file into a temporary
  directory of ours (deleted afterwards). At most :data:`MAX_JSON_BYTES` are
  read; a bigger or broken file fails the scan without being parsed. Only a
  few fields of known ids are read, and evidence holds short values
  (protocol, cipher category, dates, issuer and names, key size, signature
  algorithm), never raw testssl.sh output.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from django.conf import settings

from . import netguard, tools
from .base import (
    BaseScanner,
    FindingData,
    ScannerRunError,
    ScannerValidationError,
    ScanResult,
    scan_target_host,
)
from .registry import scanners

SLUG = "tls-check"
PORT = 443

#: Whole testssl.sh run; the process group is killed after this.
MAX_SCAN_SECONDS = 180
CONNECT_TIMEOUT_SECONDS = 10
OPENSSL_TIMEOUT_SECONDS = 10
#: testssl.sh's screen output is not used; this only bounds memory.
MAX_STDOUT_BYTES = 2_000_000
#: The JSON result file (a normal run writes about 25 KB).
MAX_JSON_BYTES = 1_000_000
MAX_JSON_ITEMS = 2_000
#: Longest value copied from the JSON into evidence.
MAX_VALUE_CHARS = 200
EXPIRES_SOON_DAYS = 30
MIN_RSA_BITS = 2048
MIN_EC_BITS = 256
JSON_FILENAME = "testssl.json"

#: The tests testssl.sh runs: protocols, cipher categories, forward secrecy,
#: server defaults (certificate). Nothing else.
TEST_OPTIONS = ("-p", "-s", "-f", "-S")
#: Every option build_args() may use; anything else on the command line
#: stops the scan before testssl.sh starts (see command_problems()).
ALLOWED_FLAGS = frozenset(TEST_OPTIONS + (
    "--quiet", "--disable-rating", "-6",
))
ALLOWED_VALUE_OPTIONS = {
    "--color": {"0"},
    "--warnings": {"off"},
    "--nodns": {"none"},
    "--ip": None,                 # checked: the pinned address
    "--connect-timeout": None,    # checked: positive integer
    "--openssl-timeout": None,
    "--jsonfile": None,           # checked: absolute path
    "--user-agent": None,
}
#: Never allowed (RoE: no exploit- or DoS-like probes, no third parties, no
#: extra tests). Listed so the tests and the docs can name them; the
#: allow-list above already refuses them.
FORBIDDEN_OPTIONS = frozenset({
    "-U", "--vulnerable", "-H", "--heartbleed", "-I", "--ccs", "--ccs-injection",
    "-T", "--ticketbleed", "--BB", "--robot", "--SI", "--starttls-injection",
    "-R", "--renegotiation", "-C", "--compression", "--crime", "-B", "--breach",
    "-O", "--poodle", "-Z", "--tls-fallback", "-W", "--sweet32", "-A", "--beast",
    "-L", "--lucky13", "-WS", "--winshock", "-F", "--freak", "-J", "--logjam",
    "-D", "--drown", "-4", "--rc4", "--appelbaum", "-9", "--full", "-g", "--grease",
    "-e", "--each-cipher", "-E", "--cipher-per-proto", "-x", "--single-cipher",
    "-c", "--client-simulation", "-h", "--header", "--headers", "-P",
    "--server-preference", "--phone-out", "--proxy", "--add-ca", "--mtls",
    "--basicauth", "--reqheader", "-t", "--starttls", "--mx", "--file", "-iL",
    "--mode", "--parallel", "--serial", "--openssl", "--ssl-native", "--bugs",
    "--assume-http", "--ids-friendly", "--debug", "--log", "--logging",
    "--logfile", "-oL", "--json", "--json-pretty", "--jsonfile-pretty", "-oJ",
    "--csv", "--csvfile", "-oC", "--html", "--htmlfile", "-oH", "-oa", "-oA",
    "--outfile", "--outFile", "--append", "--overwrite", "--outprefix",
})

#: Coverage: check name -> the JSON ids it needs (all of them for "complete").
CHECK_IDS: Dict[str, Tuple[str, ...]] = {
    "protocols": ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"),
    "cipher-categories": ("cipherlist_NULL", "cipherlist_aNULL", "cipherlist_EXPORT",
                          "cipherlist_LOW", "cipherlist_3DES_IDEA"),
    "forward-secrecy": ("FS",),
    "certificate-dates": ("cert_notBefore", "cert_notAfter"),
    "certificate-hostname": ("cert_trust",),
    "certificate-chain": ("cert_chain_of_trust",),
    "certificate-key": ("cert_keySize",),
    "certificate-signature": ("cert_signatureAlgorithm",),
}
CHECKS = tuple(CHECK_IDS)
_CERT_CHECKS = tuple(c for c in CHECKS if c.startswith("certificate-"))
#: Reported as skipped on every run, with the reason.
ALWAYS_SKIPPED = (
    {"check": "tls-vulnerabilities",
     "reason": "not run by design (RoE): no exploit- or DoS-like probes such as "
               "Heartbleed, CCS injection, ROBOT, renegotiation, CRIME, BREACH or POODLE"},
    {"check": "certificate-revocation",
     "reason": "not checked: OCSP and CRL servers are third parties and are not contacted"},
)

_PROTOCOLS = {
    # id: (finding code, readable name, severity)
    "SSLv2": ("protocol-sslv2", "SSLv2", "high"),
    "SSLv3": ("protocol-sslv3", "SSLv3", "high"),
    "TLS1": ("protocol-tls10", "TLS 1.0", "medium"),
    "TLS1_1": ("protocol-tls11", "TLS 1.1", "medium"),
}
_WEAK_CIPHER_CATEGORIES = {
    # id: (readable name, severity if offered)
    "cipherlist_NULL": ("NULL (no encryption)", "high"),
    "cipherlist_aNULL": ("anonymous (no authentication)", "high"),
    "cipherlist_EXPORT": ("EXPORT", "high"),
    "cipherlist_LOW": ("LOW (64-bit and DES)", "medium"),
    "cipherlist_3DES_IDEA": ("3DES/IDEA", "medium"),
}
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

#: Stable finding codes this scanner can emit (see explanations/findings.yaml).
FINDING_CODES = sorted(f"{SLUG}.{name}" for name in (
    "protocol-sslv2", "protocol-sslv3", "protocol-tls10", "protocol-tls11",
    "no-tls12-or-13", "weak-ciphers", "no-forward-secrecy",
    "cert-expired", "cert-expires-soon", "cert-not-yet-valid",
    "cert-hostname-mismatch", "cert-untrusted-chain", "cert-self-signed",
    "cert-weak-key", "cert-weak-signature",
))


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

#: One DNS label: letters, digits, inner hyphens; never a leading "-".
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def host_problem(host: str) -> Optional[str]:
    """Why ``host`` may not go on the testssl.sh command line; None if it may.

    Only an IP address or a plain hostname (LDH labels, IDNs in punycode) is
    allowed. Anything else (a leading ``-``, ``*``, ``=``, ``/``, ...) could
    be read by testssl.sh as an option or a file name.
    """
    if not host:
        return "the target has no host"
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL_RE.match(label) for label in labels):
        return f"{host!r} is not a plain hostname"
    return None


def _check_host(host: str) -> None:
    problem = host_problem(host)
    if problem:
        raise ScannerValidationError(f"Target refused for tls-check: {problem}.")


def build_args(*, host: str, ip: str, json_path: str, user_agent: str) -> List[str]:
    """testssl.sh arguments; ``--`` and then the URI (``<host>:443``) come last."""
    args = [
        "--quiet", "--color", "0", "--warnings", "off", "--disable-rating",
        "--nodns", "none", "--ip", ip,
        "--connect-timeout", str(CONNECT_TIMEOUT_SECONDS),
        "--openssl-timeout", str(OPENSSL_TIMEOUT_SECONDS),
        "--user-agent", user_agent,
        "--jsonfile", json_path,
        *TEST_OPTIONS,
    ]
    if ipaddress.ip_address(ip).version == 6:
        args.append("-6")
    # "--" ends testssl.sh's options: the URI is never parsed as one.
    args.extend(["--", f"{host}:{PORT}"])
    return args


def command_problems(args: Sequence[str], *, host: str, ip: str) -> List[str]:
    """Reasons the command line may NOT be run; ``[]`` if it may."""
    problems: List[str] = []
    args = list(args)
    problem = host_problem(host)
    if problem:
        problems.append(problem)
    if not args or args[-1] != f"{host}:{PORT}" or args[-1].startswith("-"):
        problems.append(f"the last argument must be the target {host}:{PORT}")
    if len(args) < 2 or args[-2] != "--":
        problems.append('"--" must come right before the target')
    seen_ip = seen_nodns = seen_json = False
    i = 0
    body = args[:-2]
    while i < len(body):
        arg = body[i]
        name, eq, inline = arg.partition("=")
        if name in FORBIDDEN_OPTIONS or arg in FORBIDDEN_OPTIONS:
            problems.append(f"forbidden option {name}")
            i += 1
            continue
        if arg in ALLOWED_FLAGS:
            i += 1
            continue
        if name in ALLOWED_VALUE_OPTIONS:
            if eq:
                value, step = inline, 1
            elif i + 1 < len(body):
                value, step = body[i + 1], 2
            else:
                problems.append(f"option {name} has no value")
                break
            allowed = ALLOWED_VALUE_OPTIONS[name]
            if allowed is not None and value not in allowed:
                problems.append(f"option {name} {value!r} not allowed")
            if name == "--ip":
                seen_ip = True
                if value != ip:
                    problems.append(f"--ip must be the pinned address {ip}")
            elif name == "--nodns":
                seen_nodns = True
            elif name == "--jsonfile":
                seen_json = True
                if not os.path.isabs(value):
                    problems.append("--jsonfile must be an absolute path")
            elif name in ("--connect-timeout", "--openssl-timeout"):
                if not value.isdigit() or int(value) <= 0:
                    problems.append(f"{name} must be a positive number of seconds")
            i += step
            continue
        problems.append(f"option {arg!r} is not on the allow-list")
        i += 1
    if not seen_ip:
        problems.append("--ip <pinned address> is missing")
    if not seen_nodns:
        problems.append("--nodns none is missing")
    if not seen_json:
        problems.append("--jsonfile is missing")
    return problems


# --------------------------------------------------------------------------
# JSON output (untrusted)
# --------------------------------------------------------------------------

def load_json(data: bytes, *, partial: bool = False) -> List[Dict[str, Any]]:
    """Parse testssl.sh's flat JSON file.

    ``partial=True`` (the run was stopped at the time limit) accepts a file
    that was cut off after a complete item: the items written so far are
    returned. Anything else that is not a list of objects raises
    ``ScannerRunError`` (the content is never quoted).
    """
    if len(data) > MAX_JSON_BYTES:
        raise ScannerRunError(
            f"testssl.sh result file is larger than {MAX_JSON_BYTES} bytes; not parsed."
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScannerRunError("testssl.sh result file is not valid UTF-8.") from exc
    if not text.strip():
        if partial:
            return []
        raise ScannerRunError("testssl.sh wrote an empty result file.")
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
        if partial:
            end = text.rfind("}")
            start = text.find("[")
            if start != -1 and end > start:
                try:
                    doc = json.loads(text[start:end + 1] + "]")
                except ValueError:
                    doc = None
        if doc is None:
            raise ScannerRunError("testssl.sh result file is not valid JSON.") from None
    if not isinstance(doc, list):
        raise ScannerRunError("testssl.sh result file is not a list of results.")
    if len(doc) > MAX_JSON_ITEMS:
        raise ScannerRunError("testssl.sh result file has too many entries; not parsed.")
    items = []
    for item in doc:
        if not isinstance(item, dict):
            continue
        tid, finding = item.get("id"), item.get("finding")
        if not isinstance(tid, str) or not isinstance(finding, str):
            continue
        items.append({
            "id": tid[:100],
            "ip": str(item.get("ip", ""))[:300],
            "port": str(item.get("port", ""))[:10],
            "severity": str(item.get("severity", ""))[:20].upper(),
            "finding": finding[:2000],
        })
    return items


def _clean(value: str) -> str:
    """Short, single-line, printable copy of a testssl.sh value."""
    value = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(value.split())[:MAX_VALUE_CHARS]


_CERT_SUFFIX_RE = re.compile(r"^(?P<base>\S+)(?: <hostCert#(?P<num>\d{1,2})>)?$")


def _index(items: Iterable[Mapping[str, Any]], *, ip: str) -> Tuple[Dict, Dict, int]:
    """Split items into (server results, {cert number: results}, ignored).

    Only results for the pinned address and port 443 count. The ``ip`` field
    is ``<host>/<address>``; items about testssl.sh itself (``"/"``) are
    dropped silently.
    """
    server: Dict[str, Dict[str, Any]] = {}
    certs: Dict[int, Dict[str, Dict[str, Any]]] = {}
    ignored = 0
    wanted = {i for ids in CHECK_IDS.values() for i in ids} | {
        "cert_subjectAltName", "cert_commonName", "cert_caIssuers", "scanProblem",
        "TLS1_3", "FS",
    }
    for item in items:
        match = _CERT_SUFFIX_RE.match(item["id"])
        if not match or match.group("base") not in wanted:
            continue
        address = item["ip"].rpartition("/")[2]
        if item["id"] == "scanProblem" and address in ("", ip):
            server.setdefault("scanProblem", item)
            continue
        if address != ip or item["port"] != str(PORT):
            ignored += 1
            continue
        base = match.group("base")
        if base.startswith("cert_"):
            num = int(match.group("num") or 1)
            certs.setdefault(num, {}).setdefault(base, item)
        else:
            server.setdefault(base, item)
    return server, certs, ignored


def _offered(item: Mapping[str, Any]) -> Optional[bool]:
    """True/False for "offered"/"not offered", None if testssl.sh could not tell."""
    text = item["finding"].strip().lower()
    if text.startswith("not offered"):
        return False
    if text.startswith("offered"):
        return True
    return None


_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2})")
_KEY_RE = re.compile(r"\b(RSA|DSA|EC|ECDSA|EdDSA|Ed25519|Ed448)\s+(\d{2,5})\s+bits", re.I)
_TRUST_STORES = ("Mozilla", "Apple", "Linux", "Microsoft", "Java")
#: Reasons testssl.sh gives for a failed chain (verify_retcode_helper).
_CHAIN_REASONS = (
    "chain incomplete, only 1 cert provided", "chain incomplete",
    "self signed CA in chain", "self signed", "issuer cert missing",
    "certificate revoked", "unsupported certificate purpose", "certificate unreadable",
    "different CRL scope", "expired", "not yet valid",
)


def _date(item: Optional[Mapping[str, Any]]) -> Optional[datetime]:
    """testssl.sh prints certificate dates as UTC ``YYYY-MM-DD HH:MM``."""
    if not item:
        return None
    match = _DATE_RE.match(item["finding"].strip())
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _chain_result(text: str) -> Tuple[str, str, List[str]]:
    """(``trusted`` | ``self-signed`` | ``dates`` | ``untrusted`` | ``java-only``
    | ``unknown``, reason, failed stores)."""
    text = text.strip()
    if text.lower().startswith("passed"):
        return "trusted", "", []
    if text.startswith("Some certificate trust checks failed"):
        failed_part = text.split("->", 1)[1].split(", OK ->", 1)[0] if "->" in text else ""
        stores = [s for s in _TRUST_STORES if re.search(rf"\b{s}\b", failed_part)]
        reason = next((r for r in _CHAIN_REASONS if f"({r})" in failed_part), "")
        if stores == ["Java"]:
            return "java-only", reason, stores
        return "untrusted", reason or "not trusted by some trust stores", stores
    if text.lower().startswith("failed"):
        reason = next((r for r in _CHAIN_REASONS if f"({r})" in text), "")
        if reason == "self signed":
            return "self-signed", reason, []
        if reason in ("expired", "not yet valid"):
            return "dates", reason, []
        return "untrusted", reason or "unknown reason", []
    return "unknown", "", []


def analyse(items: List[Dict[str, Any]], *, host: str, ip: str,
            now: Optional[datetime] = None, stopped_early: bool = False) -> Dict[str, Any]:
    """Turn testssl.sh results into findings and coverage. Pure function."""
    now = now or datetime.now(timezone.utc)
    server, certs, ignored = _index(items, ip=ip)
    location = f"{host}:{PORT}"
    findings: List[FindingData] = []
    complete: Dict[str, bool] = {}

    def add(code: str, severity: str, title: str, description: str, **evidence: Any) -> None:
        findings.append(FindingData(
            code=f"{SLUG}.{code}", severity=severity, title=title,
            description=description, location=location,
            evidence={"host": host, **evidence},
        ))

    # ---- protocols
    states = {pid: (_offered(server[pid]) if pid in server else None)
              for pid in CHECK_IDS["protocols"]}
    complete["protocols"] = all(v is not None for v in states.values())
    for pid, (code, label, severity) in _PROTOCOLS.items():
        if states[pid]:
            add(code, severity, f"{label} is enabled",
                f"The server accepts connections with {label}, an outdated protocol "
                "with known weaknesses.", protocol=label)
    if states["TLS1_2"] is False and states["TLS1_3"] is False:
        add("no-tls12-or-13", "high", "Neither TLS 1.2 nor TLS 1.3 is offered",
            "The server offers no current TLS version, so modern browsers cannot "
            "connect securely.", protocols_offered=[
                _PROTOCOLS[p][1] for p in _PROTOCOLS if states[p]])

    # ---- cipher categories
    weak, weak_sev = [], "medium"
    known = 0
    for cid, (label, severity) in _WEAK_CIPHER_CATEGORIES.items():
        state = _offered(server[cid]) if cid in server else None
        if state is not None:
            known += 1
        if state:
            weak.append(label)
            if _SEVERITY_ORDER.index(severity) > _SEVERITY_ORDER.index(weak_sev):
                weak_sev = severity
    complete["cipher-categories"] = known == len(_WEAK_CIPHER_CATEGORIES)
    if weak:
        add("weak-ciphers", weak_sev, "Weak cipher suites are offered",
            "The server accepts cipher suites that give little or no protection: "
            + ", ".join(weak) + ".", cipher_categories=weak)

    # ---- forward secrecy
    fs = _offered(server["FS"]) if "FS" in server else None
    complete["forward-secrecy"] = fs is not None
    if fs is False:
        add("no-forward-secrecy", "medium", "No forward secrecy",
            "The server offers no cipher suite with forward secrecy, so recorded "
            "traffic could be decrypted later if the server key is ever stolen.",
            forward_secrecy="not offered")

    # ---- certificate(s)
    cert_complete = {name: bool(certs) for name in _CERT_CHECKS}
    several = len(certs) > 1
    for num in sorted(certs):
        cert = certs[num]
        for name in _CERT_CHECKS:
            if any(i not in cert for i in CHECK_IDS[name]):
                cert_complete[name] = False
        extra = {"certificate": num} if several else {}
        issuer = _clean(cert["cert_caIssuers"]["finding"]) if "cert_caIssuers" in cert else None

        not_before, not_after = _date(cert.get("cert_notBefore")), _date(cert.get("cert_notAfter"))
        if ("cert_notBefore" in cert and not_before is None) or (
                "cert_notAfter" in cert and not_after is None):
            cert_complete["certificate-dates"] = False
        if not_after is not None:
            when = not_after.strftime("%Y-%m-%d %H:%M UTC")
            if not_after <= now:
                add("cert-expired", "high", "TLS certificate has expired",
                    "Browsers show a full-page security warning.",
                    not_after=when, issuer=issuer, **extra)
            elif not_after - now < timedelta(days=EXPIRES_SOON_DAYS):
                days = (not_after - now).days
                add("cert-expires-soon", "medium",
                    f"TLS certificate expires within {EXPIRES_SOON_DAYS} days",
                    f"The certificate expires in {days} day(s).",
                    not_after=when, days_remaining=days, issuer=issuer, **extra)
        if not_before is not None and not_before > now:
            add("cert-not-yet-valid", "medium", "TLS certificate is not valid yet",
                "The certificate's start date is in the future, so browsers reject it.",
                not_before=not_before.strftime("%Y-%m-%d %H:%M UTC"), issuer=issuer, **extra)

        trust = cert.get("cert_trust")
        if trust is not None:
            text = trust["finding"].strip()
            if trust["severity"] not in ("OK", "INFO") and not text.lower().startswith("ok"):
                san = cert.get("cert_subjectAltName", {}).get("finding", "")
                names = [_clean(n) for n in san.split()][:20] if san and san != "--" else []
                add("cert-hostname-mismatch", "high", "TLS certificate hostname mismatch",
                    "The certificate is not issued for this hostname, so browsers show "
                    "a warning.", certificate_names=names,
                    common_name=_clean(cert.get("cert_commonName", {}).get("finding", "")) or None,
                    **extra)
            elif not text.lower().startswith("ok"):
                cert_complete["certificate-hostname"] = False

        chain = cert.get("cert_chain_of_trust")
        if chain is not None:
            outcome, reason, stores = _chain_result(chain["finding"])
            if outcome == "self-signed":
                add("cert-self-signed", "high", "Self-signed TLS certificate",
                    "The certificate is signed by itself, not by a trusted authority, "
                    "so browsers reject it.", issuer=issuer, **extra)
            elif outcome == "untrusted":
                evidence = {"issuer": issuer, "reason": reason, **extra}
                if stores:
                    evidence["failed_trust_stores"] = stores
                add("cert-untrusted-chain", "high", "Untrusted TLS certificate chain",
                    "The certificate chain could not be verified against trusted "
                    "authorities.", **evidence)
            elif outcome == "unknown":
                cert_complete["certificate-chain"] = False

        key = cert.get("cert_keySize")
        if key is not None:
            match = _KEY_RE.search(key["finding"])
            if match is None:
                cert_complete["certificate-key"] = False
            else:
                algo, bits = match.group(1).upper(), int(match.group(2))
                weak_key = (algo in ("RSA", "DSA") and bits < MIN_RSA_BITS) or (
                    algo in ("EC", "ECDSA") and bits < MIN_EC_BITS)
                if weak_key:
                    add("cert-weak-key", "high" if bits < 1024 else "medium",
                        "TLS certificate key is too short",
                        f"The certificate uses a {algo} key of {bits} bits.",
                        key=f"{algo} {bits} bits", **extra)

        sig = cert.get("cert_signatureAlgorithm")
        if sig is not None:
            text = _clean(sig["finding"])
            if re.search(r"\b(MD5|MD2|SHA-?1)\b", text, re.I):
                add("cert-weak-signature", "high" if re.search(r"MD[25]", text, re.I)
                    else "medium", "TLS certificate uses a weak signature algorithm",
                    "The certificate is signed with an outdated hash function.",
                    signature_algorithm=text, **extra)
    complete.update(cert_complete)

    checks_run = [name for name in CHECKS if complete.get(name)]
    skipped = []
    for name in CHECKS:
        if complete.get(name):
            continue
        if stopped_early:
            reason = (f"not finished: testssl.sh was stopped at the {MAX_SCAN_SECONDS} s "
                      "time limit")
        else:
            reason = "testssl.sh gave no complete result for this check"
        skipped.append({"check": name, "reason": reason})
    skipped.extend(dict(item) for item in ALWAYS_SKIPPED)
    return {"findings": findings, "checks_run": checks_run, "checks_skipped": skipped,
            "ignored_results": ignored, "scan_problem": "scanProblem" in server}


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

def _target_port_ok(value: str) -> None:
    """Only the default port may be named; TLS is always checked on 443."""
    if "://" not in value:
        value = f"https://{value}"
    netguard.check_url(value)


class TlsCheckScanner(BaseScanner):
    """Runs testssl.sh (protocols, ciphers, certificate) against the verified host."""

    slug = SLUG
    name = "TLS configuration (testssl.sh)"
    target_kinds = ("domain", "url")
    is_active = True

    def validate(self, target) -> None:
        value = (getattr(target, "value", "") or "").strip()
        if not value or any(ch.isspace() for ch in value):
            raise ScannerValidationError("Target value is empty or contains whitespace.")
        _target_port_ok(value)
        host = scan_target_host(target)
        _check_host(host)
        netguard.assert_public_host(host)

    def run(self, target, *, scan=None) -> ScanResult:
        value = getattr(target, "value", target)
        _target_port_ok(str(value))
        host = scan_target_host(target)
        _check_host(host)
        # Resolve once through netguard (scope: only the verified host).
        ip = netguard.connect_order(netguard.public_addresses(host))[0]
        user_agent = getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1")
        with tempfile.TemporaryDirectory(prefix="mw-tls-check-") as outdir:
            json_path = os.path.join(outdir, JSON_FILENAME)
            args = build_args(host=host, ip=ip, json_path=json_path, user_agent=user_agent)
            problems = command_problems(args, host=host, ip=ip)
            if problems:
                raise ScannerRunError(
                    "testssl.sh command line refused: " + "; ".join(problems)
                )
            stopped_early = False
            result = None
            try:
                result = tools.run_tool(
                    "testssl", args, target_host=host,
                    timeout=MAX_SCAN_SECONDS, max_output_bytes=MAX_STDOUT_BYTES,
                )
            except tools.ToolTimeoutError:
                stopped_early = True
            data = _read_capped(json_path)
        if data is None:
            if not stopped_early:
                raise ScannerRunError(
                    f"testssl.sh exited with code {result.returncode} and wrote no results."
                )
            items: List[Dict[str, Any]] = []
        else:
            items = load_json(data, partial=stopped_early)
        outcome = analyse(items, host=host, ip=ip, stopped_early=stopped_early)
        if outcome["scan_problem"] and not outcome["checks_run"]:
            raise ScannerRunError(f"testssl.sh could not test {host}:{PORT} (connection problem).")
        if not stopped_early and not outcome["checks_run"]:
            raise ScannerRunError(
                f"testssl.sh exited with code {result.returncode} and gave no usable results."
            )
        return ScanResult(
            findings=outcome["findings"],
            checks_run=outcome["checks_run"],
            checks_skipped=outcome["checks_skipped"],
            metadata={
                "host": host,
                "port": PORT,
                "pinned_ip": ip,
                "testssl_options": list(TEST_OPTIONS),
                "testssl_exit_code": None if result is None else result.returncode,
                "testssl_seconds": None if result is None else round(result.duration, 1),
                "stopped_at_time_limit": stopped_early,
                "time_limit_seconds": MAX_SCAN_SECONDS,
                "result_entries": len(items),
                "ignored_results": outcome["ignored_results"],
                "finding_count": len(outcome["findings"]),
            },
        )


def _read_capped(path: str) -> Optional[bytes]:
    """Up to MAX_JSON_BYTES + 1 bytes of the result file (None if missing)."""
    try:
        with open(path, "rb") as fh:
            return fh.read(MAX_JSON_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ScannerRunError("testssl.sh result file could not be read.") from exc


scanners.register(TlsCheckScanner)
