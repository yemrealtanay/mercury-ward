# Scanners

| Slug | Type | Checks run | Always skipped |
| --- | --- | --- | --- |
| `http-headers` | Passive | strict-transport-security, content-security-policy, x-content-type-options, clickjacking-protection, referrer-policy, server-version-disclosure | — |
| `email-security` | Passive | spf, dmarc, mta-sts | dkim (selector unknown); mta-sts when the domain has no MX, or when the policy host is not public / not resolvable |
| `asset-discovery` | Passive | certificate-transparency (crt.sh + Cert Spotter), dns-resolution | subdomain-bruteforce; a CT source that failed (`certificate-transparency:<source>`) |
| `tls-certificate` | Passive | certificate-expiry, hostname-match, certificate-chain, negotiated-protocol | weak-protocols-and-ciphers (needs testssl.sh, which is **active**) |
| `exposed-files` | **Active** (verified host only) | `/` (directory listing), `/.env`, `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.DS_Store`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/wp-config.php.bak`, `/config.php.bak`, `/.htpasswd`, `/server-status`, `/ftp/` | a path whose request failed or was refused (e.g. redirect to another host), answered 429/5xx, or did not fit the request/time budget; `soft-404-reference` if the random-path request failed |

Notes:

- `email-security`: SPF and DMARC via `checkdmarc` (DNS only). MTA-STS is
  checked by our own code: `_mta-sts` TXT record first, then the policy file
  through `safe_get` (DNS-pinned, no redirects as RFC 8461 requires, 64 KB cap).
  checkdmarc fetched it with its own resolver, which re-resolved the name after
  our check.
- `tls-certificate`: one handshake to the checked IP on port 443. An expired or
  not-yet-valid certificate is re-verified with dates ignored, so a date
  problem is not also reported as an untrusted chain. Covered by real-handshake
  tests in `tests/test_tls_lab.py`.
- `exposed-files` (S2-03, first active scanner): requests a small fixed list of
  paths that should never be public. The list and the reason for every entry
  live in one place, `PROBES` in `scanners/exposed_files.py`; an entry must be
  a common mistake, serious on its own, and recognisable from its first few KB.
  - Runs only after the policy gate (verified owner of the exact host, or the
    local lab) and inside the active scan scope: every request goes through
    `self.fetch` and stays on the verified host.
  - Traffic: the site root (one normal visit; follows same-host redirects to
    find http vs https), one random path as soft-404 reference, then one `GET`
    per path in order with a 0.5 s pause, **no redirects followed**. At most
    `MAX_REQUESTS` (20) HTTP requests and 120 s per scan; at most 4 KB of each
    body is read. A 429 stops the scan (remaining paths go to `checks_skipped`).
  - False alarms: a 200 counts only if the body has the file's own format
    (KEY=VALUE lines, git HEAD/config, ZIP or .DS_Store signature, SQL dump
    statements, `<?php` source, htpasswd lines, mod_status page, directory
    index) **and** differs from the answer for the random path (catch-all /
    single-page apps that answer 200 for everything).
  - **Contents are never stored**: findings carry only `path`, `status_code`,
    `size_bytes` (+ `size_source`) and a fixed `reason` such as
    "git HEAD format". No bytes, lines or values reach evidence, metadata,
    logs, errors or the audit log.
  - Severities: `.env` and database dumps critical; `.git`, `.svn`, backup
    archive, config backups, `.htpasswd` high; server-status and directory
    listing medium; `.DS_Store` low.
  - Lab run (Juice Shop only; the three lab settings live only in the one-off
    container, web and worker keep them off):

    ```powershell
    docker compose --profile lab up -d juice-shop
    docker compose run --rm -T -e ACTIVE_SCANS_ENABLED=True -e SCAN_ALLOW_PRIVATE_TARGETS=True -e LAB_TARGETS=juice-shop web python manage.py scan http://juice-shop/ --scanner exposed-files --user <lab-user>
    docker compose stop juice-shop
    ```

    Expected on Juice Shop v20.4.0: one finding, `exposed-files.directory-listing`
    on `/ftp/`; every other path answers 200 with the app page and is
    recognised as a catch-all (no false alarm); 15 requests.

Add a scanner: subclass `scanners.base.BaseScanner`, keep the analysis in a
pure function, fetch only through `netguard.safe_get`, register it in
`scanners/__init__.py`, and test it without network access.

Finding codes: every `FindingData` carries a stable `code`
(`<scanner-slug>.<short-kebab-name>`) listed in the module's `FINDING_CODES`.
Report texts (`title`, `technical`, `plain`, `why_it_matters`, `fix`,
`references`) are hand-written in `explanations/findings.yaml` and read with
`explanations.get_explanation(code)`; an unknown code returns a placeholder.
`tests/test_explanations.py` fails if a code is missing from the YAML, the YAML
has an orphan code, or a scanner can emit a code it does not list. Codes are
never renamed once released; add a new code instead.

Try it (PowerShell, stack running, `SCAN_API_REQUIRE_AUTH=False` locally):

```powershell
$b = '{"target":{"kind":"url","value":"https://app.mercuryward.co.uk"},"scanner":"http-headers"}'
$r = Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/scans/ -ContentType 'application/json' -Body $b
Start-Sleep 5; Invoke-RestMethod ("http://localhost:8000/api/scans/" + $r.id + "/") | ConvertTo-Json -Depth 6
```
- `asset-discovery`: discovered hosts are never contacted (DNS only). Both CT
  sources are queried and merged because crt.sh sometimes answers HTTP 200 with
  an empty list under load. Transient errors are retried twice; an oversized
  answer (over 25 MB) fails that source instead of being parsed partially. All
  sources failing marks the scan failed, never "0 hostnames".
