# Scanners

| Slug | Type | Checks run | Always skipped |
| --- | --- | --- | --- |
| `http-headers` | Passive | strict-transport-security, content-security-policy, x-content-type-options, clickjacking-protection, referrer-policy, server-version-disclosure | — |
| `email-security` | Passive | spf, dmarc, mta-sts | dkim (selector unknown); mta-sts when the domain has no MX, or when the policy host is not public / not resolvable |
| `asset-discovery` | Passive | certificate-transparency (crt.sh + Cert Spotter), dns-resolution | subdomain-bruteforce; a CT source that failed (`certificate-transparency:<source>`) |
| `tls-certificate` | Passive | certificate-expiry, hostname-match, certificate-chain, negotiated-protocol | weak-protocols-and-ciphers (needs testssl.sh, which is **active**) |
| `exposed-files` | **Active** (verified host only) | `/` (directory listing), `/.env`, `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.DS_Store`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/wp-config.php.bak`, `/config.php.bak`, `/.htpasswd`, `/server-status`, `/ftp/` | a path whose request failed or was refused (e.g. redirect to another host), answered 429/5xx, or did not fit the request/time budget; `soft-404-reference` if the random-path request failed |
| `nuclei-checks` | **Active** (verified host only) | the 13 nuclei templates listed below (one check per template id) | a template whose request failed, that got no result (host skipped after errors, time limit) or whose result was not on the pinned address |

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

## `nuclei-checks` (S2-05): selected nuclei templates

**This list is sent to the mentor before any test on Iceberg (RoE).** Nothing
else is run: no other template, no template update, no workflow.

Source: [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
tag `v10.5.2`, commit `5442582a875f96887bfe403c6de562de460897e7`
(2026-11-12), MIT licence. Files copied unmodified (signature line kept) to
`scanners/nuclei_templates/`; SHA-256 of each file in
`scanners/nuclei_templates/README.md` and `TEMPLATES` in
`scanners/nuclei_checks.py`. Engine: nuclei 3.11.1 (Docker image, S2-02).

| # | Template id (finding code `nuclei-checks.<id>`) | Category | Severity | Requests (all `GET`) | Detects |
| --- | --- | --- | --- | --- | --- |
| 1 | `owasp-juice-shop-detect` | Technology | info | `/` | OWASP Juice Shop page title |
| 2 | `apache-detect` | Technology | info | `/` | `Server: Apache` header |
| 3 | `nginx-version` | Technology | info | `/` | `Server: nginx/<version>` header |
| 4 | `wordpress-login` | Panel | info | `/wp-login.php` | WordPress login form |
| 5 | `joomla-panel` | Panel | info | `/administrator/` | Joomla administrator login |
| 6 | `cpanel-login-detect` | Panel | info | `/` | cPanel login page |
| 7 | `grafana-detect` | Panel | info | `/login`, `/graph/login` (stops at first match) | Grafana login page |
| 8 | `jenkins-login` | Panel | info | `/login` | Jenkins login page |
| 9 | `wp-install` | Misconfiguration | critical | `/wp-admin/install.php?step=1` | WordPress installer still open |
| 10 | `django-debug-config-enabled` | Misconfiguration | medium | `/NON_EXISTING_PATH/` | Django debug 404 page |
| 11 | `laravel-debug-enabled` | Misconfiguration | medium | `/_ignition/health-check` | Laravel Ignition debug handler (read-only health check) |
| 12 | `laravel-debugbar-exposure` | Exposure | medium | `/_debugbar/open` | Laravel Debugbar data endpoint |
| 13 | `prometheus-metrics` | Exposure | medium | `/metrics`, `/api/metrics` (stops at first match) | Public Prometheus metrics |

At most 15 requests per scan (13 templates, two of them with a second path).
Severities are the templates' own.

Selection rules, enforced by `template_problems()` before every run and by
`tests/test_scanner_nuclei.py` on every file:

- HTTP only, methods `GET`/`HEAD` only, paths `{{BaseURL}}/<plain path>` (no
  `%`-encoding, `;`, `..`, other variables or hosts).
- No `raw` requests, `payloads`, `body`, custom `headers`, `fuzzing`, `attack`,
  `redirects`/`host-redirects`, no other protocols (`code`, `javascript`,
  `network`, `dns`, `headless`, `flow`), no interactsh/OAST; signed file.
- No tag from `FORBIDDEN_TAGS`: intrusive, dos, fuzz(ing), dast, bruteforce,
  default-login, sqli, xss, rce, lfi, rfi, ssrf, ssti, xxe, injection,
  traversal, (open-)redirect, oast, takeover, auth-bypass, upload,
  deserialization, crlf, cve, kev.
- Rejected on review although GET-only: `springboot-env` /
  `springboot-actuator` (`;`/`%72` path tricks to get past access rules),
  `tech-detect`, `wordpress-detect`, `robots-txt`, `security-txt`,
  `elmah-log-file` (follow redirects, also to other hosts), `phpinfo-files`,
  `phpmyadmin-panel`, `swagger-api` (path lists via `payloads`),
  `adminer-panel` (custom headers), `waf-detect` (sends an XSS-like payload).

How it runs (`scanners/nuclei_checks.py`, through `scanners/tools.py`):

- Policy gate as for every active scanner (verified owner of the exact host,
  or the local lab), and `run()` inside `netguard.active_scan_scope`.
- **No second DNS lookup.** The host is resolved once by
  `netguard.public_addresses` (public addresses only, verified host only) and
  nuclei is given that IP as its target: `-u https://<ip>` with
  `-H "Host: <host>"` and `-sni <host>`. With an IP target nuclei has no name
  to resolve; redirects are off (`-dr`), OAST is off (`-ni`), template paths
  are fixed (above), and outside the lab `-lna` blocks private/local
  addresses inside nuclei. Any result line whose address, host, port, scheme
  or path is not the expected one is ignored (`metadata.ignored_results`).
  Chosen over a resolver/hosts-file trick because nuclei falls back to the
  system resolver (tried: a dead `-r` resolver still resolved names), and
  over a local proxy because it adds a component without adding safety.
  Right before nuclei starts `tools.run_tool` checks the host again; if it
  now resolves to a non-public address (rebinding) nuclei is not started.
  Domain targets without a scheme: one normal `GET https://<host>/` through
  `safe_get` picks https, otherwise http.
- RoE limits: `-rl 5 -rld 1s` (at most 5 requests per second), `-c 2 -bs 1
  -pc 1` (at most 2 requests in flight), `-retries 0`, `-timeout 10`,
  `-mhe 5`, `-mt 180s` for the whole run; the process is killed at 210 s.
- Only the repo templates: every file passed with `-t`, `-dut` (signed only),
  `-duc` (no update check), template download from GitHub/GitLab/S3/Azure and
  cloud upload disabled by environment, no `PDCP_API_KEY` (minimal tool
  environment). nuclei 3.11.1 has no other telemetry switch; it sends nothing
  else on its own.
- **No content is taken.** `-or -ot`: no request/response pairs or template
  copy in the output. Only `template-id`, `matched-at`, `url`, `host`, `ip`,
  `port`, `scheme`, `matcher-status`, `matcher-name`, `error` are read from a
  line. Evidence is exactly `template_id`, `path` (one of the template's own
  paths), `status_code` (the status the template's matchers require; `null`
  for `wordpress-login`, `joomla-panel`, `grafana-detect`, which do not check
  it) and `match_type` (matcher types from the template file). nuclei error
  texts are mapped to fixed reasons (Go errors can quote response bytes).
- Coverage: `-ms` gives one line per template, matched or not. A template
  without a clean line goes to `checks_skipped` with the reason.

Lab run (Juice Shop only, same one-off settings as above):

```powershell
docker compose --profile lab up -d juice-shop
docker compose run --rm -T -e ACTIVE_SCANS_ENABLED=True -e SCAN_ALLOW_PRIVATE_TARGETS=True -e LAB_TARGETS=juice-shop web python manage.py scan http://juice-shop/ --scanner nuclei-checks --user <lab-user>
docker compose stop juice-shop
```

Expected on Juice Shop v20.4.0: `nuclei-checks.owasp-juice-shop-detect`
(info) and `nuclei-checks.prometheus-metrics` (medium, `/metrics`); the
other 11 templates run without a match.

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
