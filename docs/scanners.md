# Scanners

| Slug | Type | Checks run | Always skipped |
| --- | --- | --- | --- |
| `http-headers` | Passive | strict-transport-security, content-security-policy, x-content-type-options, clickjacking-protection, referrer-policy, server-version-disclosure | — |
| `email-security` | Passive | spf, dmarc, mta-sts | dkim (selector unknown); mta-sts when the domain has no MX, or when the policy host is not public / not resolvable |
| `asset-discovery` | Passive | certificate-transparency (crt.sh + Cert Spotter), dns-resolution | subdomain-bruteforce; a CT source that failed (`certificate-transparency:<source>`) |
| `tls-certificate` | Passive | certificate-expiry, hostname-match, certificate-chain, negotiated-protocol | weak-protocols-and-ciphers (done by the **active** `tls-check`) |
| `tls-check` | **Active** (verified host only) | protocols, cipher-categories, forward-secrecy, certificate-dates, certificate-hostname, certificate-chain, certificate-key, certificate-signature | always: tls-vulnerabilities (RoE), certificate-revocation (third parties); any check without a complete testssl.sh result (e.g. 180 s time limit reached) |
| `exposed-files` | **Active** (verified host only) | `/` (directory listing), `/.env`, `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.DS_Store`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/wp-config.php.bak`, `/config.php.bak`, `/.htpasswd`, `/server-status`, `/ftp/` | a path whose request failed or was refused (e.g. redirect to another host), answered 429/5xx, or did not fit the request/time budget; `soft-404-reference` if the random-path request failed |
| `admin-exposure` | **Active** (verified host only) | `/wp-login.php`, `/wp-admin/`, `/administrator/`, `/user/login`, `/admin/`, `/admin/login/`, `/phpmyadmin/`, `/adminer.php`, `/cpanel` | a path whose request failed or was refused, answered 429/5xx, or did not fit the request/time budget; `site-root` / `soft-404-reference` when those requests failed |
| `nuclei-checks` | **Active** (verified host only) | the 13 nuclei templates listed below (one check per template id) | a template whose request failed, that got no result (host skipped after errors, time limit) or whose result was not on the pinned address |
| `software-versions` | Passive | server-header, x-powered-by-header, html-meta-generator, html-script-and-link-names, known-vulnerabilities (local data), unsupported-versions | html checks when the page is not a 2xx HTML page; `known-vulnerabilities:<product>` when no version (or only a major version) is shown or there is no local data; `known-vulnerabilities:complete-data` while only seed data is installed |
| `privacy-trackers` | Passive (browser) | first-load-without-interaction, tracker-requests, tracker-cookies, third-party-cookies | always: consent-banner-interaction (done by `privacy-consent`), other-pages; `tracker-catalogue:complete-data` while only seed data is installed; requests-not-sent, complete-page-load, all-requests, late-requests when they apply; every check when the browser sandbox is unavailable |
| `privacy-consent` | Passive (browser, consent clicks only) | first-visit, banner-detection, reject-on-first-layer, after-reject, after-accept, session-replay-tools | always: other-pages, banner-detection:limits; `consent-catalogue:complete-data` / `tracker-catalogue:complete-data` while seed data is installed; reject-on-first-layer, after-reject, after-accept when no banner was found or a run gave no result (reason given); second-layer-choices when the settings were saved; every check when the browser sandbox is unavailable |
| `cookie-flags` | Passive (no browser) | set-cookie-headers, secure-flag (HTTPS sites), httponly-on-session-cookies, samesite-none-with-secure, samesite-attribute | always: cookies-set-by-scripts; secure-flag when the page is not reached over HTTPS |
| `privacy-data-leaks` | Passive (browser, no clicks) | personal-data-in-third-party-urls, test-values-in-third-party-urls, test-values-in-request-bodies, hashed-test-values | always: other-pages, typed-form-data, other-encodings, personal-data-in-request-bodies, referrer-header; `tracker-catalogue:complete-data` while seed data is installed; the three test-value checks when the page could not be loaded with the test values or a redirect removed them; complete-page-load / all-requests per visit when a limit was hit; every check when the browser sandbox is unavailable |
| `privacy-notice` | Passive (no browser) | privacy-policy-link, privacy-policy-reachable, cookie-information, contact-details, rights-and-regulator | always: other-pages, policy-content; privacy-policy-link / contact-details / cookie-information when the page looks built by JavaScript; privacy-policy-reachable when the link is on another site or redirects there; cookie-information and rights-and-regulator when no policy text could be read; more-policy-pages; every check when the page is not a 2xx HTML page |
| `insecure-forms` | Passive (no browser) | forms-on-page, form-targets, page-encryption | always: forms-built-by-scripts, other-pages; every check when the page is not a 2xx HTML page |
| `privacy-names` | Passive (no browser) | names-in-page-text | always: other-pages, names-in-images-and-files; a page that looks built by JavaScript, did not answer 2xx HTML or redirects to another site (`names-in-page-text:<page>`); every check when no page text could be read |

Notes:

- `email-security`: SPF and DMARC via `checkdmarc` (DNS only). MTA-STS is
  checked by our own code: `_mta-sts` TXT record first, then the policy file
  through `safe_get` (DNS-pinned, no redirects as RFC 8461 requires, 64 KB cap).
  checkdmarc fetched it with its own resolver, which re-resolved the name after
  our check.
  A hostname that is an alias (CNAME, for example `app.example.co.uk`) cannot
  have TXT records of its own, so SPF, DMARC and MTA-STS are checked on its
  organisational domain (`example.co.uk`, from the public suffix list bundled
  with `checkdmarc`, no network). Every finding then has that domain as its
  location and says so in its title and description; `metadata["notes"]`
  explains it in the technical report, including whether the organisational
  domain's DMARC policy for subdomains (`sp=`, else `p=`) is quarantine or
  reject, in which case the alias needs no SPF record (if the organisational
  domain itself has none, the note says the SPF finding is about that domain).
  A failed CNAME lookup counts as "not an alias".
  A missing SPF record is the low `spf-missing-dmarc-enforced` instead of the
  medium `spf-missing` when DMARC is enforced (`p=` quarantine or reject; for
  an alias also the policy for subdomains): spoofed mail is then already sent
  to spam or rejected, and the remaining risk is real mail landing in spam.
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

## `admin-exposure`: public admin and login pages

Finds well-known admin and login panels that show a login form to anyone.
A public login page is not a vulnerability on its own; the finding suggests
limiting who can reach it (IP allow-list, two-factor sign-in, a non-default
address). The path list lives in `PROBES` in `scanners/admin_exposure.py`
(at most 12 entries, today 9).

- **Active, like `exposed-files`**: it requests addresses a normal visitor
  would not open, so it runs only for a verified owner and inside the active
  scan scope (`self.fetch`, verified host only). The public check, which runs
  only the passive scanners of its three areas (`apps/public/scope.py`), never
  runs it.
- **GET only, nothing submitted**: no form is sent, no user name or password
  is tried. Traffic: the site root (same-host redirects only, finds http vs
  https), one random path as soft-404 reference, then one `GET` per path with
  a 0.5 s pause and no redirects followed. At most `MAX_REQUESTS` (16, counting
  the root's possible redirects) requests and 120 s per scan; at most 64 KB of each page is read. A 429 stops the scan.
- **False alarms**: a page counts only if it answers 200, has a password
  field inside a form, carries the panel's own markers (WordPress, Joomla,
  Drupal, Django admin, phpMyAdmin/Adminer, cPanel/WHM/Plesk; for `/admin/`,
  `/admin/login/` and `/administrator/` also login wording in the title) and
  differs from the answer for the random path. The comparison ignores the
  path, digits and long token-like values, so a catch-all login page with a
  fresh CSRF token per request is still recognised.
- **Contents are never stored**: findings hold only `path`, `status_code` and
  a fixed `reason`. One finding per panel kind.
- Severities: database admin tools and hosting control panels medium; every
  other panel low.
- Overlap: `nuclei-checks` has templates for the WordPress, Joomla and cPanel
  login pages; the two scanners can report the same page under their own
  codes. `admin-exposure` adds the soft-404 check and the other panels.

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

## `tls-check` (S3-02): TLS configuration with testssl.sh

**This list is sent to the mentor before any test on Iceberg (RoE).** It
names every testssl.sh option the scanner uses and every test it does not run.

Engine: testssl.sh 3.2.5 (git tag checked against its commit in the
Dockerfile, S2-02), started only through `scanners/tools.py`.

Why active: testssl.sh opens many TLS connections (one or more per protocol
and cipher group) instead of the single handshake of the passive
`tls-certificate` scanner. Policy gate as for every active scanner (verified
owner of the exact host, or the local lab) and `run()` inside
`netguard.active_scan_scope`.

Options used (the full command line; `command_problems()` checks it against
this allow-list before every run, anything else stops the scan before
testssl.sh starts):

| Option | Why |
| --- | --- |
| `-p` | protocols: SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, 1.3 offered or not (also lists ALPN/NPN) |
| `-s` | standard cipher categories (NULL, anonymous, EXPORT, LOW, 3DES/IDEA, obsolete CBC, strong) |
| `-f` | forward secrecy offered or not |
| `-S` | server defaults: certificate dates, name match, chain of trust, key size, signature algorithm (plus session ticket/resumption facts, not reported) |
| `--ip <pinned ip>` | the address `netguard.public_addresses` resolved and checked for the verified host; testssl.sh connects only there |
| `--nodns none` | testssl.sh makes no DNS lookup at all (no A/AAAA, MX, CAA or PTR) |
| `--` | ends the options, so the URI after it is never read as an option (`--proxy=…`, `--file=…`) |
| `<host>:443` (URI, last) | SNI and certificate name check use the verified hostname; port 443 only. The host must be an IP address or a plain hostname (letters, digits, inner hyphens; no leading `-`, `*`, `=`, `/`), checked in `validate()`, `run()` and `command_problems()` |
| `--connect-timeout 10`, `--openssl-timeout 10` | per-connection limits |
| `--quiet`, `--color 0`, `--warnings off`, `--disable-rating` | no banner, colour codes, interactive prompts or overall grade |
| `--user-agent <Mercuryward UA>` | identifiable in the target's logs (testssl.sh sends one `GET /` to detect the HTTP service) |
| `--jsonfile <tmp>/testssl.json` | flat JSON into a temporary directory of ours, deleted after parsing |
| `-6` | only when the verified host has IPv6 addresses only |

Not run, and why:

- **No vulnerability tests (RoE: no exploit- or DoS-like probes).** Never
  `-U`/`--vulnerable` or any single one: Heartbleed (`-H`), CCS injection
  (`-I`), Ticketbleed (`-T`), ROBOT (`--BB`), STARTTLS injection (`--SI`),
  renegotiation (`-R`), CRIME (`-C`), BREACH (`-B`), POODLE (`-O`),
  TLS_FALLBACK_SCSV (`-Z`), SWEET32 (`-W`), BEAST (`-A`), LUCKY13 (`-L`),
  Winshock (`-WS`), FREAK (`-F`), LOGJAM (`-J`), DROWN (`-D`), RC4 (`-4`).
  Weak ciphers that these tests are about are still visible through `-s`
  (e.g. 3DES for SWEET32).
- **No extra load:** no `-e`/`-E` (every cipher one by one), `-9`/`--full`,
  `-g`/`--grease`, `-c` (client simulation), `-x`, `-P`.
- **No third parties:** no `--phone-out` (no CRL, OCSP or pwnedkeys requests;
  `PHONE_OUT=false` in the tool's environment as well), no `--proxy`,
  `--add-ca`, `--mx`, `--starttls`, `--file`. testssl.sh 3.2.5 has no update
  check. Revocation is therefore reported as skipped.
- **No HTTP header checks** (`-h`): HSTS and security headers belong to the
  passive `http-headers` scanner.

Time and output limits: the whole run is killed (with its process group)
after 180 s. Results written before that are used; every check without a
complete result goes to `checks_skipped` ("not finished: ... time limit").
The JSON file is untrusted: at most 1 MB and 2000 entries are read (else the
scan fails without parsing), only results for the pinned address and port
443 count, and only a few fields of known ids are read. testssl.sh's screen
output is not used.

Findings (`tls-check.<code>`; severity):

| Code | Severity | Evidence |
| --- | --- | --- |
| `protocol-sslv2`, `protocol-sslv3` | high | protocol |
| `protocol-tls10`, `protocol-tls11` | medium | protocol |
| `no-tls12-or-13` | high | protocols still offered |
| `weak-ciphers` | high (NULL, anonymous, EXPORT) / medium (LOW, 3DES/IDEA) | cipher categories |
| `no-forward-secrecy` | medium | — |
| `cert-expired` | high | not-after date, issuer |
| `cert-expires-soon` (< 30 days) | medium | not-after date, days left, issuer |
| `cert-not-yet-valid` | medium | not-before date, issuer |
| `cert-hostname-mismatch` | high | certificate names (SAN), common name |
| `cert-self-signed` | high | issuer |
| `cert-untrusted-chain` | high | issuer, reason (e.g. chain incomplete), failed trust stores |
| `cert-weak-key` (RSA/DSA < 2048, EC < 256) | medium (high < 1024) | key type and size |
| `cert-weak-signature` (SHA-1, MD5) | medium (high for MD5) | signature algorithm |

An expired certificate is not also reported as an untrusted chain; a chain
that fails only in testssl.sh's Java store is not reported (testssl.sh's own
exemption). Obsolete CBC suites alone are not "weak-ciphers" (nearly every
site has them). With several server certificates each one is checked
(`certificate: <n>` in the evidence). The certificate checks overlap with
the passive `tls-certificate` scanner on purpose: that one runs on any
public host, this one only on verified hosts.

Tests: `tests/test_scanner_tls_check.py` parses real testssl.sh 3.2.5 output
(`tests/fixtures/testssl/`, made against local `openssl s_server` instances,
see the README there) and checks the command line, the time limit (with a
real process that is killed), the policy gate and the JSON limits.

Lab run (`tls-lab`: nginx 1.28.0 with a self-signed certificate made at
start-up; `--profile lab`, internal network, no host port):

```powershell
docker compose --profile lab up -d tls-lab
docker compose run --rm -T -e ACTIVE_SCANS_ENABLED=True -e SCAN_ALLOW_PRIVATE_TARGETS=True -e LAB_TARGETS=tls-lab web python manage.py scan tls-lab --scanner tls-check --user <lab-user>
docker compose stop tls-lab
```

Expected: one finding, `tls-check.cert-self-signed` (high); all 8 checks run,
the two fixed ones skipped; about 30 s.

## `software-versions` (S3-03): software versions and known vulnerabilities

Passive (`is_active = False`): exactly what a visitor's browser receives.

- **One** `GET` of the page the user gave through `netguard.safe_get`
  (DNS pinned, public addresses only, up to 5 redirects, at most 512 KB of
  the body). No other path, file or fingerprint request.
- Versions are taken only from what that response states openly; nothing is
  guessed:
  - `Server` and `X-Powered-By` tokens (`nginx/1.25.3`,
    `Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2`, `PHP/8.1.2-1ubuntu2.14` →
    `8.1.2` with distribution hint "Ubuntu"; only fixed labels such as
    "Ubuntu" or "Debian" reach the evidence);
  - `<meta name="generator">` starting with the product name
    (`WordPress 6.4.2`, `Drupal 10 (...)`);
  - script / stylesheet file names with an explicit version:
    `jquery-3.4.1.min.js`, `/ajax/libs/jquery/3.4.1/jquery.min.js`,
    `bootstrap@5.3.2/.../bootstrap.min.css`, `jquery.min.js?ver=3.7.1`. A
    `?ver=` value equal to the WordPress generator version is ignored
    (WordPress appends its own version to files enqueued without one).
    Plugins with similar names (`jquery-ui-…`, `jquery-migrate-…`,
    `bootstrap-datepicker…`) are not matched.
  - A product named without a version is recorded as "version unknown" in
    `metadata.detected_software` and is **not** matched against known
    vulnerabilities (`checks_skipped`). A major-only version (`Drupal 10`)
    is not matched either, but can still be in an unsupported line.
- Product list (fixed, `PRODUCTS` in `scanners/software_versions.py`):
  nginx, Apache httpd, Microsoft IIS, PHP, OpenSSL (when in the `Server`
  header), WordPress, Drupal, Joomla, jQuery, Bootstrap.
- Version comparison: `scanners/versions.py` (no new dependency). Parts are
  numbers (`1.10 > 1.9`, `1.0 == 1.0.0`), OpenSSL letters sort after the
  release (`1.1.1 < 1.1.1a < 1.1.1za`), `alpha`/`beta`/`rc` before it. Any
  other shape is refused.

**Known-vulnerability data is local.** `scanners/data/cve/cve-data.json`,
validated by `scanners/cve_data.py` (schema in its docstring; size, ids,
CVSS, version ranges and product ids checked; a broken file fails the scan
before any request is made). Nothing is fetched during a scan; the target and
the detected software are never sent to any outside service.

The file in the repository is **seed data** (`"seed_data": true`): a few
real CVEs per product, copied by hand from NVD (ranges, CVSS base score) and
the CISA KEV catalogue, plus hand-written end-of-life lines from the vendors'
announcements. It is a sample: while it is installed every scan lists
`known-vulnerabilities:complete-data` in `checks_skipped`, so a version
without a match is never presented as clean. The end-of-life dates should be
reviewed by the maintainer before release.

Findings (`software-versions.<code>`):

| Code | Severity | Evidence |
| --- | --- | --- |
| `version-disclosed` | low (one finding per scan) | list of "product version - where seen" |
| `known-vulnerable` | from the highest CVSS: ≥ 7 high, ≥ 4 medium, else low, no score medium; **never critical** | product, version, seen_in, up to 5 CVE ids (KEV first, then CVSS), cve_count, highest_cvss, in_cisa_kev, kev_cve_ids, distribution_hint, backport note, data date |
| `outdated-major` | medium, only for lines marked in `unsupported_branches` | product, version, unsupported line, since, vendor source |

A match means "this version may be affected and needs checking", not
"vulnerable": distributions and hosting providers backport fixes without
changing the version, which is why the severity is capped at high. No raw HTML
is stored. The `Server` banner overlaps on purpose with
`http-headers.server-version-disclosure`; this scanner covers more sources and
adds the version match.

### `update_cve_data` (maintainer only)

```powershell
docker compose exec -T -e NVD_API_KEY=<optional key> web python manage.py update_cve_data
docker compose exec -T web python manage.py update_cve_data --product jquery --product bootstrap
```

- Needs internet; the scanner and the worker never call it.
- Fetches the CISA KEV feed and, for each CPE in `PRODUCTS` only, NVD API 2.0
  (`virtualMatchString=<cpe>`, `resultsPerPage=2000`, paged). Only fixed CPE
  strings are sent.
- Only `https://services.nvd.nist.gov` and `https://www.cisa.gov`, no
  redirects, 60 s timeout, 64 MB per answer. Uses `requests` (not
  `safe_get`, which is the gate for scan traffic and sends no `apiKey`
  header).
- Rate limit: 6.5 s between NVD requests without a key (5 per 30 s), 0.7 s
  with `NVD_API_KEY` (50 per 30 s); 403/429 wait 30 s, up to 4 retries.
- Keeps only `vulnerable` CPE matches of that product with a version range or
  exact version our comparator understands; rejected CVEs and "every
  version" entries are skipped (counted in the output). CVSS: v3.1, v3.0,
  v4.0, v2 primary score, in that order.
- The new document is validated with the scanner's loader, written to a
  temporary file and renamed; on any error the old file stays.
  `unsupported_branches` are copied from the current file. With `--product`
  the other products keep their data (and the seed flag stays if it was set).
- Terms: NVD data is a US government work (not subject to copyright in the
  US; "This product uses data from the NVD API but is not endorsed or
  certified by the NVD"); CISA KEV is CC0 1.0. See
  `scanners/data/cve/README.md`.

Tests: `tests/test_scanner_software_versions.py` (extraction, comparator,
ranges, severity cap, KEV evidence, broken data, one GET only with DNS/HTTP
mocked and sockets blocked) and `tests/test_update_cve_data.py` (NVD/KEV
parsing, paging, API key, retries, failures keep the file; HTTP mocked).

Lab: Juice Shop v20.4.0 states no version (no `Server` version, no generator,
no versioned file names): no finding, only the seed-data note. `tls-lab`
has no HTTP on port 80 and a self-signed certificate on 443 (refused by
`safe_get`), so it is not used for this scanner.

```powershell
docker compose --profile lab up -d juice-shop
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True -e LAB_TARGETS=juice-shop web python manage.py scan http://juice-shop/ --scanner software-versions --user <lab-user>
docker compose stop juice-shop
```

## `privacy-trackers` (S4-01): trackers before any consent choice

Passive (`is_active = False`): it does what a first-time visitor's browser
does, once, without clicking anything. Context: UK GDPR + PECR; the Data
(Use and Access) Act 2025 cookie changes (in force since 5 February 2026)
allow some statistics / analytics cookies without consent under conditions.
Findings are worded "this may need consent, check with your privacy
adviser"; they are not legal advice.

**Browser layer** (`scanners/browser.py`, shared with S4-02/S4-03): one
`capture_page(url)` call returns a `PageCapture` (requests, cookies,
final_url, timing, limits hit, aborted requests).

- Playwright 1.65.2 with Chrome Headless Shell 159.0.8154.6 (Playwright
  revision 1255), downloaded at a fixed URL and checked by SHA-256 in the
  `Dockerfile`; Playwright never downloads a browser itself.
- Chromium makes **no network request of its own**: `context.route` catches
  every request (page, iframes, workers, popups) and we fetch it with
  `netguard.safe_get` (public addresses, ports 80/443, DNS pinned). Redirects
  are followed by us hop by hop; the browser only gets final answers.
  Escape guards: `--host-resolver-rules=MAP * ~NOTFOUND`, a dead proxy,
  WebRTC UDP off, WebSockets never opened. Details and reasons:
  `docs/security-model.md`.
- Only `GET` is sent; other methods (beacons, form posts) are recorded and
  aborted. Only http/https are fetched.
- Sandbox on; fresh non-persistent context; downloads off; service workers
  blocked; permissions denied; dialogs dismissed; User-Agent is
  `SCANNER_USER_AGENT`, locale en-GB, time zone Europe/London.
- Limits: 45 s, 300 requests, 10 MB for the page itself, 3 MB per other response, 30 MB total, 5 s settle
  (network idle) after `load`.
- Stored: request URL without query values (names only), method, type,
  host, outcome, fixed reason; cookie name, domain, path, lifetime, flags and
  whether a header or a script set it. **Never** bodies or cookie values.
- Lab mode (`SCAN_ALLOW_PRIVATE_TARGETS` on): only the target host is
  contacted; every other request is recorded and aborted.

**Tracker catalogue**: `scanners/data/trackers/trackers.json`, validated by
`scanners/tracker_data.py`, hand-written from vendors' own documentation
(README in that folder; DuckDuckGo Tracker Radar and Disconnect are not
used: CC BY-NC-SA). Seed data: 28 entries (Google Analytics, Tag Manager,
gtag.js, Google Ads/DoubleClick, Meta Pixel, Facebook plugins, Microsoft
Clarity, Microsoft Advertising, Hotjar, FullStory, Mouseflow, LinkedIn
Insight and plugins, TikTok Pixel, X Pixel and embeds, YouTube embeds,
Pinterest, Snap, HubSpot, Matomo, Plausible, Fathom, Mixpanel, Segment,
Cookiebot, OneTrust, CookieYes). A host rule matches the host and its
subdomains only (`google-analytics-fan.example` does not match); a cookie
rule is an exact name or a prefix with `*`. Self-hosted Matomo is recognised
by its cookies only.

Findings (`privacy-trackers.<code>`; one finding per vendor):

| Code | Severity | Evidence |
| --- | --- | --- |
| `advertising-before-consent` | high | vendor, category, hosts (≤ 5), cookie names, request count, requests not sent, vendor documentation |
| `session-replay-before-consent` | high | as above |
| `social-before-consent` | medium | as above |
| `analytics-before-consent` | low ("review"; DUAA 2025 note) | as above + note |
| `embedded-service-before-consent` | low ("review": chat widgets, embedded maps) | as above |
| `tag-manager-loaded` | info (a container is not a tracker on its own) | as above + note |
| `unknown-third-party-cookies` | low (one finding) | cookie count, domains (≤ 10) |

A request the page made counts even if the scanner did not send it (lab
mode, non-GET): the page asked for it before any consent choice. First and
third parties are told apart by registrable domain, approximately (last two
labels, three for a small list of suffixes such as `co.uk`; no public
suffix list dependency). Consent-banner tools (`other`) are listed in
`metadata.detected_trackers` without a finding. Chat widgets and embedded
maps (`embedded`) get a low "review" finding: they may be strictly necessary
once a visitor uses them, but not on the first load.

Strictly necessary cookies (Cloudflare bot protection and rate limiting such
as `__cf_bm`, `cf_clearance`; load balancers such as `__cflb`, `AWSALB`,
`ARRAffinity`; CSRF tokens such as `csrftoken`; shop carts; every login or
session name of the cookie-flags list such as `sessionid`) are never counted
in `unknown-third-party-cookies`. They are marked `necessary` in
`metadata.cookies` and counted in `metadata.necessary_cookie_count`; the
business report says how many cookies are "needed for the website to work".
Generic names (`cart`, `localization`) and login/session names count as
necessary only on the site's own domain; from a third-party domain they stay
unknown third-party cookies. List:
`scanners/data/cookies/necessary_cookies.json` (vendor documentation only,
see its README).

If Chromium cannot start with its sandbox the scan **fails** and every check
is listed in `checks_skipped` with the reason; it never runs unsandboxed. The
worker keeps that coverage on the failed scan (`ScannerRunError(...,
checks_skipped=...)`).

Tests: `tests/test_tracker_data.py` (schema, matching, false positives,
broken files), `tests/test_scanner_privacy_trackers.py` (analysis,
severities, coverage, fail-closed, worker coverage on failure; no browser),
`tests/test_browser.py` (real Chromium: SSRF refusals through the real
`safe_get` with DNS/HTTP replaced, iframes, redirects, non-GET, schemes,
WebSockets, request and time limits, no values in any output, browser closed
after errors, sandbox on, unrouted requests fail, and a lab-mode scan against
a real local server that contacts only the lab host). The browser tests need
the sandbox, so they run in the worker container and are skipped elsewhere:

```powershell
docker compose exec -T worker python manage.py test tests.test_browser
```

Lab run (`privacy-lab`: nginx 1.28.0 serving `lab/privacy-lab/site/`, a page
that sets cookies and references Google, Meta, Clarity, Hotjar, LinkedIn and
YouTube; `--profile lab`, internal network, no host port). Run it in the
**worker** service (the one with the seccomp profile):

```powershell
docker compose --profile lab up -d privacy-lab
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True worker python manage.py scan http://privacy-lab/ --scanner privacy-trackers --user <lab-user>
docker compose stop privacy-lab
```

Expected: advertising-before-consent for Meta Pixel and LinkedIn Insight Tag
(high), session-replay-before-consent for Microsoft Clarity and Hotjar
(high), social-before-consent for YouTube embeds (medium),
analytics-before-consent for Google Analytics (low, from the `_ga` cookie),
tag-manager-loaded for Google Tag Manager and gtag.js (info); every
request to a host other than `privacy-lab` recorded as not sent.

## `privacy-consent` (S4-02): does the cookie banner work?

Passive (`is_active = False`): it does what a visitor does with a cookie
banner, in three separate visits. Same context as `privacy-trackers` (UK GDPR
+ PECR, Data (Use and Access) Act 2025). The ICO expects "Reject" to be as
easy as "Accept" (same layer) and trackers that need consent not to load
after a visitor rejects. Findings say "this may", "we could not find",
"check with your privacy adviser"; they are not legal advice.

**Relation to `privacy-trackers`.** `privacy-trackers` answers "what runs on
the first visit, before any choice?". `privacy-consent` answers "do the
consent buttons do what they say?". Trackers seen on the first visit are
reported by `privacy-trackers` only; `privacy-consent` uses them only for
`trackers-without-banner` (when no banner was found). Run both for the full
picture.

Runs (`browser.capture_consent_runs`, one browser, a **fresh context per
run**: no cookie or storage carried over; S4-01 network rules unchanged):

| Run | What is clicked | Used for |
| --- | --- | --- |
| A `first_visit` | nothing | banner and first-layer buttons |
| B `after_reject` | "Reject" on the first layer; if there is none but "Settings"/"Manage", that, then "Reject all" or "Save" in the second layer **without ticking anything** (at most 2 clicks) | requests and new cookies after the decisive click |
| C `after_accept` | "Accept" | inventory only (`metadata.runs.after_accept`) |

B and C are not made (no page load) when A found no banner. All runs share
120 s; one run gets at most 40 s. After the decisive click: 1.5 s wait, then
up to 5 s for the network to go idle. Requests are tagged with the number of
clicks made before them (`phase`), so "after reject" means requests the page
made after that click; cookies after the click are the ones not present
right before it.

**Click rules** (`scanners/browser.py`; why: the only reason to click is to
answer the consent question, so nothing else may be touched):

- Only cookie consent buttons: an element matching a selector of the
  banner's consent tool in `scanners/data/consent/cmps.json`, or a visible
  `button` / `input type=button` / `role=button` inside a visible
  banner-like container (`role=dialog`/`alertdialog`, `aria-modal=true`,
  `position: fixed/sticky`) whose text contains a word from
  `banner_keywords` (cookie, consent, privacy, ...), with a label **equal**
  (after normalising case, spaces and edge punctuation) to an English label
  in `scanners/data/consent/button_texts.json`. "Reject all shoes" is not
  "Reject all"; a "Reject" product button outside the banner is never a
  candidate.
- Never: links (`a[href]` other than `#`/`javascript:`) or elements that
  contain or sit inside one, form submit/reset buttons, disabled or hidden
  elements, anything outside a banner, typing, scrolling, ticking boxes.
  Playwright's click checks that the element itself receives the click, so
  an overlay is never clicked instead.
- At most 2 clicks per run (`MAX_CLICKS`, enforced in code).
- After a click, a new top-level document is **not loaded**: the navigation
  request is recorded and aborted and the run stops (`stopped:
  navigation`, `consent-check-incomplete`). Popups are closed and never
  loaded. Non-GET requests are aborted as before.

**Limits of the heuristic.** A banner can be missed: other languages (only
the CMP selectors work regardless of language), closed shadow roots,
banners drawn on a canvas or without buttons, banners that appear only after
scrolling or after more than about 3 s, CMPs not in the seed list. That is
why the texts say "we could not find a banner" and never "there is no
banner", and why a consent tool's script seen without its banner gives
`consent-check-incomplete`, not `trackers-without-banner`. A site can also
behave differently for a headless browser. Only the given page is checked.

Local data (validated before any request; a broken file fails the scan):
`scanners/data/consent/cmps.json` (seed: OneTrust, Cookiebot, CookieYes,
Didomi, Quantcast Choice, TrustArc, Usercentrics, Complianz, Termly, Osano,
iubenda; containers, button selectors and script hosts from the vendors'
documentation and default markup; to be checked against current vendor docs
before release) and `button_texts.json` (labels per role: reject, accept,
settings, save; unique across roles). Validator: `scanners/consent_data.py`.
Selectors are limited to simple CSS.

Findings (`privacy-consent.<code>`):

| Code | Severity | When | Evidence |
| --- | --- | --- | --- |
| `trackers-without-banner` | high | advertising, session recording or social tools on the first visit and no banner found (and no consent tool's script seen) | vendors/categories/hosts, cookie names, heuristic note |
| `no-reject-first-layer` | medium | first layer has Accept but no Reject | consent tool, first-layer labels (≤ 5, ≤ 60 chars), whether reject appeared in the settings |
| `trackers-after-reject` | high | advertising, session recording or social tools requested / cookies set after the decisive reject click | clicks, vendors, hosts, cookie names after reject |
| `analytics-after-reject` | low ("review", DUAA note) | analytics after reject | clicks, vendors, note |
| `session-replay-in-use` | info | a session recording / heatmap tool in any run | vendors, runs, hosts, cookie names; "make sure your privacy notice mentions it" |
| `consent-check-incomplete` | info | banner (or consent tool) found but a run gave no result: click failed, navigation, no matching button, time limit | reasons (also in `checks_skipped`) |

Never stored: HTML, screenshots, cookie values; labels are capped at 60
characters and 5 per layer. `metadata.runs.<run>` keeps per run the banner,
clicks, stop reason, vendors/categories and cookie names.

## `cookie-flags` (S4-02): security flags of first-party cookies

Passive, **no browser** (so it also runs where the Chromium seccomp profile
is not available, e.g. the web container). One normal visit: `GET` of the
given page through `netguard.safe_get` with `max_bytes=0`, redirects
followed hop by hop by the scanner (at most 5, each hop checked by
netguard), and every `Set-Cookie` line of every hop read from
`header_items`.

- First party only: set by a response from the target's registrable domain
  (same approximation as `privacy-trackers`), with a `Domain` attribute the
  browser would accept. Third-party hops and foreign `Domain` values are
  counted in `metadata.ignored` only. Deleting cookies (`Max-Age<=0`, past
  `Expires`) are ignored; a later line replaces an earlier one.
- Attribute names and values are compared case-insensitively.
- Session-like names: `scanners/data/cookies/session_cookies.json` (exact,
  `prefix*`, `*suffix`, case-insensitive; PHPSESSID, JSESSIONID, sessionid,
  ASP.NET_SessionId, connect.sid, laravel_session, wordpress_logged_in_*,
  `*_session`, ...). A broken file fails the scan before any request.
- **Values are never stored**: the parser drops the value at once; evidence
  is the cookie name, the missing flag and the host that set it.
- `http-headers` has no cookie check, so nothing is duplicated.
- Cookies set by scripts are not seen here (`cookies-set-by-scripts` always
  in `checks_skipped`); `privacy-trackers` lists their names and flags.

| Code | Severity | When |
| --- | --- | --- |
| `missing-secure` | medium | HTTPS site, cookie without `Secure` |
| `session-cookie-without-httponly` | medium | session-like name without `HttpOnly` |
| `samesite-none-without-secure` | medium | `SameSite=None` without `Secure` |
| `missing-samesite` | low | no (or an invalid) `SameSite` |

Tests: `tests/test_scanner_privacy_consent.py` (analysis, coverage, broken
data, fail-closed; no browser), `tests/test_scanner_cookie_flags.py`
(parsing, multiple lines, case, first/third party, no values anywhere,
redirect hops; HTTP mocked), `tests/test_consent_browser.py` (real
Chromium: only banner consent buttons clicked, never links, form submits,
disabled/hidden buttons or decoys outside the banner; a dialog without
cookie words is no banner; CMP selectors without English labels; at most 2
clicks; navigation stops the run and the page is not loaded; popups never
loaded; separate contexts; shared time budget; no values; and every lab
scenario through a real local server serving `lab/privacy-lab/site`, which
contacts only the lab host). Browser tests run in the worker:

```powershell
docker compose exec -T worker python manage.py test tests.test_consent_browser tests.test_browser
```

Lab scenarios (`privacy-lab`, files in `lab/privacy-lab/site/`, no compose
change; in lab mode only `privacy-lab` is contacted, no real CMP or tracker
server):

| Page | Banner | Expected |
| --- | --- | --- |
| `/good/` | Reject + Accept on the first layer; trackers only after Accept; decoy "Reject"/"Accept all" product buttons outside the banner | no `privacy-consent` finding; Meta Pixel and Google Analytics in `after_accept` |
| `/no-reject/` | Accept + Cookie settings; settings offer only "Save choices" | `no-reject-first-layer` |
| `/ignores-reject/` | Reject + Accept; Meta Pixel, Hotjar and Google Analytics load after Reject | `trackers-after-reject`, `analytics-after-reject`, `session-replay-in-use` |
| `/no-banner/` | none; Meta Pixel on load | `trackers-without-banner` |
| `/navigates/` | Reject opens another page | `consent-check-incomplete` (the other page is never loaded) |
| `/session-cookie/` | none; nginx sets `PHPSESSID` without HttpOnly/SameSite, `lab_widget` with SameSite=None without Secure | `cookie-flags`: `session-cookie-without-httponly`, `samesite-none-without-secure`, `missing-samesite` |

```powershell
docker compose --profile lab up -d privacy-lab
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True worker python manage.py scan http://privacy-lab/ignores-reject/ --scanner privacy-consent --user <lab-user>
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True web python manage.py scan http://privacy-lab/session-cookie/ --scanner cookie-flags --user <lab-user>
docker compose stop privacy-lab
```

## `privacy-data-leaks` (S4-03): visitor data passed to other companies

Passive (`is_active = False`), browser layer of S4-01 with every network
rule unchanged (all requests fetched by us through `safe_get`, `GET` only,
lab mode contacts only the lab host). **No click, no typing, no scrolling.**
Two page loads in fresh contexts:

1. **Normal visit** (no test values): third-party request URLs are checked
   for a query value that looks like an e-mail address, or a phone number in
   a parameter named like one (`phone`, `tel`, `mobile`, ...; tracker URLs are
   full of long numbers that are not phone numbers).
2. **Canary visit**: the page is opened once more with made-up test values:
   `?email=mw-canary-<random>@example.invalid&name=MWCanary<random>&phone=07700900<nnn>`.

**Why made-up values.** The question is "does the page pass what is in its
address to other companies?". The only way to answer it without real
personal data is to put recognisable fake data in and watch where it goes.
`example.invalid` can never be a real mailbox (RFC 2606/6761), `07700
900000`–`900999` is Ofcom's drama range (never allocated), and the random
part (`secrets.token_hex(6)`, new for every scan) makes a match certain and
lets two scans never be confused.

**Why the values are never stored.** They are fake, but they are still the
thing the scanner is looking for, and a report full of them would be noise
that looks like personal data. They live only in the scanner's memory for
one scan: findings and metadata carry the label `canary`, never a value; a
final `scrub()` replaces any form of them (plain, encoded, base64, hash, or
the random part alone) with `[canary]` in findings, metadata, coverage and
errors; while the scan runs the log record factory is wrapped so no log line
(urllib3 logs request URLs at DEBUG) contains them. Tested in
`tests/test_scanner_privacy_data_leaks.py` (also through the worker into the
database) and `tests/test_privacy_leaks_browser.py` (real browser, logs).

How the canary visit is inspected (`browser.capture_page(..., inspector=)`):
every request the page makes is handed to the inspector **before** it is
sanitised or sent: full URL, method, and for non-GET requests (beacons, form
posts; never sent anyway) at most 64 KB of the body, in memory only. The
values are searched

- as they are and URL-encoded (up to three levels), in each query value, the
  path and each body field (JSON keys and form fields give the parameter
  name),
- base64 (standard and URL-safe, any byte alignment inside a longer string),
- as SHA-256 and MD5 hex (and base64) of the usual normalised forms: e-mail
  as given and lower case, name as given and lower case, phone as written,
  `+44…` and `44…`.

A third-party request that contains a test value is **withheld** (recorded
and aborted, `REASON_WITHHELD`): the test values reach the target site and
nobody else, also outside the lab.

| Code | Severity | When | Evidence |
| --- | --- | --- | --- |
| `page-url-sent-to-third-party` | high (advertising, analytics, social, session recording); medium for other or unknown hosts | a test value plain, URL-encoded or base64 in a third-party request: the full page URL is shared | vendor, category, host(s), parameter names, formats, test fields, where (url/body) |
| `hashed-data-sent-to-third-party` | high | a hash of a test value in a third-party request ("advanced matching") | as above |
| `personal-data-in-third-party-request` | medium | normal visit: an e-mail-like / phone-like value in a third-party URL | vendor, category, host, kind (email/phone), parameter names |

One finding per vendor (or host if not in the catalogue), at most 10 per
code. Third parties are told apart by registrable domain as in
`privacy-trackers`. If a redirect drops the query, the test values cannot be
followed and the three canary checks are skipped with that reason.

Limits: only the given page; nothing typed into forms; other hashes
(SHA-1, salted), encryption or values split across requests are not
recognised; the `Referer` header is not checked (browsers send only the
origin by default); a site may behave differently for a headless browser.

## `privacy-notice` (S4-03): privacy notice, cookie information, contact details

Passive, **no browser**. One `GET` of the page through `safe_get` (redirects
followed as by a visitor, 512 KB of HTML), parsed with the standard
library's `HTMLParser` (`scanners/page_html.py`; nothing is executed).

- Privacy / cookie policy links: link text contains a word from
  `scanners/data/privacy/notice.json` as whole words ("privacy", "privacy
  notice", "data protection", "cookie policy", "cookies", ...), or the link
  path contains one (`privacy`, `data-protection`, `gdpr`, `cookie`), or
  `<link rel="privacy-policy">`. `#…` and `javascript:` links do not count
  (cookie-settings buttons). A broken data file fails the scan before any
  request.
- At most **2** policy pages are fetched once each (one privacy page first,
  then one cookie page), **same host only**, redirects followed by us on the
  same host (at most 2 hops). Links to other hosts (hosted policy services,
  other subdomains) are recorded, not fetched. Content signals (whole words):
  "personal data", "your rights" and similar, "ICO" / "Information
  Commissioner", "cookies"; contact details in the policy.
- Contact details: a `mailto:` / `tel:` link, an e-mail address or UK-style
  phone number in the text, or a contact page link. Only *whether* they
  exist is kept, never the value.

| Code | Severity | When |
| --- | --- | --- |
| `privacy-policy-not-found` | medium | no privacy policy link found |
| `privacy-policy-unreachable` | medium | a privacy link exists, but the page answers 4xx/5xx or the request fails |
| `cookie-information-not-found` | low | no cookie policy link, and the policy read does not mention cookies (or there is no policy at all) |
| `contact-details-not-found` | low | no e-mail, phone or contact link on the page or in the policy read |
| `rights-or-ico-not-mentioned` | info | the policy read mentions neither people's rights nor the ICO (or one of them; the evidence lists which) |

**Limits.** Pages built by JavaScript (scripts and almost no text, an empty
framework root such as `#root`/`#__next`, or a "please enable JavaScript"
note) may have no links in their HTML: then the link, contact and cookie
checks are **skipped with that reason**, never reported as "not found". A
policy page built by JavaScript is not used for content signals. English
words only. A word check says nothing about whether a notice is complete,
correct or lawful; texts say "we could not find" and "check with your
privacy adviser".


## `privacy-names`: people's names on the website

Ported from Iceberg X Mercury Ward V1 (`detectors/names.js`, list
`data/first_names.txt`, now `scanners/data/privacy/first_names.txt`).
Passive, **no browser**, `GET` only through `safe_get`:

- The home page (redirects followed as by a visitor, 512 KB of HTML), then
  at most **4** more pages **on the same host** taken from its links whose
  text or path suggests people (team, people, staff, about, who we are,
  contact, testimonials, reviews, leadership, directors). Each is fetched
  once, redirects followed by us on the same host (at most 2 hops), 0.5 s
  apart. So at most 5 pages per scan; V1's sitemap crawl (up to 500 URLs)
  is not ported.
- Visible text only (`page_html`, no scripts/styles/templates). A name is
  two capitalised words separated by spaces: the first a known first name,
  the second not an address, company or common word (`NOT_SURNAME`: Road,
  Ltd, Services, Your, Policy, ...). Possessive `'s` is dropped; in "Rachel
  Riley Neil King" a surname never starts another name.
- **Names are never stored, logged or reported.** Findings and metadata
  carry only counts and the page as host and path; a path segment that
  contains a first name (`/team/sarah-jones`) is shown as `…`.

| Code | Severity | When |
| --- | --- | --- |
| `names-on-pages` | info | at least one name on a page read; evidence: number of different names and, per page, its count |

Always `info`: a name on a website is usually intended (team page,
signature, review), and the word list can be wrong both ways. Pages built
by JavaScript are skipped with that reason, never reported as "no names".
English text only; the first-name list is seed data.

## `insecure-forms` (S4-03): forms that send data without encryption

Passive, **no browser**, one `GET` of the page (no other page; no form is
filled in or submitted). Each `<form>`'s action is resolved against the page
(`<base href>` honoured).

| Code | When |
| --- | --- |
| `form-sends-over-http` | the action is `http://` while the page is HTTPS, or the action is written as an absolute `http://` URL (it would stay unencrypted after the page moves to HTTPS) |
| `form-page-over-http` | the page with the form is itself served over `http://` |

Severity per form from the field **types**: `password`, `email`, `tel` or a
name field (`autocomplete` name/given-name/family-name, or a `name`/`id`
such as `first_name`, `surname`, `fullName`) → high; others → medium.
Hidden fields are not counted; forms with no visitor field and
`method="dialog"` are ignored. Evidence: form number, action as host + path
(no query), method, field types (`text (name)` for a name field); never
field names or values. Forms added by scripts are not seen
(`forms-built-by-scripts`, always skipped).

**Browser-free scanners and Railway.** `cookie-flags`, `privacy-notice` and
`insecure-forms` need no Chromium and no custom seccomp profile, so they run
in any container, including the web container and a Railway service without
the profile (see the open point in `docs/security-model.md`). Until the
browser scanners are confirmed on Railway, these still give a privacy check
there; they also cost far less time and memory (one to three `GET`s instead
of a browser).

Tests: `tests/test_scanner_privacy_data_leaks.py` (matching in every form,
false positives with near-identical values, inspectors, analysis,
withholding, no test value in any output, log or stored scan; no browser),
`tests/test_scanner_privacy_notice.py`, `tests/test_scanner_insecure_forms.py`
(HTTP mocked), `tests/test_privacy_leaks_browser.py` (real Chromium:
inspector sees URLs and beacon bodies, withheld requests are never fetched,
the lab's JavaScript SHA-256 matches Python's; every lab scenario through a
real local server). Browser tests run in the worker; the rest also in web:

```powershell
docker compose exec -T worker python manage.py test tests.test_privacy_leaks_browser
```

Lab scenarios (S4-03, files in `lab/privacy-lab/site/`, no compose change;
in lab mode only `privacy-lab` is contacted, so the test values never reach
a real server):

| Page | Content | Expected |
| --- | --- | --- |
| `/leaky/` | a Meta-style pixel sends `location.href` as `dl`; a TikTok-style beacon POSTs the SHA-256 of the e-mail address in the page URL | `privacy-data-leaks`: `page-url-sent-to-third-party` (high), `hashed-data-sent-to-third-party` (high) |
| `/has-policy/` | privacy notice and cookie policy links (same site), contact link and e-mail; the notice mentions personal data, rights, the ICO, cookies | no `privacy-notice` finding |
| `/no-policy/` | no policy link, no contact details | `privacy-policy-not-found`, `cookie-information-not-found`, `contact-details-not-found` |
| `/broken-policy/` | privacy link to a page that does not exist (404); phone and e-mail shown | `privacy-policy-unreachable` |
| `/http-form/` | login form (email + password) with action `http://privacy-lab/...`, and a newsletter form; the lab is served over plain http | `insecure-forms`: `form-sends-over-http` (high), `form-page-over-http` (high, medium) |

The lab has no HTTPS, so "https page with an http action" is covered by the
unit tests (`tests/test_scanner_insecure_forms.py`); in the lab the hard-coded
`http://` action gives the same code.

```powershell
docker compose --profile lab up -d privacy-lab
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True worker python manage.py scan http://privacy-lab/leaky/ --scanner privacy-data-leaks --user <lab-user>
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True web python manage.py scan http://privacy-lab/no-policy/ --scanner privacy-notice --user <lab-user>
docker compose run --rm -T -e SCAN_ALLOW_PRIVATE_TARGETS=True web python manage.py scan http://privacy-lab/http-form/ --scanner insecure-forms --user <lab-user>
docker compose stop privacy-lab
```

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
