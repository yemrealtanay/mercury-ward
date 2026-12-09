# Security model

Mercury Ward detects and explains; it never attacks. This note is the reference
for what a scanner may do and how the code enforces it.

## Passive vs active

A **passive** check only does what any visitor or mail server does, with no
proof of ownership:

- DNS lookups (A/AAAA, MX, TXT, CAA, CT log search via public APIs),
- **one** TLS handshake on port 443,
- **one** `GET` of the URL the user gave (plus up to 5 redirects), headers only,
- loading that **one** page in a browser as a first-time visitor would
  (privacy-trackers): the page and the resources it asks for itself, `GET`
  only, no extra paths, no clicks;
- answering its cookie banner as a visitor would (privacy-consent): the same
  page loaded up to three times in fresh browser contexts, clicking **only
  cookie consent buttons** (reject, settings then reject/save, accept), at
  most two clicks per load, never a link, a form or a new page;
- loading that page once more with made-up test values in its address
  (privacy-data-leaks), no clicks, to see whether the page passes them on;
- reading the page's HTML without a browser (privacy-notice,
  insecure-forms), plus at most two policy pages it links to on the same
  host (privacy-notice), each fetched once.

Everything else is **active** and needs verified ownership of the exact host
**and** `ACTIVE_SCANS_ENABLED=true`: requesting extra paths (`/.env`, `/.git/`),
template scanners (nuclei), multi-connection TLS enumeration (testssl.sh),
crawling. A scanner declares this with `BaseScanner.is_active`.

## Enforcement

| Rule | Where |
| --- | --- |
| Active scanners need verification + flag | `apps/scans/policy.py`, called by the API **and** the worker |
| Ownership per user + exact hostname, TXT re-checked right before each active scan | `apps/scans/verification.py`, `DomainVerification` |
| Every outbound HTTP request goes through one function | `scanners.netguard.safe_get` |
| Host resolved once, every address must be public, connection made to that IP (no DNS rebinding) | `netguard.public_addresses`, `netguard._open` |
| Redirects followed manually, each hop re-checked | `netguard.safe_get` |
| Active scanners reach only the verified target host: every request, every redirect hop and every raw-socket address lookup (subdomains are other hosts); http↔https and path changes on that host are allowed | `netguard.active_scan_scope(host)`, `BaseScanner`, `safe_get`, `public_addresses`, `connect_order` |
| Only ports 80/443 | `netguard.check_url` |
| Body capped (`max_bytes`, header checks read none; the socket is never asked for more than `max_bytes + 1`), wall-clock deadline | `netguard.safe_get` |
| Celery soft/hard time limit per scan | `CELERY_TASK_SOFT_TIME_LIMIT`, `CELERY_TASK_TIME_LIMIT` |
| Scan API requires login, operator from session | `apps/scans/api.py`, `SCAN_API_REQUIRE_AUTH` |
| CSRF-exempt `POST /api/scans/` accepts only `Content-Type: application/json` (else 415, audited), so HTML forms cannot submit it | `apps/scans/api.py` |
| Every request, start, result and rejection logged | `AuditLog` (read-only in admin) |
| Staff never see report content of any user (logged-in or public check): the admin has no finding or discovered-asset pages, and "Findings most often marked as not applicable" shows only a count per finding code (no user, host, note or single mark); scans show only who, host, scanner, status, times and the number of findings (never metadata, coverage, error text or reports); targets, scans, audit log and domain verifications are read-only, without bulk actions | `apps/scans/admin.py`, `tests/test_scans_admin.py` |
| Results state what was and was not checked | `ScanResult.checks_run` / `checks_skipped` → `Scan.coverage` |
| Secrets and personal data redacted before storage, in audit entries and in logs | `scanners/redact.py`, `run_scan`, `AuditLog.save`, `install_log_redaction` |

**Active scans stay on the verified host (S2-01).** The policy gate checks
only the target's exact hostname, so an active scanner must not reach any
other host, whether it asks for it directly or is redirected there.

- `BaseScanner` wraps the `run()` of every `is_active` scanner in
  `netguard.active_scan_scope(host)`, where `host` is the target's hostname
  normalised by the same rule as the policy gate (`scan_target_host(target)`
  → `policy.target_hostname`). A target without a hostname (IP, repository)
  gives an empty scope that refuses all network access.
- Inside the scope `safe_get` checks the **first request** and every redirect
  hop: any host other than the verified one (subdomains and parent domains
  included) raises `ScannerRunError` before DNS is queried or a connection is
  made. http↔https and path changes on the verified host are allowed.
- Raw sockets: `public_addresses(host)` raises the same way for another host,
  and `connect_order(addresses)` accepts only addresses that
  `public_addresses` returned for the verified host inside this scope.
- `safe_get` also behaves as `same_host_only=True` inside the scope and raises
  if a caller passes `same_host_only=False`. Outside a scope,
  `safe_get(..., same_host_only=True)` can be used on its own to refuse
  cross-host redirects.
- The rule sits in `netguard` itself, so it covers an active scanner that
  calls `safe_get` directly instead of the `BaseScanner.fetch(...)` helper,
  and every entry point (worker, CLI, shell). The scope closes when `run()`
  returns or raises.

Passive scanners are unaffected (other public hosts and cross-host redirects
allowed). Internal addresses stay blocked on every hop in both modes.

Libraries that make their own network calls must have their target checked
with `public_addresses` first, and must be skipped (with a reason in
`checks_skipped`) when that check cannot be completed.

## Ownership verification (B4) — Done

S1-02 (model), S1-03 (DNS TXT check), S1-04 (re-check before active scans).

**Scope.** One `DomainVerification(user, hostname, token, method="dns_txt",
verified_at, last_checked_at, created_at)` row per user and hostname
(unique `(user, hostname)`). It covers that **exact** hostname for that
**user** only: a verified `example.com` does not cover `shop.example.com`, a
verified `shop.example.com` does not cover `example.com`, and Alice's
verification never lets Bob scan. Hostnames are normalized before every
lookup and on save: lower-cased, trailing dot and port dropped, the host taken
from a URL (`https://EXAMPLE.com.:443/` → `example.com`). IP and repository
targets cannot be verified, so active scanners refuse them.

**Proof.** The user publishes one TXT record:

```
_mercuryward.<hostname>.  TXT  "mw-verify=<token>"
```

The token is `secrets.token_urlsafe(24)`. The lookup uses dnspython with a 5 s
budget; a TXT record split into several strings is joined first, and the value
must equal `mw-verify=<token>` exactly (no prefix/suffix, no partial match). A
record at the apex or at a parent name does not count.

**Interface** (`apps/scans/verification.py`):

| Call | Effect |
| --- | --- |
| `request_verification(user, hostname)` | Get or create the row with a fresh token; audit `domain_verification_requested`. |
| `verify(user, hostname) -> VerificationResult(ok, reason, hostname)` | Check the user's own row only. |
| `check(row)` | Same check for a known row (used by the policy gate). Marks the row verified only if its token is unchanged since it was read, so a check racing a rotation cannot verify the new token. |
| `rotate_token(user, hostname)` | Lost or leaked token: new token, `verified_at`/`last_checked_at` cleared, audit `domain_token_rotated` (no token). Other users' rows untouched. CLI: `verify_domain <host> --user <u> --new-token`. |
| `txt_record_name(hostname)`, `txt_record_value(token)` | Strings to show the user. |

| `reason` | Row | Audit event |
| --- | --- | --- |
| `ok` | `verified_at` set (kept if already set), `last_checked_at` updated | `domain_verified` (only on the change to verified) |
| `record_missing` (NXDOMAIN / no answer) | `verified_at` cleared, `last_checked_at` updated | `domain_verification_revoked` if it was verified, else `domain_verification_failed` |
| `token_mismatch` | as above | as above |
| `dns_error` (timeout, no nameservers, ...) | unchanged | `domain_verification_failed` |
| `not_requested` (no row for this user) | none | none |
| `not_public` (hostname resolves to an internal/private address, or not at all; checked with `netguard.public_addresses` before the TXT lookup) | unchanged | `domain_verification_failed` |

**Policy gate.** `assert_scan_allowed(scanner, target, user, *, recheck_dns=False)`.
For an active scanner it requires `ACTIVE_SCANS_ENABLED`, a logged-in user and
a verified row for that user and the target's exact hostname. The API and the
worker call it with `recheck_dns=True`: the TXT record is looked up again just
before queueing and again right before the scanner runs. Record missing or
token changed → the verification is revoked and the scan refused; DNS error →
the verification stays but the scan does not start. Every refusal is written
to the audit log as `scan_rejected` (the worker also marks the scan failed).
The worker runs the gate for `Scan.user` (set by the API from the session);
`requested_by` is only a display name for the audit trail and is never used to
find an account. A scan without a user (old rows, local dev) cannot run an
active scanner.

**Scan ownership (S1-10).** `GET /api/scans/<id>/` answers only the scan's
owner and staff; anyone else gets the same 404 as for a missing scan, so scan
IDs cannot be probed. Every rejected `POST /api/scans/` (401, malformed JSON,
unknown scanner, unsupported kind, validation, policy) is audit-logged as
`scan_rejected`; the request body itself is not stored.

**Queue safety.** `enqueue_scan` sends the task with `transaction.on_commit`,
so a worker never sees a scan row that is not committed (or is rolled back).
`run_scan` claims the scan with a single conditional UPDATE `queued -> running`;
a duplicate delivery finds it no longer queued and does nothing, so findings
are never written twice.

**Target spelling.** The API normalises targets before storing them (lower
case, trailing dot and whitespace removed, default port / bare `/` / fragment
dropped). A URL that names only an HTTPS host (`https://Example.com/`) is
stored as the domain target `example.com` when the scanner supports domains.

**Secrecy.** The token is never written to logs, audit entries, error messages,
`VerificationResult` or API responses, and is hidden in the admin. The only
place it is shown is the out-of-band instruction to the user (CLI / UI).

## Secret and personal-data redaction (S2-04) — Done

Scanners may see secrets and personal data (a leaked `.env`, a banner with an
e-mail address, an exception that quotes a connection URL). None of it may be
stored, shown or logged. `scanners/redact.py` is the one module that does
this: every match is replaced with `[REDACTED:<kind>]`, and the original value
is not kept anywhere (no hash, no prefix, no length).

| Kind | What is matched |
| --- | --- |
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` blocks (RSA, EC, OpenSSH, PGP, encrypted), also when cut off before the END line |
| `password` | the password in a connection URL: `postgres://user:<pw>@host` (user and host are kept) |
| `aws-key`, `github-token`, `slack-token`, `stripe-key`, `google-key` | provider key formats (`AKIA…`, `ghp_…`/`github_pat_…`, `xox?-…` and Slack webhook URLs, `sk_/rk_ live/test`, `whsec_…`, `AIza…`, `ya29.…`, `GOCSPX-…`) |
| `jwt` | JSON Web Tokens |
| `secret` | `Authorization` / `Bearer` values; `password=`, `DB_PASSWORD:`, `api_key=`, `client_secret`, `access_token`… pairs in text, JSON and query strings; any string under such a dict key |
| `card-number` | 13–19 digit card-like numbers (plain or grouped) that pass the Luhn check |
| `uk-ni-number` | UK National Insurance numbers (official prefix rules) |
| `email` | e-mail addresses (including a DMARC `rua=mailto:` address) |
| `phone` | UK national (`07…`, `020 …`, `(0161) …`) and international (`+44 …`, `+1 (415) …`) numbers |

**One mandatory point.** The worker (`apps/scans/tasks.py:run_scan`) passes
the scanner's result through `redact_scan_result()` between `scanner.run()`
and the database write. That covers each finding's title, description,
location and evidence (nested dicts and lists, keys included), the metadata,
the coverage section (`checks_run`, `checks_skipped`) and discovered assets.
Severity and finding code are fixed values and stay as they are. Scanners do
not redact anything themselves and cannot skip this step: they only return a
`ScanResult`, and the CLI runs scans through the same `run_scan`. Because the
API and CLI read what was stored, their output is redacted too. In addition:

- `Scan.error` is redacted before it is truncated (a cut-off secret is still
  recognised), and so is the task result returned to Celery;
- `AuditLog.save()` redacts `detail` and `checks` on every write, whoever
  creates the entry;
- logs: `ScansConfig.ready()` calls `install_log_redaction()`, which redacts
  every log record of the process when it is created (message, arguments,
  exception traceback, stack) and adds `RedactingFilter` to the configured
  handlers. This covers Celery's own handlers in the worker (the broker URL's
  password is already redacted in the worker's startup log).

**False positives.** Nothing is redacted only for looking random. Finding
codes, SHA-1/SHA-256 digests, UUIDs, version strings, certificate fingerprints
and serials, IPv4/IPv6 addresses, ISO dates, Unix timestamps, ports, CSP
nonces and hashes, SPF/DMARC/MTA-STS records and the exposed-files reason
texts pass unchanged (`tests/test_redact.py`), and the outputs of the existing
scanners are unchanged, except for e-mail addresses, which are redacted by
design. A new pattern needs a test for what it must catch and for the normal
values it must not touch.

## The scanned site's JavaScript runs on our server (S4-01)

The privacy scanners load the target page in a real browser
(`scanners/browser.py`, Playwright + Chrome Headless Shell). That means code
written by whoever controls the scanned site, and by every third party it
includes, runs inside our worker. It is treated as hostile.

| Risk | Measure |
| --- | --- |
| SSRF: the page asks for `http://10.0.0.1/`, `http://169.254.169.254/`, `http://localhost:6379/`, another port, an iframe of an internal app | **Chromium has no network of its own.** Every request of the page, every iframe, worker and popup is caught with `context.route("**/*")` and fetched by us through `netguard.safe_get` (public addresses only, ports 80/443, size cap, deadline), then handed back with `route.fulfill`. Refused requests are aborted and recorded with a fixed reason. |
| DNS rebinding (public answer to our check, internal answer to the browser) | Not possible: Chromium never resolves a name, so there is no second lookup. `safe_get` resolves once and connects to that IP. |
| A request escaping the route (redirect, prefetch, unknown browser feature) | Redirects are never handed to the browser: a 3xx given to `route.fulfill` makes Chromium send the next hop itself, outside the route (tested). We follow them ourselves, each hop checked and recorded. Defence in depth: `--host-resolver-rules=MAP * ~NOTFOUND` (no name or IP literal resolves) and a proxy on a closed local port (no direct connection); WebRTC may not use UDP outside the proxy; DNS prefetch and DNS-over-HTTPS off. `tests/test_browser.py` checks that an unrouted request fails. |
| Data leaving the server | Only `GET` is sent. `POST` beacons, form posts and other methods are recorded and aborted. WebSockets are caught with `route_web_socket` and never opened. No cookies or `Referer` are sent by `safe_get`. |
| Local files and other schemes | Only http/https are fetched; `file:`, `ftp:` and the rest are refused, and the start URL must pass the same checks before the browser starts. `data:` / `blob:` stay inside the browser. |
| Browser exploit | Chromium's sandbox stays **on** (`chromium_sandbox=True`). Docker's default seccomp profile blocks the user namespaces it needs, so the **worker** runs with `docker/chromium-seccomp.json`: Docker's default profile (moby/profiles `seccomp/v0.3.0`) plus `clone`/`unshare`/`setns`. If the sandbox cannot start, the scan fails with the reason in `checks_skipped`; it never runs with `--no-sandbox`. The browser runs as the unprivileged `appuser`, in a fresh non-persistent context per scan, closed in every case (errors and time-outs included). |
| Resource exhaustion | 45 s per page, 300 requests, 10 MB for the page itself and 3 MB for every other response, 30 MB in total, 6 fetches at a time, 5 s settle wait; a hard stop kills the browser after that. Celery's time limits still apply. |
| Downloads, permissions, dialogs | Downloads off, service workers blocked, no permission granted (location, camera, microphone, notifications denied), dialogs dismissed. |
| Storing what the page contained | No response body is stored. A request is kept as URL **without query values** (parameter names only; no fragment, no user info), method, type, host, outcome. A cookie is kept as name, domain, path, lifetime and flags; its value is never copied into our data. Findings carry vendor, category, up to 5 hosts, cookie names and counts; no URL or HTML. The worker's redaction still runs on everything. |
| Lab scans reaching real trackers (the worker has internet access) | With `SCAN_ALLOW_PRIVATE_TARGETS` on (local lab only) the scanner passes `allowed_hosts={<lab host>}`: every request to another host, redirect hops included, is recorded and aborted. Tested with a real local server. |

**Consent clicks (S4-02).** The browser clicks for the first time. A click
lets the page's own JavaScript run code it would not run on a plain load, so
the clicks are limited to what answers the consent question, and every S4-01
rule above still applies to whatever the click triggers (all requests routed
and fetched by `safe_get`, `GET` only, lab mode).

| Risk | Measure |
| --- | --- |
| Clicking something with side effects (a purchase, a form, a login, "delete") | Only elements that are consent buttons: a selector of a known consent tool's banner, or a `button`/`role=button` with an exact English consent label inside a visible dialog/fixed/sticky container that mentions cookies or consent. Links, elements inside or around links, form submit/reset buttons, disabled and hidden elements are never candidates; Playwright's hit-target check means an overlay is never clicked instead. No typing, no ticking boxes, no scrolling. |
| Endless interaction | At most 2 clicks per run (`MAX_CLICKS`, enforced in code), 3 runs, 120 s for all runs together, a hard stop after that. |
| The click leads somewhere else (another page, another site, a download) | After the first click a top-level navigation is recorded and **aborted**, never fetched, and the run stops (`consent-check-incomplete`). Popups are closed and their documents never loaded (in every capture). Downloads stay off; non-GET requests stay aborted. |
| State leaking between runs | Each run is a new non-persistent browser context: no cookies, storage or cache from the previous run (tested). |
| Evidence containing page content | Only fixed role names, button labels (≤ 60 characters, ≤ 5 per layer), the consent tool's name, vendors and cookie **names**. No HTML, no screenshots, no cookie values; the worker's redaction still runs. |

The consent data files (`scanners/data/consent/`) are untrusted input:
selectors are restricted to simple CSS (no script can be injected through
them), labels must be normalised and unique, sizes are capped; a broken file
fails the scan before any request.

`cookie-flags` (S4-02) uses no browser: one `GET` per redirect hop through
`safe_get` with `max_bytes=0`; cookie values are discarded by the parser.

**Canary values (S4-03, privacy-data-leaks).** To see whether a page hands
what is in its address to other companies, the scanner opens it once more
with made-up test values (`?email=mw-canary-<random>@example.invalid&name=
MWCanary<random>&phone=07700900<nnn>`). No click, no typing; every S4-01
rule above applies.

| Risk | Measure |
| --- | --- |
| Using real personal data | None is used: `example.invalid` can never be a mailbox (RFC 2606/6761), 07700 900000–900999 is Ofcom's drama range, the random part is new per scan (`secrets`). |
| Sending the test values to real trackers | The inspector sees each request **before** it is sent; a third-party request that contains a test value in any form is **withheld** (recorded and aborted, never fetched), outside the lab too. Only the target site receives the test values. Non-GET bodies were never sent anyway. In lab mode no other host is contacted at all. |
| Query values and bodies are now visible to code | Only to the inspector callback, in memory, for that one request: `browser.py` keeps nothing it hands over (the capture still stores sanitised URLs only), and the inspector keeps only host, vendor, parameter **name**, format and test field. Bodies are capped at 64 KB. An exception in the inspector is logged by type only. |
| Test values in reports, metadata or logs | Findings and metadata say `canary`, never a value. `scrub()` removes every form (plain, encoded, base64, hash, the random part alone) from findings, metadata, coverage and errors before `run()` returns. While the scan runs, the log record factory is wrapped so no record contains them (urllib3 logs request URLs at DEBUG, and URL-encoded e-mails are not caught by `redact.py`). The worker's redaction still runs afterwards. Tested through the worker into the database and with a DEBUG log capture. |
| Personal data on the normal visit | Only the kind (email/phone), parameter name and host of a match are kept; the value never leaves the inspector. |

**Browser-free page reads (S4-03).** `privacy-notice` and `insecure-forms`
read HTML with the standard library's `HTMLParser` (no script runs). Every
request goes through `safe_get` (512 KB cap, deadline, public addresses).
`privacy-notice` fetches at most two policy pages, only on the page's own
host, with redirects followed by us on that host only (at most two hops);
links to other hosts are recorded, not fetched. `insecure-forms` never
submits a form. Neither stores field names, values, e-mail addresses or
phone numbers: only that they exist, field types and host/path.

**Hosting without the sandbox profile (Railway).** Railway's standard
services do not allow a custom seccomp profile, so V1 on Railway runs the
**browser-free image** (`Dockerfile` variant `app`, docs/deploy-railway.md):
no Chromium, no browser libraries, `MW_IMAGE_VARIANT=app`. The three
browser-based privacy scanners (privacy-trackers, privacy-consent,
privacy-data-leaks) then refuse **before Playwright starts**
(`browser.image_has_no_browser()`), mark every check as skipped with the
reason "This server runs without a browser (browser-free image) … The
browser never runs without its sandbox", and the business report explains
it in plain words. Chromium is never started with `--no-sandbox`. CI runs
the whole suite in this image as well (`test-browserless` job).

Open points: There is no linux/arm64 Chrome for Testing
build, so on arm64 images the browser is not installed and they fail the same
way. The browser-free privacy scanners (cookie-flags, privacy-notice,
insecure-forms) are not affected: they need no seccomp profile and run in
any container, so a Railway deployment keeps part of the privacy check even
without the browser.

## Request limits, login limits and retention (W-05) — Done

**Shared counters.** All limits are fixed-window counters in Redis
(`apps/core/ratelimit.py`, Django cache on database 1 of the broker's
server, or `WEB_CACHE_URL`), so every web process and worker shares one
count. Counting is atomic (`SET NX` + `INCRBY`). Keys are SHA-256 digests
of their parts: no user name, e-mail address, IP address or hostname is
stored in Redis. If Redis cannot be reached, limited actions and logins are
**refused** (fail closed) and a warning is logged. The test runner uses a
local-memory cache and never needs Redis.

**Client address.** `apps/core/clientip.py` uses `REMOTE_ADDR`, or, only when
`WEB_TRUSTED_PROXY_HOPS` is set, the entry that many places from the right of
`X-Forwarded-For` (the part our own proxies wrote). Entries further left are
chosen by the client and ignored; invalid values fall back to `REMOTE_ADDR`.
IPv6 is counted per /64.

| Limit | Default | Where |
| --- | --- | --- |
| Scans per account | 120 / hour (`SCAN_LIMIT_PER_USER`) | web start, quick check (counts every scan), API |
| Scans per target hostname, all accounts together | 60 / hour (`SCAN_LIMIT_PER_TARGET`) | same |
| Scans per client IP | 240 / hour (`SCAN_LIMIT_PER_IP`) | same |
| Failed logins per username (web **and** `/admin/login/`, one shared counter) | 5 / 15 min | lock even for the right password |
| Failed logins per client IP | 30 / 15 min (`WEB_LOGIN_MAX_FAILURES_PER_IP`) | any username |
| E-mails to one recipient address, all accounts together | 3 / day (`WEB_MAIL_LIMIT_PER_RECIPIENT`) | "send to my web person"; same message as the per-account limit |
| Per-user cool-downs (one check per host and kind, quick check, DNS check, e-mails, PDFs) | as in W-02–W-04 | unchanged, now shared |

The API answers 429 (503 if Redis is down) and writes a `scan_rejected` audit
entry. The scan limits are checked all-or-nothing: a refused request uses
up none of the other limits. A locked login never reaches `authenticate`.
`/admin/login/` is replaced by `apps.web.views.AdminLoginView` (mounted
before `admin.site.urls`), which keeps the admin form (staff only), template
and redirect.

**Per site in the browser.** Inside one page load the browser layer sends no
host more than 100 requests, at most 2 at a time and at most one every
0.1 s (redirect hops included). Over the count, requests are recorded and
aborted (`per-site request limit reached`) and listed in the scanner's
coverage. Together with the per-target scan limit this keeps a site from
being hammered by its own page or by many accounts.

**Retention and stuck work** (`apps/scans/maintenance.py`, every 15 minutes
via `celery beat`, or `manage.py cleanup`):

- After `SCAN_RETENTION_DAYS` (90) a scan is deleted with its findings,
  discovered assets and **PDF reports**; PDF rows older than that are
  deleted on their own as well, and targets nothing points to any more.
  Audit entries stay (their own 24-month period, task D2) and keep target,
  check, operator and outcome.
- A scan still queued after 60 minutes or running after 30 minutes (the
  Celery hard limit is 6) is marked failed with a plain reason and a
  `scan_failed` audit entry; the update is conditional on the old status,
  and the worker never runs a scan failed this way. A PDF pending 30 minutes
  after it was asked for is marked failed so it can be asked for again.

The audit log page (`/audit/`) shows each user their own entries only.

Open points: exactly one `celery beat` must run in production (on Railway
the separate `beat` service with one replica, docs/deploy-railway.md);
`WEB_TRUSTED_PROXY_HOPS` must be measured against Railway's edge before it
is set. Railway documents `X-Real-IP` for the client address and does not
mention `X-Forwarded-For`; the staff-only deployment check page
(`/ops/client-ip/`, off unless `DIAG_CLIENT_IP_ENABLED`, 404 for non-staff,
nothing logged or stored) shows both headers and `client_ip()` for that
measurement. If only `X-Real-IP` carries the address, `clientip.py` needs a
follow-up change.

## Production settings (Sprint 6)

With `DEBUG=False` the settings refuse to load (so no process starts) when
`SECRET_KEY` is missing, a repository placeholder or weaker than Django's
deploy check allows; when `ALLOWED_HOSTS` is empty or contains `*`; or when
`WEB_CSRF_TRUSTED_ORIGINS` is empty or has a non-`https://` origin. A blank
variable counts as unset (so an empty `WEB_SECURE_COOKIES` cannot switch
secure cookies off). `manage.py check --deploy --fail-level WARNING` passes
with the production values; the one silenced warning is `security.W021`
(HSTS preload), because a preload entry covers the whole registrable domain
and is the domain owner's decision. The pre-deploy step runs that check
before the migrations, so an unsafe configuration never goes live.
`/healthz` is answered by `HealthzMiddleware` before the host check (Railway
probes from `healthcheck.railway.app`) but still gets every security header.
Static files are served by WhiteNoise in production only.
Every e-mail sent through SendGrid (`apps/core/sendgrid.py`) switches click,
open and subscription tracking off in the message itself, so links (including
one-time confirmation links) are not rewritten through sendgrid.net and no
tracking pixel is added, whatever the SendGrid account settings are.

## Public check without an account (apps/public)

The form at `/check/` replaces Iceberg's V1 form. Anyone can use it, so it
is stricter than the logged-in interface:

- **Passive only, no account.** Only registered scanners with
  `is_active = False` that take a domain are started, with `Scan.user = None`
  and operator `public:<request id>` (never the e-mail or IP address). The
  service refuses an active scanner even if asked for one, and
  `assert_scan_allowed` refuses every active scanner without a logged-in user,
  in the web process and again in the worker.
- **Public targets only.** IP addresses, single labels, internal suffixes
  (`.local`, `.internal`, …) and names with any non-public address are
  refused, **also when `SCAN_ALLOW_PRIVATE_TARGETS` is on**: lab targets such
  as `juice-shop` can never be checked this way. The check runs on the form
  and again when the checks start (a DNS change in between starts nothing).
- **Double opt-in.** Nothing runs until the link in the confirmation e-mail
  is used (`PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION`, default on), so results
  cannot be sent to someone else's address and the form is no spam tool. The
  link is a `TimestampSigner` token (salted, `SECRET_KEY`) over the request id
  and a nonce; only the nonce's SHA-256 is stored and cleared on use, so a
  link works once, expires after `PUBLIC_CONFIRMATION_HOURS` (24) and cannot
  confirm another request. GET shows a button; only the POST starts the
  checks, so mail filters that open links start nothing. The confirmation
  e-mail contains no form text except the hostname. Turning it off is for
  local development only: with `DEBUG=False` the deploy check
  (`check --deploy`, run by predeploy) fails with `public.E001`
  (`apps/public/checks.py`), so such a release does not start.
- **Limits** (hashed keys, `apps.core.ratelimit`): every form post per IP
  (before any DNS lookup), requests (= confirmation e-mails) per IP an hour,
  per e-mail address and per website a day, and the shared per-target and
  per-IP scan limits when the link is used. Honeypot field and CSRF.
- **Links in e-mails** go only to `PUBLIC_SITE_URL` (https, never a shared
  `*.railway.app` name); without it the form is off.
- **Leads** exist only when the separate, never pre-ticked contact box was
  ticked and the e-mail confirmed; only leads are shown to staff (read-only
  admin list, CSV with formula escaping, optional short notice without any
  report). Consent version and time are stored.
- **No IP address is stored.** Retention: unconfirmed requests 7 days,
  confirmed requests 90 days (with their scans), leads
  `PUBLIC_LEAD_RETENTION_DAYS` (365); run by the W-05 maintenance, which also
  sends result e-mails that were not sent (after the 30-minute time limit).
- `/privacy/` is a **draft** until Iceberg's legal review.
- **No "not applicable" marks.** The public check has no way to mark a finding as not applicable (its scans have no user); only a logged-in owner can do that on their own result page.

## Continuous monitoring (W-06) — Done

A user can set a website to be checked **weekly or monthly**
(`apps/web/monitoring.py`, task `apps.web.tasks.run_monitoring` every 15
minutes from `celery beat`).

- **Passive only.** A run starts the same passive checks as the quick check
  through `start_quick_check`, so the policy gate, the audit log (operator
  `monitor:<name>`) and the per-user and per-target scan limits apply as for
  a click; the IP limit does not (no client). Active checks are never
  scheduled, and `due_scanners()` drops any active scanner even if one were
  listed as passive by mistake. A run the limits refuse is tried again an
  hour later.
- **No double runs.** The monitor row is locked (`FOR UPDATE SKIP LOCKED`)
  and moved to its next date in the same transaction. Turning monitoring off
  and on does not bring the next run forward: the first run is now only if
  the last one is older than the period.
- **The summary e-mail** is built from the rule-based summary (S3-04):
  traffic light, counts, and the library titles of new and resolved items
  compared with the previous check of the same account, target and scanner.
  No scanner text (evidence, locations, URLs) goes into it. Checks that
  could not run are named, never shown as safe. It goes only to the
  account's own e-mail address, at most `MONITOR_EMAILS_PER_RECIPIENT` (10)
  a day per address; without an address the result is shown on the website
  page only. It is sent when all the run's checks have ended, or after
  `MONITOR_RUN_TIMEOUT_MINUTES` (180) at the latest.
- Removing the website from the list removes its monitor; monitoring runs
  follow the 90-day retention.

## Automatic ownership verification (W-07) — Done

A pending verification is looked at automatically (`apps/web/autoverify.py`,
task `apps.web.tasks.run_auto_verify` every 5 minutes from `celery beat`),
so the user does not have to come back and press "check now".

- **Starts** when the user starts a verification, gets a new code, sends the
  record to their web person, or checks by hand without success; each start
  resets the schedule. Only the web interface starts it (not the CLI).
- **Back-off:** after 5, 10, 15, 30 minutes, 1, 2, 4, 8 hours, then every
  12 hours, for 7 days; then it stops and the page says so.
- **Same check as by hand:** `verification.check()` on the user's own row
  (public-address test, exact token match, rotation-safe update), operator
  `auto:<name>`. Failures that change nothing are not audited
  (`audit_unchanged_failures=False`, new keyword, default unchanged), so the
  audit log is not filled with "not there yet"; becoming verified and a
  revocation are always audited.
- **No double checks:** each check is claimed with a conditional UPDATE of
  `next_check_at` before the DNS lookup; no lock is held during the lookup.
- **E-mail:** one message to the account's own address when the automatic
  check verified it (not when the user did it by hand), at most 10 a day per
  address. It holds the hostname and what is now possible, never the token,
  and says how to stop deeper checks (remove the record). Active checks are
  still started only by the user.
- `AutoVerify` holds only the schedule (no token, no DNS data) and is
  deleted with its verification row.

## Plain interface and live status (W-08)

- **One check, one result.** "Check now" (and every monitoring run) groups
  its scans in a `WebsiteCheck` (user, hostname, scans). Nothing new is
  scanned: the scans still pass the same policy gate, limits and audit log
  one by one. The result page and lists show only the owner's checks (404
  for anyone else) and use the combined business report: library texts and
  severities only, never scanner output (titles, locations, evidence).
- **Combined reports** come from `reports.combined`: HTML on request with the
  strict report policy (`REPORT_CSP`), PDF made in the worker and kept in
  `CheckReportFile` (pending / ready / failed; stuck rows failed by
  maintenance; 20 PDFs per user per hour, shared with single-scan PDFs).
- **Retention.** Website checks and their PDFs are deleted after
  `SCAN_RETENTION_DAYS` with the scans.
- **Live status without reloading.** `web/js/live.js` (static file, no
  inline code) fetches the same page again while it is still changing and
  swaps in the parts marked `data-live-region`. It goes through the same
  view, login and ownership checks as a normal page view; no new endpoint
  and no extra data. It pauses in hidden tabs, backs off on errors, stops on
  a redirect (signed out) and after 45 minutes. Without JavaScript a
  `<noscript>` refresh does the same. The domain page skips its DNS provider
  lookup on these polls.

## Planned (tracked in the project plan)

- Audit log retention (24 months, D2).
