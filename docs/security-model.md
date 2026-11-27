# Security model

Mercuryward detects and explains; it never attacks. This note is the reference
for what a scanner may do and how the code enforces it.

## Passive vs active

A **passive** check only does what any visitor or mail server does, with no
proof of ownership:

- DNS lookups (A/AAAA, MX, TXT, CAA, CT log search via public APIs),
- **one** TLS handshake on port 443,
- **one** `GET` of the URL the user gave (plus up to 5 redirects), headers only.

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
| Results state what was and was not checked | `ScanResult.checks_run` / `checks_skipped` → `Scan.coverage` |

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

## Planned (tracked in the project plan)

- Per-user and per-target rate limits.
- Secret/PII redaction of evidence, metadata and error text before storage.
