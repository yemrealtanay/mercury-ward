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
| Only ports 80/443 | `netguard.check_url` |
| Body capped (`max_bytes`, header checks read none), wall-clock deadline | `netguard.safe_get` |
| Celery soft/hard time limit per scan | `CELERY_TASK_SOFT_TIME_LIMIT`, `CELERY_TASK_TIME_LIMIT` |
| Scan API requires login, operator from session | `apps/scans/api.py`, `SCAN_API_REQUIRE_AUTH` |
| Every request, start, result and rejection logged | `AuditLog` (read-only in admin) |
| Results state what was and was not checked | `ScanResult.checks_run` / `checks_skipped` → `Scan.coverage` |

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
| `check(row)` | Same check for a known row (used by the policy gate). |
| `txt_record_name(hostname)`, `txt_record_value(token)` | Strings to show the user. |

| `reason` | Row | Audit event |
| --- | --- | --- |
| `ok` | `verified_at` set (kept if already set), `last_checked_at` updated | `domain_verified` (only on the change to verified) |
| `record_missing` (NXDOMAIN / no answer) | `verified_at` cleared, `last_checked_at` updated | `domain_verification_revoked` if it was verified, else `domain_verification_failed` |
| `token_mismatch` | as above | as above |
| `dns_error` (timeout, no nameservers, ...) | unchanged | `domain_verification_failed` |
| `not_requested` (no row for this user) | none | none |

**Policy gate.** `assert_scan_allowed(scanner, target, user, *, recheck_dns=False)`.
For an active scanner it requires `ACTIVE_SCANS_ENABLED`, a logged-in user and
a verified row for that user and the target's exact hostname. The API and the
worker call it with `recheck_dns=True`: the TXT record is looked up again just
before queueing and again right before the scanner runs. Record missing or
token changed → the verification is revoked and the scan refused; DNS error →
the verification stays but the scan does not start. Every refusal is written
to the audit log as `scan_rejected` (the worker also marks the scan failed).
The worker finds the user via `Scan.user` once S1-10 adds it, until then via
the username in `requested_by`.

**Secrecy.** The token is never written to logs, audit entries, error messages,
`VerificationResult` or API responses, and is hidden in the admin. The only
place it is shown is the out-of-band instruction to the user (CLI / UI).

## Planned (tracked in the project plan)

- Scan results readable only by their owner (and staff); per-user and
  per-target rate limits.
- Secret/PII redaction of evidence, metadata and error text before storage.
