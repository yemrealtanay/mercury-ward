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

## Planned (tracked in the project plan)

- Ownership verification bound to **user + exact hostname** (a verified
  `example.com` does not cover `shop.example.com`).
- Scan results readable only by their owner (and staff); per-user and
  per-target rate limits.
- Secret/PII redaction of evidence, metadata and error text before storage.
