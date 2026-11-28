# Mercuryward – notes for Claude Code

Open-source (MIT) security scanning and reporting platform by the Iceberg X Cyber Security Team.
Target users: small businesses without a security team. Two reports: technical (developers) and
business (owners, plain language, "this is not a penetration test").

Full decisions and code conventions: `MERCURYWARD_CONTEXT.md` is kept by the project lead outside
the repo; the rules below are the ones that matter in code. Design docs: `docs/security-model.md`,
`docs/scanners.md`.

## Team and workflow
- Mentor: Yunus Emre Altanay. Project lead: Göktuğ. Team member: Nuri. Nobody else.
- The user in this session is Göktuğ. He writes in Turkish; answer in Turkish. Code, comments,
  tests, docs and commit messages are in English.
- Code may come from Grok (pasted as text) or be written here. Pasted code is reviewed, fixed and
  tested before it is committed – never applied blindly.
- One branch per task (`s1-07-explanations` style) → PR → Göktuğ merges his own PRs; Nuri reviews
  after merge and sends fixes in follow-up PRs. Never commit directly to `main`.
- Do not merge, delete branches or push to `main` without Göktuğ's explicit OK in the session.
- Commit and push safety (S2-05 commit once went straight to `main`):
  - Commit messages always come from a file: `git commit -F <file>` (never `-m` or stdin;
    PowerShell here-strings can be mis-parsed as pathspecs).
  - Before every push run `git branch --show-current`; while on `main`, never push.
  - Always push with an explicit target: `git push origin HEAD:refs/heads/<branch>`.

## Stack
Python 3.12, Django 5.2 monolith, Celery + Redis, PostgreSQL 16, Docker Compose (Windows host,
PowerShell). Later Railway (web + worker from one image).

```powershell
docker compose up -d --build
docker compose exec -T web python manage.py migrate
docker compose exec -T web python manage.py test     # must pass, needs no internet
```

## Code rules
- Scanners live in `scanners/`, subclass `BaseScanner`, return `ScanResult(findings, metadata,
  checks_run, checks_skipped)`. Analysis in a pure function; `run()` only gathers data.
- Every finding has a stable `code` "<scanner-slug>.<short-kebab-name>", listed in the module's
  `FINDING_CODES`. Report texts come from `explanations/findings.yaml` keyed by that code – never
  from AI.
- All outbound HTTP goes through `scanners.netguard.safe_get(...)` (DNS pinned, public IPs only,
  ports 80/443, manual redirects, size cap, deadline). Never use `requests`/`urllib3`/`socket`
  directly in a scanner; raw sockets use `netguard.connect_order(netguard.public_addresses(host))`.
  If a library would make its own network request, re-implement that fetch with `safe_get`.
- Every scan passes the policy gate `apps/scans/policy.py` (API and worker). Do not weaken
  `netguard.py` or `policy.py` without being asked.
- Active scanners (`is_active = True`: testssl.sh, nuclei, any probing of extra paths) run only on a
  verified target. Ownership verification is per USER + EXACT hostname (subdomains not covered).
- Active scanners only reach the verified target host: `BaseScanner` runs their `run()` inside
  `netguard.active_scan_scope(<target hostname>)`. In the scope `safe_get` (first request and
  every redirect), `public_addresses` and `connect_order` refuse any other host, subdomains
  included, with `ScannerRunError` before DNS; `same_host_only=False` is rejected. Active
  scanners fetch with `self.fetch(...)`. Passive scanners are unaffected. Do not bypass the scope.
- Never report something as clean that was not checked: skipped checks go in `checks_skipped`
  with a reason.
- Redaction (S2-04): `scanners/redact.py` is the only place secrets and personal data are
  masked (`[REDACTED:<kind>]`, original never kept). The worker redacts every `ScanResult`
  between `scanner.run` and the DB write; `Scan.error`, `AuditLog` (in `save()`) and all log
  records are redacted too. Scanners do not redact themselves; never store or log scanner
  output by a path that skips `run_scan`. A new pattern needs tests for what it catches and
  for normal values it must leave alone (codes, digests, UUIDs, versions, fingerprints).
- Tests never touch the internet: mock DNS, HTTP and sockets. Call `netguard.resolve_host` via the
  module so it can be mocked. Real TLS behaviour is tested against local servers
  (`tests/test_tls_lab.py`).
- Pin new dependencies in `requirements.txt` and add their licence to `THIRD_PARTY_LICENSES.md`.

## Hard limits
- No active scan without verified ownership or the mentor-signed RoE. Active tests only against
  local Juice Shop until then.
- No DoS, brute force, social engineering or exploit modules.
- Iceberg's internal findings are confidential: never in the repo, demos or any AI tool.
- `.env` and real secrets are never committed.

## Sprint 2
- Done: S2-01 same-host redirects · S2-02 tool image · S2-03 exposed-files · S2-04 secret/PII
  redaction (precondition for active tests on Iceberg under the RoE) · S2-05 nuclei-checks
  (13 pinned GET-only templates in `scanners/nuclei_templates/`, nuclei pinned to the
  netguard-checked IP; template list in `docs/scanners.md` goes to the mentor before Iceberg).

## Sprint 1
- Done: S1-05 CLI (`verify_domain`, `scan`, `report` in `apps/scans/management/commands/`;
  same policy gate and audit as the API, operator `cli:<username>`) · S1-07 explanation library (finding codes) · S1-06 abuse tests for ownership verification ·
  S1-02/03/04 ownership verification B4 (`DomainVerification(user, hostname, ...)`, TXT
  `_mercuryward.<hostname> "mw-verify=<token>"`) · S1-10 scan ownership (`Scan.user`, detail
  visible to owner/staff only, target normalisation, full rejection audit, on-commit enqueue +
  idempotent `run_scan`, verification refuses internal addresses). B4 and S1-10 were done by Göktuğ.
- Next: to be decided by Göktuğ.
