# Mercury Ward – notes for Claude Code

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
  - CI must be green before a PR is merged (`.github/workflows/tests.yml`).
  - Before merging a PR run `gh pr checks <no>`. If not every check is `pass` (fail, pending,
    or no checks at all), do NOT merge: stop and ask. Never use `--admin` or any option that
    skips checks. (The repo is private on the free plan, so GitHub branch protection is not
    available; this rule replaces it. Do not try to set up branch protection.)
- Sync to Iceberg: Iceberg's public repo (remote `iceberg`, `yemrealtanay/mercury-ward`) is the
  publication repo. After every merge to `main`, once CI on `main` is green, run
  `git push iceberg main:develop`. If the push is rejected, NEVER use `--force`: stop and ask.
  Never push to `iceberg/main`: Iceberg moves `develop` to `main` themselves.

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

## Product decisions
- Reports and texts are sector-neutral. The first target market is UK estate agents, but the
  product is for all small and medium businesses; no sector-specific wording in reports.
- The report summary is rule-based, no AI (RoE: customer findings never go to an AI tool or
  any outside service). An optional AI summary is a V2 topic.
- Brand spelling: "Mercury Ward" (two words), the same as Iceberg's repo. This applies to
  user-visible text (web UI, reports, e-mails, explanations, README, docs). Code identifiers,
  the `mercuryward/` package, environment variable names, the User-Agent product token and
  URLs keep `mercuryward` / `Mercuryward`.
- CVE data is local; a scan makes no request to an outside service to match versions. The data
  in the repo is seed data; run `manage.py update_cve_data` before release
  (`scanners/data/cve/README.md`).
- The only browser scanner that clicks is privacy-consent: cookie-banner buttons only, at most
  2 clicks, never a form or a link. The canary method uses fake values only (`example.invalid`
  addresses, `07700 900` phone numbers).

## Status
- Sprint 4 (privacy / GDPR): Done.
- Sprint 5 (web UI, Nuri): In progress – W-01 to W-04 done; W-05, W-06, W-07 next.
- Sprint 6 (CI + Railway): In progress – step 1 GitHub Actions CI (`tests.yml`) done; step 2
  Railway preparation (browser-free image, production settings, SendGrid HTTP backend, staff
  deployment check page, `docs/deploy-railway.md`). Railway is run by Iceberg from
  `yemrealtanay/mercury-ward` (we push our `main` there as `develop`; Iceberg merges to `main`).
- Next tasks: to be decided by Göktuğ.

## Follow-up (open)
- API must reject URL targets with a username/password (api/policy, separate PR).
- "Discovered assets" section in the report for asset-discovery.
- The server version shows up in both an http-headers and a software-versions finding; merge
  them in the report.
- Before release: real data with `update_cve_data`, and check the seed end-of-life dates.
- Railway: Chromium runs there with its full sandbox (each replica is its own VM, user
  namespaces and seccomp are active), so the three browser scanners run. The worker uses the
  full image (`MW_IMAGE_VARIANT=full`) with `BROWSER_SCANS=local`; details and the sandbox
  check are in `docs/deploy-railway.md`, "Browser checks on Railway". Chromium is never run
  with `--no-sandbox`.
- Railway stops reading `railway.json` on 2027-01-01 (config as code is deprecated, new
  services cannot use it). Iceberg enters the values in the service settings; optional
  follow-up: `.railway/railway.ts` (Railway's Infrastructure as Code).
- Client address on Railway: measure with `/ops/client-ip/` (DIAG_CLIENT_IP_ENABLED), then set
  `WEB_TRUSTED_PROXY_HOPS`; Railway documents only `X-Real-IP`, so `clientip.py` may need it.
- CMP selectors, the tracker catalogue and the session-cookie list are seed data; check them
  against vendor documentation before release.
- Parallel test runs clash when they share the same test database; in CI and parallel sessions
  give each run its own database name via `DATABASE_URL`.
- For W-05: per-site request/scan limit (stop DoS by repeated scans of the same target), move
  the limits to Redis, make the 90-day retention cover `ReportFile` PDFs too, rate-limit admin
  login, limit "web person" emails to the same recipient.

## Sprint 5
- Web UI (Nuri). Done: W-01 web interface skeleton (#17) · W-02 domains, quick passive check
  and verification panel (#27) · W-03 start checks, scan list and scan page (#28) · W-04 reports
  page, HTML reports and PDFs made in the worker (#29). Next: W-05, W-06, W-07.

## Sprint 4
- Done: S4-01 privacy-trackers + sandboxed browser layer (#24) · S4-02 privacy-consent +
  cookie-flags (#25) · S4-03 privacy-data-leaks + privacy-notice + insecure-forms (#31) · S4
  fixes: URL-encoded redaction + plain business-report skip reasons (#32). Also: S3-02 testssl.sh
  argv fix (#26, Nuri) · report row helpers `finding_context` / `skipped_context` (#30).

## Sprint 3
- Done: S3-01 business report, HTML and PDF (#19) · S3-02 tls-check active scanner, testssl.sh
  (#20) · S3-03 software-versions passive scanner + `update_cve_data` command (#21) · S3-04
  rule-based report summary, no AI (#22).

## Sprint 2
- Done: S2-01 same-host redirects (#12) · S2-02 tool image (#13) · S2-03 exposed-files (#14) ·
  S2-04 secret/PII redaction (#15; precondition for active tests on Iceberg under the RoE) ·
  S2-05 nuclei-checks (no PR: commit `f090ca5` went straight to `main`, see push rules; 13
  pinned GET-only templates in `scanners/nuclei_templates/`, nuclei pinned to the
  netguard-checked IP; template list in `docs/scanners.md` goes to the mentor before Iceberg) ·
  S2-06 technical report, HTML and PDF (#18). Commit and push rules for CLAUDE.md (#16).

## Sprint 1
- Done: S1-05 CLI (`verify_domain`, `scan`, `report` in `apps/scans/management/commands/`;
  same policy gate and audit as the API, operator `cli:<username>`) · S1-07 explanation library (finding codes) · S1-06 abuse tests for ownership verification ·
  S1-02/03/04 ownership verification B4 (`DomainVerification(user, hostname, ...)`, TXT
  `_mercuryward.<hostname> "mw-verify=<token>"`) · S1-10 scan ownership (`Scan.user`, detail
  visible to owner/staff only, target normalisation, full rejection audit, on-commit enqueue +
  idempotent `run_scan`, verification refuses internal addresses). B4 and S1-10 were done by Göktuğ.
