<p align="center">
  <img src="apps/web/static/web/img/mark.svg" alt="Mercury Ward" width="88">
</p>

<h1 align="center">Mercury Ward</h1>

<p align="center">
  <strong>Free, open-source website security and privacy checks for small businesses.</strong><br>
  Plain-language reports for owners, technical reports for their web developers.
</p>

<p align="center">
  <a href="https://github.com/yemrealtanay/mercury-ward/actions/workflows/tests.yml"><img src="https://github.com/yemrealtanay/mercury-ward/actions/workflows/tests.yml/badge.svg?branch=main" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-e6197d" alt="MIT licence"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/django-5.2-0c4b33" alt="Django 5.2">
  <img src="https://img.shields.io/badge/status-beta-ffb547" alt="Beta">
</p>

<p align="center">
  <a href="https://app.mercuryward.co.uk/check/">Try the free check</a> ·
  <a href="#quick-start">Run it locally</a> ·
  <a href="docs/security-model.md">Security model</a> ·
  <a href="#contributing">Contribute</a>
</p>

---

Most small businesses (estate agencies, shops, local services) have no security team. Their
website still collects some of the most personal data there is, and much of what it shares
happens out of sight: in headers, cookies, third-party scripts and e-mail settings nobody
reviews.

Mercury Ward looks at a website the way any visitor could, and explains what it finds in words
a business owner understands. It is an **automated check, not a penetration test**, and not
legal advice.

## What it checks

| Area | Check | Type |
| --- | --- | --- |
| Transport security | Certificate validity, expiry and chain · negotiated TLS version | Passive |
| Browser protections | HTTP security headers (HSTS, CSP, clickjacking, referrer policy) · server version disclosure | Passive |
| E-mail spoofing | SPF, DMARC and MTA-STS | Passive |
| Cookies | Secure, HttpOnly and SameSite flags | Passive |
| Forms | Forms that send data without encryption | Passive |
| Privacy (UK GDPR / PECR) | A findable privacy notice with the expected content · people's names published on pages (counted, never stored) | Passive |
| Privacy (in a real browser) | Trackers before consent · cookie banner "reject" that really rejects · visitor data sent to third parties | Passive, browser |
| Software | Known software versions and known vulnerabilities (local data) | Passive |
| Attack surface | Subdomains from certificate transparency logs | Passive |
| Deeper checks | TLS configuration (testssl.sh) · exposed sensitive files · selected nuclei templates | **Active**, verified owners only |

Every check, what it looks at and what it deliberately skips is listed in
[docs/scanners.md](docs/scanners.md).

## How it works

1. **Enter a website.** Anyone can run the passive checks through the public form, after
   confirming their e-mail address. Signed-in users manage their domains in a dashboard.
2. **The checks run in the background.** A Celery worker runs each scanner; results are
   redacted before anything is stored.
3. **Two reports come out.** A *business report* (traffic-light status, what it means, who can
   fix it) and a *technical report* (evidence and fixes for developers), as HTML or PDF.

Reports only describe what was actually checked: checks that could not run are listed with
their reason, and nothing is ever reported as "secure" just because it was not looked at.

## Safe by design

Mercury Ward scans other people's websites, so its own rules are strict. The full reasoning is
in [docs/security-model.md](docs/security-model.md).

- **Passive by default.** Passive checks only do what a normal visitor's browser would do.
- **Active checks need proof of ownership.** They run only when `ACTIVE_SCANS_ENABLED` is on
  *and* the user has verified the exact hostname with a DNS TXT record, re-checked right
  before every scan. They are off in production until written approval exists.
- **SSRF protection.** Every request is pinned to a resolved public address; private,
  loopback and link-local targets are refused, redirects are checked hop by hop.
- **Redaction.** Secrets and personal data found on a website are masked before they are
  written to the database, logs or reports.
- **Sandboxed browser, always.** The browser checks run Chromium with its sandbox. Where the
  host does not allow it, they are not offered; Chromium never runs with `--no-sandbox`.
- **Pinned tools.** nuclei, httpx, dnsx, subfinder and testssl.sh are downloaded at fixed
  versions and checked against their SHA-256 sums during the image build.
- **Tests never touch the internet.** CI blocks outbound traffic and fails if any test tries.

## Quick start

You need [Docker](https://docs.docker.com/get-docker/) with Docker Compose.

```bash
git clone https://github.com/yemrealtanay/mercury-ward.git
cd mercury-ward
cp .env.example .env          # PowerShell: Copy-Item .env.example .env
docker compose up --build
```

Then open:

- <http://localhost:8000/healthz>: should answer `{"status": "ok"}`
- <http://localhost:8000/check/>: the public check
- <http://localhost:8000/login/>: the dashboard (create an account with
  `docker compose exec web python manage.py createsuperuser`)

Stop with `Ctrl+C`, then `docker compose down`.

`docker-compose.yml` contains development-only credentials. Never use them anywhere else.

### Run the tests

```bash
docker compose run --rm worker python manage.py test
```

The suite needs no internet access: DNS, HTTP and sockets are mocked. It runs in the `worker`
service, which has the Chromium seccomp profile, so the browser tests run with the sandbox.

### Command line

The CLI uses the same engine and rules as the website (policy gate, DNS re-check, SSRF
protection, audit log). `--user` must be an existing, active account.

```bash
# 1. Prove you own a hostname (prints the TXT record to publish, then checks it)
docker compose exec -T web python manage.py verify_domain example.com --user alice

# 2. Run one scanner now and print the result as JSON
docker compose exec -T web python manage.py scan example.com --scanner http-headers --user alice

# 3. Write a report (json, html or pdf; --kind technical or business)
docker compose exec -T web python manage.py report <scan-id> --format pdf --kind business \
  --user alice --output /app/business.pdf
```

Exit codes: `0` success, `1` rejected (audit-logged), `2` accepted but failed.

<details>
<summary><strong>Local lab: OWASP Juice Shop</strong> (for active checks)</summary>

Juice Shop is a deliberately vulnerable web app and the only target active checks may be run
against locally.

```bash
docker compose --profile lab up -d --build
```

- It is in the `lab` profile, so a plain `docker compose up` does not start it.
- It sits on an internal network only: no internet access and no port on the host.
- The policy treats `juice-shop` as verified only when `ACTIVE_SCANS_ENABLED=True`,
  `SCAN_ALLOW_PRIVATE_TARGETS=True` and `LAB_TARGETS=juice-shop` are all set. Never set these
  in production.

</details>

## Architecture

```
            ┌──────────────┐
 visitor ──▶│ web (Django) │──▶ Redis queue ──▶ worker (Celery) ──▶ scanners ──▶ website
            └──────┬───────┘                        │
                   └────────────▶ PostgreSQL ◀──────┘          beat: housekeeping every 15 min
```

| Path | What lives there |
| --- | --- |
| `apps/web/` | Dashboard: domains, ownership verification, scans, reports, audit log |
| `apps/public/` | The public check at `/check/` (no account, e-mail confirmation) |
| `apps/scans/` | Scan models, the policy gate, Celery tasks, the JSON API |
| `scanners/` | One module per scanner, plus `netguard` (SSRF), `redact` and `browser` |
| `reports/` | Technical and business reports (HTML and PDF with WeasyPrint) |
| `explanations/` | Plain-language explanations for every finding code |
| `docker/` | Process start script and the Chromium seccomp profile |
| `docs/` | Scanners, reports, security model, deployment |

Stack: Python 3.12, Django 5.2, Celery, Redis, PostgreSQL 16, Playwright (Chrome Headless
Shell), WeasyPrint, Docker.

## Deployment

One `Dockerfile` builds two images: **full** (with the browser, for development and CI) and
**app** (browser-free, for hosts that do not allow Chromium's sandbox). The production setup
on Railway (web, worker, beat, PostgreSQL, Redis) is described step by step in
[docs/deploy-railway.md](docs/deploy-railway.md), including every environment variable.
The browser checks can run on a separate small server, called by the worker over signed HTTPS:
[docs/deploy-browser-service.md](docs/deploy-browser-service.md).
All variables are listed with safe defaults in [`.env.example`](.env.example).

## Contributing

Contributions are welcome: new checks, better explanations, translations of the business
report, bug fixes and documentation.

1. Open an issue first for anything larger than a small fix, so we can agree on the approach.
2. Work on a branch and open a pull request against `develop`.
3. Keep the rules of [docs/security-model.md](docs/security-model.md): no new active
   behaviour without the policy gate, no network access in tests, no inline scripts or
   styles (the Content-Security-Policy forbids them).
4. Code, comments, tests and commit messages are in English. A pull request is merged only
   when CI is green.

## Reporting a security issue

Please **do not open a public issue** for a vulnerability in Mercury Ward itself. Report it
privately through GitHub's *Report a vulnerability* button on the
[Security tab](https://github.com/yemrealtanay/mercury-ward/security), with enough detail to
reproduce it. We will confirm receipt and keep you updated.

## Licence

Mercury Ward is released under the [MIT licence](LICENSE). The bundled scanning tools and data
sources keep their own licences; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

<p align="center">
  An <strong>Iceberg X</strong> initiative by the Iceberg X Cyber Security Team at <strong>Iceberg Digital</strong>.<br>
  <sub>Elevating human potential.</sub>
</p>
