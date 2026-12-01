# Mercury Ward

[![tests](https://github.com/platongoktug/mercuryward/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/platongoktug/mercuryward/actions/workflows/tests.yml)

Security scanning and reporting web app (monolith) by the Iceberg X Cyber Security Team.

Stack: Python 3.12, Django 5.2, Celery + Redis, PostgreSQL, Docker.

## Local development (Windows + Docker Desktop)

1. Copy the example env file:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Build and start everything (Docker Desktop must be running):

   ```powershell
   docker compose up --build
   ```

3. Open http://localhost:8000/healthz. You should see `{"status": "ok"}`.

4. Stop with `Ctrl+C`, then:

   ```powershell
   docker compose down
   ```

## Test the Celery ping task

With the stack running, in a second PowerShell window:

```powershell
docker compose exec web python manage.py shell -c "from apps.core.tasks import ping; print(ping.delay().get(timeout=10))"
```

Expected output: `pong`. The worker log also shows `Task apps.core.tasks.ping[...] succeeded ... 'pong'`.

## Command line (CLI)

The CLI uses the same engine and rules as the web API (policy gate, DNS re-check,
SSRF protection, audit log with operator `cli:<username>`). `--user` must name an
existing, active account.

1. Verify that you own a hostname (exact name only; subdomains need their own
   verification). The first run prints the TXT record to add, shown only once; run
   it again after publishing the record to check it:

   ```powershell
   docker compose exec -T web python manage.py verify_domain example.com --user alice
   ```

2. Run one scan now, in the same process (no queue). Prints the same JSON as
   `GET /api/scans/<id>/`, or writes it to a file inside the container:

   ```powershell
   docker compose exec -T web python manage.py scan example.com --scanner http-headers --user alice --output /tmp/scan.json
   ```

   Exit codes: `0` success, `1` rejected (unknown user, policy, internal address;
   audit-logged as `scan_rejected`), `2` scan accepted but failed.

3. Print the scan as JSON with the explanation for every finding, or write a
   report as a self-contained HTML file or a PDF. `--kind technical` (default)
   is the technical report (English, for developers); `--kind business` is the
   business report (UK English, plain language for a non-technical business
   owner: traffic-light status, what each finding means for the business, who
   can fix it, what to do next; no evidence or technical detail):

   ```powershell
   docker compose exec -T web python manage.py report 3f1c2b9e-0000-0000-0000-000000000000 --format json --user alice
   docker compose exec -T web python manage.py report 3f1c2b9e-0000-0000-0000-000000000000 --format html --user alice --output /app/report.html
   docker compose exec -T web python manage.py report 3f1c2b9e-0000-0000-0000-000000000000 --format pdf --user alice --output /app/report.pdf
   docker compose exec -T web python manage.py report 3f1c2b9e-0000-0000-0000-000000000000 --format pdf --kind business --user alice --output /app/business.pdf
   ```

   PDF needs `--output`. `--kind` is ignored for `json`. Only a succeeded scan
   has an HTML/PDF report. Report generation makes no network request.

   Only the scan's owner or a staff account can read it; for anyone else it is "not found".

## Scanning tools

The image contains nuclei, httpx, dnsx, subfinder and testssl.sh at pinned,
checksum-verified versions (see `Dockerfile` and `THIRD_PARTY_LICENSES.md`).
Scanners start them only through `scanners/tools.py`. Check them with:

```powershell
docker compose exec -T web python manage.py test tests.test_tools.ToolImageTests -v 2
```

The check runs only each tool's version command (no target, update checks off).
nuclei has no templates in the image and never downloads the public set; the
selected templates are added to the repo in S2-05.

## Local lab: OWASP Juice Shop

Juice Shop is a deliberately vulnerable web app. Until the mentor-signed RoE
exists it is the only target active tests may be run against, so it runs
**only locally**:

```powershell
docker compose --profile lab up -d --build
```

- It is in the `lab` compose profile, so a plain `docker compose up` does not start it.
- It is attached only to the internal `lab` network: it has no internet access and
  no port is opened on the host. Exposing it would put a known-vulnerable app on your
  network.
- `web` and `worker` reach it as `http://juice-shop/`.

Lab mode is off by default. The policy treats `juice-shop` as a verified target only
when all of these are set on web and worker: `ACTIVE_SCANS_ENABLED=True`,
`SCAN_ALLOW_PRIVATE_TARGETS=True` and `LAB_TARGETS=juice-shop`. Lab names must be a
single label (no dot) and must resolve to an internal address. Never set these on
Railway.

## Run tests

```powershell
docker compose exec web python manage.py test
```

Expected: all tests pass. The suite needs no internet access: DNS, HTTP and sockets are mocked.

## CI

GitHub Actions (`.github/workflows/tests.yml`) runs on every pull request and
on every push to `main`; a newer push to the same branch cancels the older run.

- Builds the image from the same `Dockerfile` (Buildx with the GitHub Actions
  cache; the tool checksum checks run unchanged) and starts `db` and `redis`
  from `docker-compose.yml`.
- Blocks the containers' internet access, then runs, in the `worker` service
  (Chromium seccomp profile, so the browser tests run with the sandbox):
  `python manage.py makemigrations --check --dry-run` and
  `python manage.py test --noinput`.
- Fails if a migration is missing, a test fails, a test is skipped, or any
  test tried to reach the internet. On failure the test output is uploaded as
  the `test-output` artifact.
- Read-only token, no secrets, every action pinned to a commit SHA.

A pull request is merged only when CI is green.

## Going live

Railway deployment: [docs/deploy-railway.md](docs/deploy-railway.md). What
Iceberg does before going live (hosting, variables, DNS, legal review,
decisions): [docs/iceberg-handover.md](docs/iceberg-handover.md).

## Notes

- On PowerShell use `curl.exe` (not `curl`) or a browser.
- `docker-compose.yml` contains development-only credentials. Never use them in production.
