# Mercuryward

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

3. Print a report (JSON for now; HTML/PDF later) with the explanation for every finding:

   ```powershell
   docker compose exec -T web python manage.py report 3f1c2b9e-0000-0000-0000-000000000000 --format json --user alice
   ```

   Only the scan's owner or a staff account can read it; for anyone else it is "not found".

## Run tests

```powershell
docker compose exec web python manage.py test
```

Expected: all tests pass. The suite needs no internet access: DNS, HTTP and sockets are mocked.

## Notes

- On PowerShell use `curl.exe` (not `curl`) or a browser.
- `docker-compose.yml` contains development-only credentials. Never use them in production.
