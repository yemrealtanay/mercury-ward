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

## Run tests

```powershell
docker compose exec web python manage.py test
```

Expected: all tests pass. The suite needs no internet access: DNS, HTTP and sockets are mocked.

## Notes

- On PowerShell use `curl.exe` (not `curl`) or a browser.
- `docker-compose.yml` contains development-only credentials. Never use them in production.
