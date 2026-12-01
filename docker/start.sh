#!/bin/sh
# Start one Mercury Ward process in the production image (Railway and any
# other host). Local development does not use this: docker-compose.yml sets
# its own commands.
#
#   sh /app/docker/start.sh web       gunicorn on $PORT (default 8000)
#   sh /app/docker/start.sh worker    celery worker
#   sh /app/docker/start.sh beat      celery beat (run exactly ONE)
#   sh /app/docker/start.sh browser-service  the browser service (apps/browserd) on $PORT;
#                                     full image + Chromium seccomp profile, own server
#   sh /app/docker/start.sh predeploy deploy checks, then database migrations
#
# The role can also come from MW_PROCESS when no argument is given.
# Every value has a safe default; see .env.example and docs/deploy-railway.md.
set -eu

role="${1:-${MW_PROCESS:-web}}"

case "$role" in
    web)
        exec gunicorn mercuryward.wsgi:application \
            --bind "0.0.0.0:${PORT:-8000}" \
            --workers "${GUNICORN_WORKERS:-2}" \
            --timeout "${GUNICORN_TIMEOUT:-60}" \
            --graceful-timeout 30 \
            --max-requests 1000 --max-requests-jitter 100
        ;;
    worker)
        # Few scans at a time: each one may run a tool process, and the
        # Celery time limits (SCAN_SOFT_TIME_LIMIT / SCAN_HARD_TIME_LIMIT)
        # still apply to every task.
        exec celery -A mercuryward worker --loglevel=info \
            --concurrency "${CELERY_CONCURRENCY:-2}" \
            --max-tasks-per-child "${CELERY_MAX_TASKS_PER_CHILD:-50}"
        ;;
    browser-service)
        # Runs the browser scanners for a worker with BROWSER_SCANS=remote
        # (docs/deploy-browser-service.md). Serves only /healthz and the signed
        # /v1/scan endpoint; no database, no Redis. One scan per process; the
        # timeout is above the worker's BROWSER_REMOTE_TIMEOUT (240 s).
        export MW_ROLE=browser-service
        exec gunicorn mercuryward.wsgi:application \
            --bind "0.0.0.0:${PORT:-8000}" \
            --workers "${BROWSER_SERVICE_WORKERS:-2}" \
            --timeout "${BROWSER_SERVICE_TIMEOUT:-300}" \
            --graceful-timeout 60 \
            --max-requests 200 --max-requests-jitter 20
        ;;
    beat)
        # The schedule file is only a cache of last run times; it may be lost
        # on every deploy. Two beat processes would send every task twice.
        exec celery -A mercuryward beat --loglevel=info \
            --schedule /tmp/celerybeat-schedule
        ;;
    predeploy)
        # Runs once per deploy before the new version starts. A failing check
        # stops the deploy, and the running version stays.
        python manage.py check --deploy --fail-level WARNING
        python manage.py migrate --noinput
        # First staff account from DJANGO_SUPERUSER_* (only if set and new).
        exec python manage.py ensure_superuser
        ;;
    *)
        echo "unknown role: $role (web, worker, beat, predeploy, browser-service)" >&2
        exit 2
        ;;
esac
