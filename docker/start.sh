#!/bin/sh
# Start one Mercury Ward process in the production image (Railway and any
# other host). Local development does not use this: docker-compose.yml sets
# its own commands.
#
#   sh /app/docker/start.sh web       gunicorn on $PORT (default 8000)
#   sh /app/docker/start.sh worker    celery worker
#   sh /app/docker/start.sh beat      celery beat (run exactly ONE)
#   sh /app/docker/start.sh browser-worker  celery worker for the browser queue only
#                                    (BROWSER_SCANS=queue; full image, seccomp profile)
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
    browser-worker)
        # Only the browser scanners (BROWSER_SCANS=queue sends them to
        # BROWSER_QUEUE). Needs the full image and Chromium's seccomp profile
        # (docker/chromium-seccomp.json); without it the scanners refuse, they
        # never run Chromium unsandboxed. One page at a time by default.
        exec celery -A mercuryward worker --loglevel=info \
            --queues "${BROWSER_QUEUE:-browser}" \
            --hostname "browser@%h" \
            --concurrency "${CELERY_BROWSER_CONCURRENCY:-1}" \
            --max-tasks-per-child "${CELERY_MAX_TASKS_PER_CHILD:-50}"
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
        echo "unknown role: $role (web, worker, browser-worker, beat, predeploy)" >&2
        exit 2
        ;;
esac
