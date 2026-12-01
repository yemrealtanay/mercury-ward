#!/bin/sh
# Bring the browser service to the current commit of origin/main.
#
#   sh /opt/mercury-ward/deploy/browser-service/update.sh          # only if main moved
#   sh /opt/mercury-ward/deploy/browser-service/update.sh --force  # rebuild anyway
#
# Run by mw-browser-update.timer every 10 minutes, so the service runs the same
# code as the Railway services shortly after every deploy of main. The
# repository directory is a deploy checkout: local changes are discarded.
set -eu

REPO_DIR=/opt/mercury-ward
BRANCH="${MW_BRANCH:-main}"
cd "$REPO_DIR"

git fetch --quiet origin "$BRANCH"
current="$(git rev-parse HEAD)"
target="$(git rev-parse "origin/$BRANCH")"

if [ "$current" = "$target" ] && [ "${1:-}" != "--force" ]; then
    exit 0
fi

# Railway deploys a commit of main only after its CI is green ("Wait for CI").
# Follow the same rule, so this service never runs code Railway refused.
# Public repository: GitHub's API needs no token (60 requests an hour).
REPO_SLUG="${MW_REPO_SLUG:-yemrealtanay/mercury-ward}"
if [ "${1:-}" != "--force" ]; then
    ci="$(curl -fsS --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$REPO_SLUG/commits/$target/check-runs?per_page=100" \
        | python3 -c '
import json, sys
runs = json.load(sys.stdin).get("check_runs", [])
if not runs or any(r["status"] != "completed" for r in runs):
    print("pending")
elif all(r["conclusion"] in ("success", "skipped", "neutral") for r in runs):
    print("green")
else:
    print("failed")
')" || ci="unknown"
    if [ "$ci" != "green" ]; then
        echo "browser service: $target not deployed yet (CI $ci)"
        exit 0
    fi
fi

echo "browser service: $current -> $target"
git checkout --quiet --detach "$target"

cd "$REPO_DIR/deploy/browser-service"
if [ ! -f .env ]; then
    echo "missing $REPO_DIR/deploy/browser-service/.env" >&2; exit 1
fi
docker compose build --pull
docker compose up -d --remove-orphans
docker image prune -f > /dev/null
echo "browser service now on $(git -C "$REPO_DIR" rev-parse --short HEAD)"
