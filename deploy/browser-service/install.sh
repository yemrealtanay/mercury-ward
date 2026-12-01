#!/bin/sh
# One-time setup of the browser service server (Ubuntu 24.04 LTS, amd64).
# Run as root from the cloned repository, see docs/deploy-browser-service.md:
#
#   sudo git clone https://github.com/yemrealtanay/mercury-ward.git /opt/mercury-ward
#   sudo sh /opt/mercury-ward/deploy/browser-service/install.sh
#
# Installs Docker (Ubuntu packages) and the timer that keeps the service on
# the same commit as main. It does not start the service; the guide does that.
set -eu

REPO_DIR=/opt/mercury-ward

if [ "$(id -u)" != "0" ]; then
    echo "run as root (sudo)" >&2; exit 1
fi
if [ "$(dpkg --print-architecture)" != "amd64" ]; then
    echo "amd64 only: Chrome for Testing has no Linux arm64 build" >&2; exit 1
fi
. /etc/os-release
if [ "${VERSION_CODENAME:-}" != "noble" ]; then
    echo "written for Ubuntu 24.04 (noble), found ${VERSION_CODENAME:-unknown}" >&2; exit 1
fi
if [ ! -f "$REPO_DIR/deploy/browser-service/compose.yml" ]; then
    echo "clone the repository to $REPO_DIR first" >&2; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git docker.io docker-compose-v2

systemctl enable --now docker

# Keep the service on the green commit of origin/main (checked every 10 minutes).
install -m 0644 "$REPO_DIR/deploy/browser-service/systemd/mw-browser-update.service" /etc/systemd/system/
install -m 0644 "$REPO_DIR/deploy/browser-service/systemd/mw-browser-update.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable mw-browser-update.timer

echo
echo "Installed. Next (docs/deploy-browser-service.md):"
echo "  1. create $REPO_DIR/deploy/browser-service/.env"
echo "  2. sh $REPO_DIR/deploy/browser-service/update.sh --force"
echo "  3. systemctl start mw-browser-update.timer"
