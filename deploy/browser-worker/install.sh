#!/bin/sh
# One-time setup of the browser worker server (Ubuntu 24.04 LTS, amd64).
# Run as root from the cloned repository, see docs/deploy-browser-worker.md:
#
#   sudo git clone https://github.com/yemrealtanay/mercury-ward.git /opt/mercury-ward
#   sudo sh /opt/mercury-ward/deploy/browser-worker/install.sh
#
# Installs Docker (Ubuntu packages) and Tailscale (Tailscale's apt repository),
# and the timer that keeps the worker on the same commit as main. It does not
# start the worker and does not join the tailnet; the guide does that.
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
if [ ! -f "$REPO_DIR/deploy/browser-worker/compose.yml" ]; then
    echo "clone the repository to $REPO_DIR first" >&2; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git docker.io docker-compose-v2

# Tailscale from its own signed apt repository (no piped install script).
install -d -m 0755 /usr/share/keyrings
curl -fsSL --proto '=https' --tlsv1.2 \
    https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg \
    -o /usr/share/keyrings/tailscale-archive-keyring.gpg
curl -fsSL --proto '=https' --tlsv1.2 \
    https://pkgs.tailscale.com/stable/ubuntu/noble.tailscale-keyring.list \
    -o /etc/apt/sources.list.d/tailscale.list
apt-get update
apt-get install -y --no-install-recommends tailscale

systemctl enable --now docker
systemctl enable --now tailscaled

# Keep the worker on the commit of origin/main (checked every 10 minutes).
install -m 0644 "$REPO_DIR/deploy/browser-worker/systemd/mw-browser-update.service" /etc/systemd/system/
install -m 0644 "$REPO_DIR/deploy/browser-worker/systemd/mw-browser-update.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable mw-browser-update.timer

echo
echo "Installed. Next (docs/deploy-browser-worker.md):"
echo "  1. tailscale up --ssh"
echo "  2. create $REPO_DIR/deploy/browser-worker/.env"
echo "  3. sh $REPO_DIR/deploy/browser-worker/update.sh --force"
echo "  4. systemctl start mw-browser-update.timer"
