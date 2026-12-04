#!/bin/sh
# Runs INSIDE the new Debian 12 virtual machine as root. Installs Docker Engine and starts the DLP server.
# NOT executed during development on a Proxmox guest; the same Compose project was checked on Docker Desktop
# (docs/test-report.md). Read it before running.
#
#   sh install-dlp.sh /root/university-dlp-0.5.0-source.zip
#
# Safe to repeat: an existing .env is kept, and without a TLS certificate the server is not started.
set -eu

[ "$(id -u)" -eq 0 ] || { echo 'Run as root' >&2; exit 1; }
SOURCE="${1:?Path to university-dlp-<version>-source.zip}"
[ -f "$SOURCE" ] || { echo "Archive not found: $SOURCE" >&2; exit 1; }
TARGET=/opt/university-dlp
BACKUPS=/secure-backups/university-dlp

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl unzip python3 python3-cryptography qemu-guest-agent
systemctl enable --now qemu-guest-agent || true

if ! command -v docker >/dev/null 2>&1; then
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $VERSION_CODENAME stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

# The archive holds one top-level folder, university-dlp/.
unzip -q -o "$SOURCE" -d /opt
cd "$TARGET"

if [ ! -f .env ]; then
    python3 deployment/init-config.py
fi
chmod 600 .env

if [ ! -f deployment/tls/fullchain.pem ] || [ ! -f deployment/tls/privkey.pem ]; then
    install -d -m 0700 deployment/tls
    echo "Put the certificate chain and the private key trusted by the workstations into:" >&2
    echo "  $TARGET/deployment/tls/fullchain.pem" >&2
    echo "  $TARGET/deployment/tls/privkey.pem" >&2
    echo "then run this script again. The server was NOT started." >&2
    exit 2
fi
chmod 600 deployment/tls/privkey.pem

sh deployment/start-compose.sh

install -d -m 0700 "$BACKUPS"
install -m 0644 deployment/dlp-backup.service deployment/dlp-backup.timer /etc/systemd/system/
install -m 0644 deployment/dlp-maintenance.service deployment/dlp-maintenance.timer /etc/systemd/system/
systemctl daemon-reload
# Enable new backup timers after configuring the off-host key copy and testing a restore.
# Retention deletes data: enable dlp-maintenance.timer only after the retention periods are approved.

echo "Started. Check: curl --cacert <ca.pem> https://<server-name>/api/v1/health"
echo "The administrator password is DLP_ADMIN_PASSWORD in $TARGET/.env; sign in and set up MFA."
echo "Keep a copy of .env and the TLS key outside this machine: without them a database backup cannot be used."
echo "Configure dlp-backup-report and DLP_BACKUP_KEY_FILE, then test and enable dlp-backup.timer as described in the README."
