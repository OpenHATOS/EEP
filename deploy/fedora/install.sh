#!/usr/bin/env bash
set -euo pipefail

# Runs inside the target Fedora Workstation 45 VM (never on the dev workstation).
if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root inside the Fedora 45 VM." >&2
    exit 1
fi

BIN_DIR="${1:-/tmp/eep-bins}"
mkdir -p /etc/systemd/resolved.conf.d /var/lib/eep /run/eep /usr/share/polkit-1/actions
chown root:root /var/lib/eep
chmod 0700 /var/lib/eep
install -m 0755 "${BIN_DIR}/eep-service" /usr/local/bin/eep-service
install -m 0755 "${BIN_DIR}/eep-cli" /usr/local/bin/eep-cli
install -m 0755 "${BIN_DIR}/eep-gui" /usr/local/bin/eep-gui
install -m 0644 "${BIN_DIR}/eep-service.service" /etc/systemd/system/eep-service.service
install -m 0644 "${BIN_DIR}/eep-gui.desktop" /usr/share/applications/eep-gui.desktop
install -m 0644 "${BIN_DIR}/org.openhatos.eep.policy" /usr/share/polkit-1/actions/org.openhatos.eep.policy
if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /usr/local/bin/eep-service /usr/local/bin/eep-cli /usr/local/bin/eep-gui /etc/systemd/system/eep-service.service /usr/share/polkit-1/actions/org.openhatos.eep.policy || true
fi

systemctl daemon-reload
systemctl enable --now eep-service.service
