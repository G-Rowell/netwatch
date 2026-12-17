#!/usr/bin/env bash
# Stops and removes the netwatch service. Your data/ folder is kept.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Please run with sudo:  sudo ./uninstall.sh"; exit 1; fi
systemctl disable --now netwatch.service 2>/dev/null || true
rm -f /etc/systemd/system/netwatch.service
systemctl daemon-reload
echo "netwatch service removed. Data is still in $(cd "$(dirname "$0")" && pwd)/data"
