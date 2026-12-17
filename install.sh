#!/usr/bin/env bash
# Installs netwatch as a background service that starts on boot.
# Usage:  sudo ./install.sh            (add --ookla to also install Ookla's speedtest CLI)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo ./install.sh"; exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_USER="${SUDO_USER:-root}"
PY="$(command -v python3 || true)"

[ -n "$PY" ] || { echo "python3 not found. Install it: sudo apt install python3"; exit 1; }

if ! command -v ping >/dev/null || ! command -v ip >/dev/null; then
  echo "Installing ping / ip ..."
  if command -v apt-get >/dev/null; then apt-get install -y iputils-ping iproute2
  elif command -v dnf >/dev/null; then dnf install -y iputils iproute
  elif command -v pacman >/dev/null; then pacman -S --noconfirm iputils iproute2
  else echo "Please install 'ping' and 'ip' with your package manager."; exit 1; fi
fi

if [ "${1:-}" = "--ookla" ]; then
  # Official Ookla binary, downloaded directly (no piping scripts into a shell)
  case "$(uname -m)" in
    x86_64) ARCH=x86_64 ;; aarch64|arm64) ARCH=aarch64 ;; armv7l) ARCH=armhf ;; i?86) ARCH=i386 ;;
    *) echo "Unknown CPU type $(uname -m) - see https://www.speedtest.net/apps/cli"; exit 1 ;;
  esac
  URL="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-$ARCH.tgz"
  TMP="$(mktemp -d)"
  echo "Downloading Ookla speedtest CLI: $URL"
  curl -fsSL "$URL" -o "$TMP/ookla.tgz"
  tar -xzf "$TMP/ookla.tgz" -C "$TMP" speedtest
  install -m 755 "$TMP/speedtest" /usr/local/bin/speedtest
  rm -rf "$TMP"
  echo "Installed: $(/usr/local/bin/speedtest --version | head -1)"
fi

mkdir -p "$DIR/data"
chown -R "$RUN_USER" "$DIR/data"

echo "Checking that $RUN_USER can ping ..."
if ! sudo -u "$RUN_USER" ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
  echo "  (warning: test ping failed - either the internet is down right now, or ping needs permissions)"
fi

cat > /etc/systemd/system/netwatch.service <<EOF
[Unit]
Description=netwatch - internet dropout and speed monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$RUN_USER
WorkingDirectory=$DIR
ExecStart=$PY "$DIR/netwatch.py" run
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable netwatch.service
systemctl restart netwatch.service
echo "Starting ... (checking it stays up for 8 seconds)"
sleep 8
if ! systemctl is-active --quiet netwatch.service || [ "$(systemctl show -p NRestarts --value netwatch.service)" != "0" ]; then
  echo
  echo "❌ netwatch did NOT start properly. Recent log:"
  journalctl -u netwatch.service -n 25 --no-pager
  echo
  echo "Copy the log above when asking for help."
  exit 1
fi

cat <<EOF

✅ netwatch is running and will start automatically on boot.

  See a quick summary:     python3 "$DIR/netwatch.py" status
  Open the report:         xdg-open "$DIR/data/report.html"   (refreshes after each speed test)
  Rebuild report now:      python3 "$DIR/netwatch.py" report --days 30
  Live log:                journalctl -u netwatch -f

Tip: stop this PC from sleeping, or it can't watch the connection:
  sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
EOF
