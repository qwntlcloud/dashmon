#!/usr/bin/env bash
# Install Dashmon as a systemd service (Ubuntu/Debian). Run: sudo ./install-service.sh
set -e
[ "$EUID" -eq 0 ] || { echo "Please run with sudo"; exit 1; }
command -v node >/dev/null && command -v npm >/dev/null || { echo "Node.js 18+ and npm are required (sudo apt install nodejs npm)"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"; APP=/opt/dashmon
systemctl disable --now harmony-monitor 2>/dev/null || true
rm -f /etc/systemd/system/harmony-monitor.service
mkdir -p "$APP"
tar -C "$SRC" --exclude=./node_modules --exclude=./data --exclude=./.env -cf - . | tar -C "$APP" -xf -
if [ -d "$SRC/data" ] && [ ! -d "$APP/data" ]; then cp -a "$SRC/data" "$APP/data"; fi
if [ ! -d "$APP/data" ] && [ -d "/opt/harmony-monitor/data" ]; then cp -a "/opt/harmony-monitor/data" "$APP/data"; fi
[ -f "$APP/.env" ] || cp "$APP/.env.example" "$APP/.env"
id -u dashmon >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d "$APP" dashmon
if ! (cd "$APP" && npm install --omit=dev --no-audit --no-fund); then
  echo "SQLite module build failed. Installing build-essential, then retrying..."
  apt-get install -y build-essential python3 && (cd "$APP" && npm install --omit=dev --no-audit --no-fund)
fi
mkdir -p "$APP/data"; chown -R dashmon:dashmon "$APP"; chmod 600 "$APP/.env"
cat > /etc/systemd/system/dashmon.service <<UNIT
[Unit]
Description=Dashmon Network Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dashmon
WorkingDirectory=$APP
EnvironmentFile=-$APP/.env
ExecStart=$(command -v node) server.js
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=$APP/data

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable dashmon
systemctl restart dashmon
echo "Done. Open http://SERVER-IP:$(grep -E '^PORT=' "$APP/.env" | cut -d= -f2 | grep . || echo 8888)"
echo "Status: systemctl status dashmon | Logs: journalctl -u dashmon -f | Config: $APP/.env"
echo "Open the URL above and create the first admin account on the setup page."
