#!/usr/bin/env bash
# Remove the service (the /opt/dashmon directory and its data are NOT deleted)
[ "$EUID" -eq 0 ] || { echo "Please run with sudo"; exit 1; }
systemctl disable --now dashmon 2>/dev/null
systemctl disable --now harmony-monitor 2>/dev/null
rm -f /etc/systemd/system/dashmon.service /etc/systemd/system/harmony-monitor.service
systemctl daemon-reload
echo "Service removed. Data remains in /opt/dashmon/data"
