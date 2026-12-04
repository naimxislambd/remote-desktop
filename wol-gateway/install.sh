#!/bin/bash
# MyControl WoL gateway — install script for Debian / Raspberry Pi OS.
#
# Installs the gateway to /opt/mycontrol-wol, creates a dedicated
# non-root user `mycontrol`, installs the systemd unit
# mycontrol-wol.service, and enables it (LAN-only, port 18742).
#
# Usage:
#   sudo ./install.sh                 # install + enable + start
#   sudo ./install.sh --no-start      # install + enable, do not start yet
#
# After installing you MUST, before the gateway can wake anything:
#   1. cp /opt/mycontrol-wol/config.example.json /opt/mycontrol-wol/config.json
#      (install.sh does this for you if config.json does not exist yet)
#      and edit it: your desktop's real name / MAC / broadcast / IP.
#   2. sudo -u mycontrol python3 /opt/mycontrol-wol/gateway.py \
#        --config /opt/mycontrol-wol/config.json --add-device
#      and copy the printed device_id + secret into the Android app.
#   3. sudo systemctl restart mycontrol-wol
#
# NEVER port-forward TCP 18742 or UDP 9 on your router. Remote access
# is via VPN (WireGuard / Tailscale) onto the LAN, or via an
# authenticated reverse proxy you operate — never a raw port forward.
set -euo pipefail

INSTALL_DIR="/opt/mycontrol-wol"
SERVICE_USER="mycontrol"
SERVICE_FILE="mycontrol-wol.service"
START=1

for arg in "$@"; do
  case "$arg" in
    --no-start) START=0 ;;
    -h|--help)
      echo "Usage: sudo ./install.sh [--no-start]"
      exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 1 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The shared protocol library lives one level up from this folder in the
# project tree (../shared/power_protocol.py); installed copies go to
# $INSTALL_DIR/shared/ so gateway.py finds it.
SHARED_SRC="$(cd "$SCRIPT_DIR/.." && pwd)/shared/power_protocol.py"
if [ ! -f "$SCRIPT_DIR/gateway.py" ] || [ ! -f "$SHARED_SRC" ]; then
  echo "gateway.py or ../shared/power_protocol.py not found next to install.sh" >&2
  exit 1
fi

echo "==> Installing packages (python3, openssl, iproute2 for ARP checks)..."
apt-get update -qq
apt-get install -y -qq python3 openssl iproute2 iputils-ping procps >/dev/null

echo "==> Creating user '$SERVICE_USER' (system user, no login)..."
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

echo "==> Installing files to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR/shared"
install -m 0755 "$SCRIPT_DIR/gateway.py" "$INSTALL_DIR/gateway.py"
install -m 0644 "$SHARED_SRC" "$INSTALL_DIR/shared/power_protocol.py"
install -m 0644 "$SCRIPT_DIR/config.example.json" "$INSTALL_DIR/config.example.json"
install -m 0644 "$SCRIPT_DIR/README.md" "$INSTALL_DIR/README.md" 2>/dev/null || true
if [ ! -f "$INSTALL_DIR/config.json" ]; then
  install -m 0640 "$SCRIPT_DIR/config.example.json" "$INSTALL_DIR/config.json"
  echo "    (created $INSTALL_DIR/config.json from the example — EDIT IT: real MAC/IP)"
fi
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
chmod 0750 "$INSTALL_DIR"

echo "==> Installing systemd unit $SERVICE_FILE..."
install -m 0644 "$SCRIPT_DIR/$SERVICE_FILE" "/etc/systemd/system/$SERVICE_FILE"
systemctl daemon-reload
systemctl enable mycontrol-wol.service

if [ "$START" -eq 1 ]; then
  echo "==> Starting mycontrol-wol..."
  systemctl restart mycontrol-wol.service || true
  systemctl status mycontrol-wol.service --no-pager || true
fi

cat <<EOF

Done. Next steps (required):
  1. Edit $INSTALL_DIR/config.json — real desktop name, MAC, broadcast, IP.
  2. Generate a pairing credential:
       sudo -u $SERVICE_USER python3 $INSTALL_DIR/gateway.py \\
         --config $INSTALL_DIR/config.json --add-device
     Copy the printed device_id + secret into the Android app (once).
  3. sudo systemctl restart mycontrol-wol
  4. Check: curl -k https://<gateway-lan-ip>:18742/api/v1/health
     (expect {"status": "ok", ...}; -k because the cert is self-signed)
  5. Test wake from the Android app on the LAN first, then via VPN.
     NEVER port-forward TCP 18742 or UDP 9.
EOF
