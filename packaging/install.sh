#!/usr/bin/env bash
set -euo pipefail

USER_NAME="${SUDO_USER:-$USER}"
HOME_DIR="$(getent passwd "$USER_NAME" | cut -d: -f6)"
PROJ_DIR="$HOME_DIR/soar-lite"

echo "[install] user=$USER_NAME home=$HOME_DIR"
echo "[install] project=$PROJ_DIR"

if [ ! -d "$PROJ_DIR" ]; then
  echo "[install] ERROR: $PROJ_DIR not found"
  exit 1
fi

# Update service file paths dynamically
SERVICE_SRC="$PROJ_DIR/packaging/soarlite.service"
SERVICE_DST="/etc/systemd/system/soarlite.service"

tmp="$(mktemp)"
sed \
  -e "s|/home/devang|$HOME_DIR|g" \
  -e "s|User=devang|User=$USER_NAME|g" \
  -e "s|Group=devang|Group=$USER_NAME|g" \
  "$SERVICE_SRC" > "$tmp"

sudo cp "$tmp" "$SERVICE_DST"
rm -f "$tmp"

sudo systemctl daemon-reload
sudo systemctl enable --now soarlite.service

echo "[install] Installed and started soarlite.service"
sudo systemctl status soarlite.service --no-pager
