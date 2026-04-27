#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[preflight] python syntax..."
python3 -m py_compile soarlite.py

echo "[preflight] config sanity..."
python3 - <<'PY'
import yaml
cfg=yaml.safe_load(open("config/config.yaml"))
assert "log_source" in cfg and "path" in cfg["log_source"]
assert "storage" in cfg and "base_dir" in cfg["storage"]
assert "policies" in cfg and "path" in cfg["policies"]
print("[preflight] OK")
PY
