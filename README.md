# SOAR-Lite for Linux

SOAR-Lite for Linux is a host-level policy-driven incident response tool for SSH brute-force detection.

## Features
- Real-time monitoring of /var/log/auth.log
- Policy-driven SSH brute-force detection
- Incident creation and evidence preservation
- Metrics logging for research evaluation
- Persistent runtime state
- systemd service deployment
- Safe response controls with dry-run and allowlist

## Run manually
cd ~/soar-lite
source .venv/bin/activate
python3 soarlite.py --config config/config.yaml --verbose

## Run as service
sudo systemctl start soarlite.service
sudo systemctl status soarlite.service --no-pager

## Research analysis
python3 experiments/analyze_metrics.py
cat data/results.csv
