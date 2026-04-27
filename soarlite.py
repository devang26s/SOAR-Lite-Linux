#!/usr/bin/env python3
"""
SOAR-Lite for Linux
Phase 2: Policy-driven detection
Phase 3: Metrics + labels for research runs
Block 4A: Persistence (state.json) so restart doesn't reset cooldown/history

Outputs:
- Incidents: <base_dir>/incidents/<incident_id>/
- Metrics log: <base_dir>/metrics.jsonl
- State: <base_dir>/state.json
"""

import os
import re
import time
import json
import yaml
import ipaddress
import hashlib
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque
from typing import Dict, Deque, Tuple, List, Any, Optional


# Ubuntu auth.log example:
# 2026-02-13T11:52:10.659498-05:00 host sshd[pid]: Failed password for invalid user random from 127.0.0.1 port 60788 ssh2
FAILED_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}T[0-9:.]+[+-]\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+'
    r'Failed password for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+'
    r'from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)\s+ssh2'
)


# -------------------------
# Helpers
# -------------------------

def ensure_dir(p: str) -> None:
    os.makedirs(p, exist_ok=True)


def load_yaml(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def parse_ts(ts: str) -> datetime:
    """Parse ISO8601 timestamp with timezone to UTC datetime."""
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def follow_file(path: str):
    """Tail -F style follower (handles rotation by inode change)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        inode = os.fstat(f.fileno()).st_ino

        while True:
            line = f.readline()
            if line:
                yield line.rstrip("\n")
                continue

            time.sleep(0.2)

            # rotation check
            try:
                st = os.stat(path)
                if st.st_ino != inode:
                    f.close()
                    f = open(path, "r", encoding="utf-8", errors="replace")
                    inode = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                time.sleep(1.0)


def ip_in_cidrs(ip: str, cidrs: List[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for c in cidrs:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
    except Exception:
        return False
    return False


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()


def run_cmd(cmd: List[str], timeout: int = 10) -> Tuple[int, str]:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=timeout, text=True)
        return 0, out
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output
    except Exception as e:
        return 99, str(e)


def append_jsonl(path: str, obj: Dict[str, Any]) -> None:
    ensure_dir(os.path.dirname(path) or ".")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")


# -------------------------
# Persistence (Block 4A)
# -------------------------

def state_path(base_dir: str) -> str:
    return os.path.join(base_dir, "state.json")


def load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def save_state_atomic(path: str, obj: dict) -> None:
    d = os.path.dirname(path) or "."
    ensure_dir(d)
    fd, tmp = tempfile.mkstemp(prefix=".state.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except Exception:
            pass


def dt_to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def iso_to_dt(s: str) -> datetime:
    try:
        return datetime.fromisoformat(s).astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


# -------------------------
# Evidence + Response Actions
# -------------------------

def make_evidence_bundle(incident_dir: str, since_utc: datetime) -> None:
    ensure_dir(incident_dir)
    evidence_dir = os.path.join(incident_dir, "evidence")
    ensure_dir(evidence_dir)

    cmds = {
        "journal_ssh.txt": ["journalctl", "-u", "ssh.service", "--since", since_utc.isoformat(), "--no-pager"],
        "ss_tulpn.txt": ["ss", "-tulpn"],
        "ps_auxf.txt": ["ps", "auxf"],
        "last_20.txt": ["last", "-n", "20"],
        "auth_tail.txt": ["bash", "-lc", "tail -n 120 /var/log/auth.log"],
    }

    for filename, cmd in cmds.items():
        rc, out = run_cmd(cmd)
        with open(os.path.join(evidence_dir, filename), "w", encoding="utf-8") as f:
            f.write(f"# cmd: {' '.join(cmd)}\n# rc: {rc}\n\n")
            f.write(out)

    tar_path = os.path.join(incident_dir, "evidence.tar.gz")
    rc, out = run_cmd(["tar", "-czf", tar_path, "-C", incident_dir, "evidence"])
    if rc != 0:
        with open(os.path.join(incident_dir, "evidence_error.txt"), "w", encoding="utf-8") as f:
            f.write(out)

    rc, out = run_cmd(["sha256sum", tar_path])
    with open(os.path.join(incident_dir, "evidence_sha256.txt"), "w", encoding="utf-8") as f:
        f.write(out)


def ensure_nft_base(dry_run: bool) -> None:
    """
    Creates nftables objects if dry_run=False.
    Rollback: sudo nft delete table inet soarlite
    """
    cmds = [
        ["sudo", "nft", "add", "table", "inet", "soarlite"],
        ["sudo", "nft", "add", "set", "inet", "soarlite", "blocked_ssh",
         "{", "type", "ipv4_addr", ";", "flags", "interval", ";", "}"],
        ["sudo", "nft", "add", "chain", "inet", "soarlite", "input",
         "{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "accept", ";", "}"],
        ["sudo", "nft", "add", "rule", "inet", "soarlite", "input",
         "ip", "saddr", "@blocked_ssh", "tcp", "dport", "22", "drop"],
    ]

    if dry_run:
        return

    for c in cmds:
        rc, out = run_cmd(c, timeout=5)
        if rc != 0 and ("exists" not in out.lower()) and ("File exists" not in out):
            raise RuntimeError(f"nft setup failed: {' '.join(c)}\n{out}")


def block_ip_nft(ip: str, dry_run: bool) -> Dict[str, Any]:
    ensure_nft_base(dry_run=dry_run)
    cmd = ["sudo", "nft", "add", "element", "inet", "soarlite", "blocked_ssh", "{", ip, "}"]
    if dry_run:
        return {"action": "block_ip_nft", "ip": ip, "dry_run": True, "cmd": " ".join(cmd)}
    rc, out = run_cmd(cmd, timeout=5)
    ok = (rc == 0) or ("exists" in out.lower())
    return {"action": "block_ip_nft", "ip": ip, "dry_run": False, "ok": ok, "output": out.strip()}


# -------------------------
# Policies
# -------------------------

def load_policies(path: str) -> List[dict]:
    doc = load_yaml(path)
    return doc.get("policies", []) or []


def match_policies(policies: List[dict], event_type: str) -> List[dict]:
    matched = []
    for p in policies:
        if not p.get("enabled", True):
            continue
        m = p.get("match", {}) or {}
        if m.get("event_type") == event_type:
            matched.append(p)
    return matched


# -------------------------
# Parsing
# -------------------------

@dataclass
class FailedEvent:
    ts: datetime
    ip: str
    user: str
    invalid_user: bool
    port: int
    raw: str


def parse_failed(line: str) -> Optional[FailedEvent]:
    m = FAILED_RE.match(line)
    if not m:
        return None
    ts = parse_ts(m.group("ts"))
    ip = m.group("ip")
    user = m.group("user")
    invalid_user = (m.group("invalid") is not None)
    port = int(m.group("port"))
    return FailedEvent(ts=ts, ip=ip, user=user, invalid_user=invalid_user, port=port, raw=line)


# -------------------------
# Main
# -------------------------

def main() -> None:
    import argparse

    ap = argparse.ArgumentParser(description="SOAR-Lite: policy-driven SSH burst + metrics + persistence")
    ap.add_argument("--config", required=True, help="Path to YAML config")
    ap.add_argument("--verbose", action="store_true", help="Print matched events and rolling counts")
    ap.add_argument("--run-id", default="", help="Optional run identifier (e.g., T5_W60_trial01)")
    ap.add_argument("--label", default="", choices=["", "benign", "attack"], help="Experiment label for this run")
    args = ap.parse_args()

    cfg = load_yaml(args.config)

    log_path = cfg["log_source"]["path"]
    base_dir = cfg["storage"]["base_dir"]
    ensure_dir(base_dir)
    incidents_root = os.path.join(base_dir, "incidents")
    ensure_dir(incidents_root)

    metrics_path = os.path.join(base_dir, "metrics.jsonl")
    st_path = state_path(base_dir)

    allowlist = cfg.get("safety", {}).get("action_allowlist_cidrs", [])
    dry_run = bool(cfg.get("actions", {}).get("dry_run", True))

    pol_path = cfg.get("policies", {}).get("path")
    if not pol_path:
        raise SystemExit("Missing policies.path in config.yaml")
    policies = load_policies(pol_path)

    print(f"[soarlite] following {log_path}")
    print(f"[soarlite] policies loaded: {len(policies)} dry_run={dry_run}")
    print(f"[soarlite] metrics={metrics_path} state={st_path} label={args.label or 'n/a'} run_id={args.run_id or 'n/a'}")

    # Restore state
    st = load_state(st_path)

    buckets: Dict[Tuple[str, str], Deque[datetime]] = defaultdict(deque)  # (policy_id, ip) -> timestamps
    last_trigger: Dict[Tuple[str, str], datetime] = {}                   # (policy_id, ip) -> last incident time

    for k, v in (st.get("last_trigger", {}) or {}).items():
        if "|" not in k:
            continue
        pol_id, ip = k.split("|", 1)
        last_trigger[(pol_id, ip)] = iso_to_dt(v)

    for k, arr in (st.get("buckets", {}) or {}).items():
        if "|" not in k:
            continue
        pol_id, ip = k.split("|", 1)
        dq = buckets[(pol_id, ip)]
        for ts in (arr or []):
            dq.append(iso_to_dt(ts))

    event_type = "ssh_failed_password_burst"

    for line in follow_file(log_path):
        ev = parse_failed(line)
        if not ev:
            continue

        candidates = match_policies(policies, event_type)
        if not candidates:
            continue

        for pol in candidates:
            pol_id = pol.get("id", "UNKNOWN")
            m = pol.get("match", {}) or {}
            threshold = int(m.get("threshold", 5))
            window_sec = int(m.get("window_seconds", 120))
            cooldown_sec = int(m.get("cooldown_seconds", 300))
            action_list = pol.get("actions", []) or []

            key = (pol_id, ev.ip)
            dq = buckets[key]
            dq.append(ev.ts)

            cutoff = ev.ts - timedelta(seconds=window_sec)
            while dq and dq[0] < cutoff:
                dq.popleft()

            count = len(dq)
            first_seen = dq[0] if dq else ev.ts

            if args.verbose:
                print(f"[EVENT] {ev.ts.isoformat()} policy={pol_id} ip={ev.ip} user={ev.user} count={count}/{threshold}")

            lt = last_trigger.get(key)
            if lt and (ev.ts - lt).total_seconds() < cooldown_sec:
                continue

            if count < threshold:
                continue

            # Trigger
            last_trigger[key] = ev.ts
            triggered_utc = ev.ts
            detect_latency_ms = int((triggered_utc - first_seen).total_seconds() * 1000)

            incident_id = f"{event_type}-{pol_id}-{ev.ts.strftime('%Y%m%dT%H%M%SZ')}-{ev.ip.replace('.', '-')}"
            incident_dir = os.path.join(incidents_root, incident_id)
            ensure_dir(incident_dir)

            incident = {
                "incident_id": incident_id,
                "type": event_type,
                "policy_id": pol_id,
                "created_utc": triggered_utc.isoformat(),
                "source_ip": ev.ip,
                "username_sample": ev.user,
                "invalid_user_seen": ev.invalid_user,
                "failed_count_in_window": count,
                "window_seconds": window_sec,
                "cooldown_seconds": cooldown_sec,
                "raw_hash": sha256_text(ev.raw),
                "actions": [],
                "metrics": {
                    "run_id": args.run_id,
                    "label": args.label,
                    "first_seen_utc": first_seen.isoformat(),
                    "triggered_utc": triggered_utc.isoformat(),
                    "detect_latency_ms": detect_latency_ms,
                    "evidence_time_ms": None,
                    "containment_time_ms": None,
                },
            }

            with open(os.path.join(incident_dir, "trigger_event.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "ts_utc": ev.ts.isoformat(),
                        "ip": ev.ip,
                        "user": ev.user,
                        "invalid_user": ev.invalid_user,
                        "port": ev.port,
                        "raw": ev.raw,
                    },
                    f,
                    indent=2,
                )

            # Evidence action
            evidence_time_ms = None
            if "evidence_bundle" in action_list:
                t0 = time.time()
                since = ev.ts - timedelta(seconds=window_sec)
                make_evidence_bundle(incident_dir, since_utc=since)
                evidence_time_ms = int((time.time() - t0) * 1000)
                incident["actions"].append({"action": "evidence_bundle", "ok": True, "time_ms": evidence_time_ms})
                incident["metrics"]["evidence_time_ms"] = evidence_time_ms

            # Containment action
            containment_time_ms = None
            block_status = "not_requested"
            block_reason = ""
            if "block_ip_nft" in action_list:
                if ip_in_cidrs(ev.ip, allowlist):
                    block_status = "skipped"
                    block_reason = "action_allowlist"
                    incident["actions"].append({"action": "block_ip_nft", "skipped": True, "reason": block_reason})
                else:
                    t0 = time.time()
                    res = block_ip_nft(ev.ip, dry_run=dry_run)
                    containment_time_ms = int((time.time() - t0) * 1000)
                    res["time_ms"] = containment_time_ms
                    incident["actions"].append(res)
                    incident["metrics"]["containment_time_ms"] = containment_time_ms
                    block_status = "dry_run" if dry_run else "attempted"
            else:
                block_status = "not_in_policy"

            # Write incident
            if "write_incident" in action_list:
                with open(os.path.join(incident_dir, "incident.json"), "w", encoding="utf-8") as f:
                    json.dump(incident, f, indent=2)

            # Metrics record (JSONL)
            metrics_row = {
                "run_id": args.run_id,
                "label": args.label,
                "incident_id": incident_id,
                "policy_id": pol_id,
                "event_type": event_type,
                "created_utc": triggered_utc.isoformat(),
                "first_seen_utc": first_seen.isoformat(),
                "source_ip": ev.ip,
                "username_sample": ev.user,
                "invalid_user_seen": ev.invalid_user,
                "failed_count_in_window": count,
                "threshold": threshold,
                "window_seconds": window_sec,
                "cooldown_seconds": cooldown_sec,
                "detect_latency_ms": detect_latency_ms,
                "evidence_time_ms": evidence_time_ms,
                "containment_time_ms": containment_time_ms,
                "dry_run": dry_run,
                "block_status": block_status,
                "block_reason": block_reason,
            }
            append_jsonl(metrics_path, metrics_row)

            # Save state after trigger (cooldown + recent timestamps)
            state_out = {"last_trigger": {}, "buckets": {}}
            for (pid, ip), tstamp in last_trigger.items():
                state_out["last_trigger"][f"{pid}|{ip}"] = dt_to_iso(tstamp)

            MAX_TS = 50
            for (pid, ip), dq2 in buckets.items():
                state_out["buckets"][f"{pid}|{ip}"] = [dt_to_iso(x) for x in list(dq2)[-MAX_TS:]]

            save_state_atomic(st_path, state_out)

            print(f"[INCIDENT] {incident_id} ip={ev.ip} policy={pol_id} count={count} (saved: {incident_dir})")


if __name__ == "__main__":
    main()
