import json
import statistics
from collections import defaultdict
from pathlib import Path
import csv

METRICS = Path("data/metrics.jsonl")
OUT_CSV = Path("data/results.csv")

def main():
    if not METRICS.exists():
        print("No metrics.jsonl found at data/metrics.jsonl")
        return

    rows = []
    with METRICS.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))

    # group by (policy_id, threshold, window)
    g = defaultdict(list)
    for r in rows:
        key = (r.get("policy_id"), r.get("threshold"), r.get("window_seconds"))
        g[key].append(r)

    results = []
    for (policy_id, threshold, window), items in sorted(g.items()):
        benign = [x for x in items if x.get("label") == "benign"]
        attack = [x for x in items if x.get("label") == "attack"]

        benign_trials = len({x.get("run_id") for x in benign if x.get("run_id")})
        attack_trials = len({x.get("run_id") for x in attack if x.get("run_id")})

        # In this project, an “incident” exists if a row exists, so triggers = number of incidents.
        benign_triggers = len(benign)
        attack_triggers = len(attack)

        fpr = (benign_triggers / benign_trials) if benign_trials else (None)

        attack_lat = [x.get("detect_latency_ms") for x in attack if isinstance(x.get("detect_latency_ms"), int)]
        med_attack_latency = statistics.median(attack_lat) if attack_lat else None

        results.append({
            "policy_id": policy_id,
            "threshold": threshold,
            "window_seconds": window,
            "benign_trials": benign_trials,
            "benign_triggers": benign_triggers,
            "false_positive_rate": fpr,
            "attack_trials": attack_trials,
            "attack_triggers": attack_triggers,
            "median_attack_detect_latency_ms": med_attack_latency,
        })

    # Print summary table
    print("\nRESULTS (grouped by policy_id/threshold/window)")
    print("policy_id | thr | win | benign_trials benign_triggers FPR | attack_trials attack_triggers median_attack_latency_ms")
    for r in results:
        print(
            f"{r['policy_id']} | {r['threshold']} | {r['window_seconds']} | "
            f"{r['benign_trials']} {r['benign_triggers']} {r['false_positive_rate']} | "
            f"{r['attack_trials']} {r['attack_triggers']} {r['median_attack_detect_latency_ms']}"
        )

    # Write CSV
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()) if results else [])
        if results:
            w.writeheader()
            w.writerows(results)

    print(f"\nWrote CSV: {OUT_CSV}")

if __name__ == "__main__":
    main()
