"""Podsumowuje jedną próbę. Brak danych oznacza próbę nieważną, a nie poprawny wynik."""
import argparse
import csv
import json
import statistics
from collections import Counter
from pathlib import Path


def records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def summarize(folder):
    trial = json.loads((folder / "trial.json").read_text())
    alerts = records(folder / "alerts.jsonl")
    events = records(folder / "events.jsonl")
    truth = records(folder / "ground-truth.jsonl")
    health = records(folder / "health.jsonl")
    variant = trial["variant"]

    known = {e["event_id"] for e in events}
    missing = sorted({i for a in alerts for i in a["evidence_ids"]} - known)
    problems = []
    if (folder / "resources.error").exists():
        problems.append("resource_measurement_failed")
    if variant != "V0":
        if not events or not health:
            problems.append("missing_events_or_health")
        if any(h["loss_epoch"] or h["context_error"] for h in health):
            problems.append("loss_or_context_error")
        if missing:
            problems.append("missing_alert_evidence")
    if trial["expected_r4"] and not any(t["operation"].startswith("openat") and t["result"] >= 0 for t in truth):
        problems.append("positive_scenario_did_not_open_file")

    rules = Counter(a["rule_id"] for a in alerts)
    return dict(
        trial=trial["case"],
        variant=variant,
        technically_valid=not problems,
        problems=problems,
        alerts=dict(rules),
        event_count=len(events),
        truth_operations=len(truth),
        classification=None if problems else classify(variant, rules, trial["expected_r4"]),
        criterion="any R1-R3" if variant == "V2" else "R4",
        elapsed_seconds=trial["elapsed_seconds"],
        resources=resources(folder / "resources.csv", trial),
        missing_evidence_ids=missing,
        r4_latency_ms=[(a["detected_mono_ns"] - a["event_mono_ns"]) / 1e6 for a in alerts if a["rule_id"] == "R4"])


def classify(variant, rules, expected):
    if variant in ("V0", "V1"):
        return None  # te warianty niczego nie wykrywają
    # V2 nie zna R4, więc za wykrycie sekwencji uznajemy dowolne pojedyncze naruszenie.
    detected = any(rules[r] for r in ("R1", "R2", "R3")) if variant == "V2" else rules["R4"] > 0
    if expected:
        return "TP" if detected else "FN"
    return "FP" if detected else "TN"


def resources(path, trial):
    if not path.exists():
        return {}
    with path.open() as f:
        rows = [r for r in csv.DictReader(f) if trial["started_ns"] <= int(r["mono_ns"]) <= trial["finished_ns"]]
    result = {}
    for name in ("host_cpu_percent", "agent_cpu_percent", "agent_rss_bytes", "lab_memory_bytes", "wazuh_memory_bytes"):
        values = [float(r[name]) for r in rows if r[name]]
        result[name] = dict(median=statistics.median(values), maximum=max(values), samples=len(values)) if values else None
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    text = json.dumps(summarize(folder), indent=2)
    (folder / "summary.json").write_text(text + "\n")
    print(text)
