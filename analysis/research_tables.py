"""Oblicza tabele CSV z zapisów prób. Działa także na skopiowanych danych, bez sensora i Dockera."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from resources import host_load
from summary import records

OPEN, CONNECT = 4, 5
SYSCALLS = {"openat": 257, "openat2": 437}


def build(report, runs):
    functional, completeness, latency = functional_tables(report, runs)
    performance = performance_table(report, runs)
    write_csv(report / "functional.csv", functional)
    write_csv(report / "completeness.csv", completeness)
    write_csv(report / "latency.csv", [dict(r4_latency_ms=value) for value in latency])
    write_csv(report / "performance.csv", performance)

    classification = defaultdict(Counter)
    for row in functional:
        classification[row["variant"]][row["classification"] if row["valid"] else "INVALID"] += 1
    result = dict(
        classification={variant: dict(counts) for variant, counts in classification.items()},
        functional_trials=len(completeness),
        completeness={key: sum(row[key] for row in completeness)
                      for key in ("expected", "matched", "missing", "ambiguous")},
        latency_ms=latency,
        performance_trials=len(performance))
    (report / "analysis.json").write_text(json.dumps(result, indent=2) + "\n")


def functional_tables(report, runs):
    functional, completeness, latency = [], [], []
    for item in records(report / "functional-results.jsonl") + records(report / "functional-supplement.jsonl"):
        trial = dict(block=item["block"], case=item["case"])
        if "error" in item:
            functional.append(dict(trial, variant="V4", valid=False, expected=None, detected=None, r4=None,
                                   classification="ERROR"))
            continue
        folder = runs / Path(item["folder"]).name
        matched = match_operations(records(folder / "ground-truth.jsonl"), records(folder / "events.jsonl"))
        completeness.append(dict(trial, **matched))
        valid = item["summary"]["technically_valid"] and matched["missing"] == 0
        if valid:
            latency += item["summary"]["r4_latency_ms"]
        for variant, replay in item["replays"].items():
            expected, detected = item["expected_r4"], replay["detected"]
            label = ("TP" if detected else "FN") if expected else ("FP" if detected else "TN")
            functional.append(dict(trial, variant=variant, valid=valid, expected=expected, detected=detected,
                                   r4=replay["r4"], classification=label))
    return functional, completeness, latency


def match_operations(truth, events):
    """Szuka osobnego zdarzenia dla każdej operacji zapisanej przez generator.

    PID w kontenerze różni się od PID na hoście, dlatego decydują wynik, cel, rola i czas.
    """
    used = set()
    expected = matched = ambiguous = 0
    for operation in truth:
        if operation["operation"] not in ("openat", "openat2", "connect"):
            continue
        expected += 1
        candidates = [e["event_id"] for e in events if e["event_id"] not in used and same_operation(operation, e)]
        if candidates:
            matched += 1
            used.add(candidates[0])
            ambiguous += len(candidates) > 1
    return dict(expected=expected, matched=matched, missing=expected - matched, ambiguous=ambiguous)


def same_operation(operation, event):
    role = "diagnostic" if operation["service"] == "diagnostic" else "report"
    if event.get("context", {}).get("role") != role or event["Result"] != operation["result"]:
        return False
    if not operation["started_ns"] <= event["Entered"] <= event["Time"] <= operation["finished_ns"]:
        return False
    if operation["operation"] == "connect":
        return (event["Type"], event["address"], event["Port"]) == (CONNECT, operation["address"], operation["port"])
    syscall = SYSCALLS[operation["operation"]]
    return (event["Type"], event["Syscall"], event["requested_path"]) == (OPEN, syscall, operation["path"])


def performance_table(report, runs):
    rows = []
    for item in records(report / "performance-results.jsonl"):
        if "error" in item:
            continue
        folder = runs / Path(item["folder"]).name
        summary = item["summary"]
        trial = json.loads((folder / "trial.json").read_text())
        truth = records(folder / "ground-truth.jsonl")
        generated_ok = len(truth) == 2 * item["operations"] and all(t["result"] >= 0 for t in truth)
        counts = dict(missing=None, extra=None)
        if item["variant"] != "V0":
            counts = count_workload(truth, records(folder / "events.jsonl"), trial["started_ns"], trial["finished_ns"])
        connects = [(t["finished_ns"] - t["started_ns"]) / 1e6 for t in truth if t["operation"] == "connect"]
        rss = summary["resources"].get("agent_rss_bytes")
        rows.append(dict(
            block=item["block"], case=item["case"], variant=item["variant"],
            valid=summary["technically_valid"] and generated_ok and not any(counts.values()),
            generated_ok=generated_ok, observed_missing=counts["missing"], observed_extra=counts["extra"],
            slow_connects_100ms=sum(ms >= 100 for ms in connects), max_connect_ms=max(connects),
            connect_duration_sum_s=sum(connects) / 1000,
            elapsed_seconds=summary["elapsed_seconds"],
            pairs_per_second=item["operations"] / summary["elapsed_seconds"],
            event_count=summary["event_count"], agent_rss_max_mib=rss["maximum"] / 2**20 if rss else 0,
            **resource_metrics(json.loads((folder / "resource-endpoints.json").read_text()))))
    return rows


def count_workload(truth, events, started, finished):
    """Porównuje liczbę operacji generatora i zdarzeń w czasie zadania, bez rozgrzewki."""
    expected = Counter()
    for t in truth:
        target = (t["path"], SYSCALLS[t["operation"]]) if t["operation"] != "connect" else (t["address"], t["port"])
        expected[(*target, t["result"])] += 1
    targets = {key[:2] for key in expected}

    observed = {}
    for e in events:
        if e["Type"] not in (OPEN, CONNECT) or not started <= e["Entered"] <= e["Time"] <= finished:
            continue
        target = (e["requested_path"], e["Syscall"]) if e["Type"] == OPEN else (e["address"], e["Port"])
        if target in targets and e.get("context", {}).get("role") == "report":
            observed[e["event_id"]] = (*target, e["Result"])
    observed = Counter(observed.values())
    return dict(missing=(expected - observed).total(), extra=(observed - expected).total())


def resource_metrics(endpoints):
    before, after = endpoints["before"], endpoints["after"]
    seconds = (after["mono_ns"] - before["mono_ns"]) / 1e9
    host, steal = host_load(before["host_ticks"], after["host_ticks"])
    agent_ticks = after.get("agent_ticks", 0) - before.get("agent_ticks", 0)
    result = dict(resource_window_s=seconds,
                  agent_cpu_percent=100 * agent_ticks / before["clock_ticks"] / seconds,
                  host_cpu_percent=host, host_steal_percent=steal)
    for name, first, last in zip(("lab", "wazuh"), before["groups"], after["groups"]):
        def increase(field):
            return sum(int(last[path]["cpu"].get(field, 0)) - int(first[path]["cpu"].get(field, 0)) for path in first)
        result[f"{name}_cpu_percent"] = increase("usage_usec") / seconds / 10000
        result[f"{name}_throttled_periods"] = increase("nr_throttled")
    return result


def write_csv(path, rows):
    if not rows:
        return
    # Znacznik BOM pozwala otworzyć plik w Excelu z polskimi znakami.
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("runs", type=Path)
    args = parser.parse_args()
    build(args.report, args.runs)
