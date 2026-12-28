"""Sprawdza reakcję reguł na niepełne dane. Zmienia kopie zapisów, a oryginały zostawia bez zmian."""
import argparse
import copy
import json
from pathlib import Path

from research import replay
from run import write_json
from summary import records

# Przekształcenie i oczekiwana liczba alertów R4.
MODES = {
    "original": 1,
    "drop-shell": 0,
    "drop-open": 0,
    "drop-connect": 0,
    "drop-fork": 0,
    "duplicates": 1,
    "late-open": 0,
    "marked-loss": 0,
    "new-epoch": 0,
    "no-context": 0,
}
FORK = 1
NO_CONTEXT = 32


def transform(events, evidence, mode):
    """evidence to identyfikatory trzech zdarzeń alertu R4: powłoki, otwarcia i połączenia."""
    events = copy.deepcopy(events)
    shell, opened, connected = ([e["event_id"] for e in events].index(event_id) for event_id in evidence)
    match mode:
        case "drop-shell":
            del events[shell]
        case "drop-open":
            del events[opened]
        case "drop-connect":
            del events[connected]
        case "drop-fork":
            events = [e for e in events if e["Type"] != FORK]
        case "duplicates":
            events = [e for e in events for _ in range(2)]
        case "late-open":
            events.insert(connected, events.pop(opened))
        case "marked-loss":
            for e in events[connected:]:
                e["loss_epoch"] += 1
        case "new-epoch":
            for e in events[connected:]:
                e["collector_epoch"] += "-restart"
        case "no-context":
            events[opened].pop("context")
            events[opened]["Quality"] |= NO_CONTEXT
    return events


def main(report, runs):
    results = []
    for trial in records(report / "functional-results.jsonl"):
        if trial["case"] != "attack" or "error" in trial:
            continue
        folder = runs / Path(trial["folder"]).name
        events = records(folder / "events.jsonl")
        evidence = next(a["evidence_ids"] for a in records(folder / "alerts.jsonl") if a["rule_id"] == "R4")
        for mode, expected in MODES.items():
            changed = folder / f"fault-{mode}.jsonl"
            changed.write_text("".join(json.dumps(e) + "\n" for e in transform(events, evidence, mode)))
            results.append(dict(block=trial["block"], mode=mode, folder=folder.name, expected_r4=expected,
                                **replay(folder, "V4", changed.name)))
    write_json(report / "fault-results.json", results)
    unexpected = sum(r["r4"] != r["expected_r4"] for r in results)
    print(f"Odtworzenia: {len(results)}, niezgodne z oczekiwaniem: {unexpected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("runs", type=Path)
    args = parser.parse_args()
    main(args.report, args.runs)
