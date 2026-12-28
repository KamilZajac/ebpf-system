"""Przeprowadza serię badań według harmonogramu. Przerwana seria wznawia się od brakujących prób."""
import argparse
import json
import random
import subprocess
import time
from pathlib import Path

from run import APP, COMPOSE, ROOT, run, write_json
from summary import records, summarize
from wazuh import wait_for_reader

FUNCTIONAL_CASES = (
    "attack-direct", "attack", "repeat-connect", "openat2", "alias", "ipv6", "nonblock", "thread-exec", "normal",
    "diagnostic", "diagnostic-shell", "unrelated", "cross-container", "direct", "threads", "denied", "wrong-order",
    "expired", "udp")
WARMUP_OPERATIONS = 20
SETTLE_SECONDS = 12


def schedule(phase):
    """Kolejność prób jest losowa, ale stałe ziarno pozwala ją odtworzyć."""
    if phase == "functional":
        rng = random.Random(20261121)
        tasks = []
        for block in range(1, 6):
            cases = list(FUNCTIONAL_CASES)
            rng.shuffle(cases)
            tasks += [dict(block=block, case=case, variant="V4", operations=10) for case in cases]
        return tasks
    if phase == "performance":
        rng = random.Random(20261122)
        tasks = []
        for block in range(1, 11):
            pairs = [(case, variant) for case in ("normal", "normal-parallel")
                     for variant in ("V0", "V1", "V2", "V3", "V4")]
            rng.shuffle(pairs)
            tasks += [dict(block=block, case=case, variant=variant, operations=2000) for case, variant in pairs]
        return tasks
    return [dict(block=block, case="flood", variant="V4", operations=operations)
            for block in range(1, 4) for operations in (1000, 10000, 50000)]


def replay(folder, variant, source="events.jsonl"):
    """Ocenia zapisane zdarzenia w innym wariancie, bez ponownego uruchamiania generatora."""
    output = folder / f"replay-{variant}-{source}"
    with output.open("w") as f:
        subprocess.run([ROOT / "build/observer", "-replay", folder / source, "-policy", folder / "policy.json",
                        "-variant", variant], stdout=f, check=True)
    rules = [a["rule_id"] for a in records(output)]
    r4 = rules.count("R4")
    detected = bool(rules) if variant == "V2" else r4 > 0
    return dict(detected=detected, alerts=len(rules), r4=r4)


def prepare_performance(variant):
    def prepare(folder):
        subprocess.run([*COMPOSE, "exec", "-T", "report", *APP, "normal", str(WARMUP_OPERATIONS)],
                       check=True, stdout=subprocess.DEVNULL)
        time.sleep(SETTLE_SECONDS)
        if variant != "V0":
            wait_for_reader(folder)
    return prepare


def execute_task(phase, task):
    prepare = prepare_performance(task["variant"]) if phase == "performance" else None
    folder = run(task["case"], task["variant"], task["operations"], prepare)
    summary = summarize(folder)
    write_json(folder / "summary.json", summary)
    result = dict(folder=folder.name, summary=summary)
    if phase == "functional":
        trial = json.loads((folder / "trial.json").read_text())
        result.update(expected_r4=trial["expected_r4"], replays={v: replay(folder, v) for v in ("V2", "V3", "V4")})
    return result


def run_series(phase, report):
    tasks = schedule(phase)
    plan = report / f"{phase}-schedule.json"
    if not plan.exists():
        write_json(plan, tasks)
    elif json.loads(plan.read_text()) != tasks:
        raise SystemExit(f"{plan} zawiera inny harmonogram. Nowa seria wymaga nowego katalogu.")

    output = report / f"{phase}-results.jsonl"
    completed = {r["index"] for r in records(output)}
    for index, task in enumerate(tasks):
        if index in completed:
            continue
        print(f"{phase} {index + 1}/{len(tasks)}: {task['case']} {task['variant']}", flush=True)
        result = dict(index=index, **task, started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        try:
            result.update(execute_task(phase, task))
        except Exception as error:
            # Nieudana próba zostaje w wynikach, żeby było widać, że się odbyła.
            result["error"] = repr(error)
            print("  błąd:", error, flush=True)
        append(output, result)


def repeat_invalid(report):
    """Powtarza próby, w których zawiódł sam pomiar zasobów. Wynik detekcji nie jest powodem do powtórki."""
    output = report / "functional-supplement.jsonl"
    replaced = {r["replaces_invalid_index"] for r in records(output)}
    for item in records(report / "functional-results.jsonl"):
        problems = item.get("summary", {}).get("problems")
        if problems == ["resource_measurement_failed"] and item["index"] not in replaced:
            append(output, {**item, **execute_task("functional", item), "replaces_invalid_index": item["index"]})


def append(path, value):
    with path.open("a") as f:
        f.write(json.dumps(value) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("functional", "supplement", "performance", "stress"))
    parser.add_argument("report", type=Path, help="katalog wyników, np. research/20261121")
    args = parser.parse_args()
    args.report.mkdir(parents=True, exist_ok=True)
    if args.phase == "supplement":
        repeat_invalid(args.report)
    else:
        run_series(args.phase, args.report)
