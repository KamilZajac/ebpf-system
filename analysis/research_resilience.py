"""Sprawdza dostarczanie do Wazuh, przerwy i restarty oraz pamięć agenta. Wymaga działającego Wazuh."""
import argparse
import json
import subprocess
import time
from pathlib import Path

from delivery import compare
from resources import Sampler
from run import APP, COMPOSE, PY, ROOT, SH, collector, execute, write_json
from summary import records
from wazuh import READER, export, wait_for_reader, wait_until_indexed

FULL_SEQUENCE = (*SH, f"{PY} open; {PY} connect")
SHELL_AND_OPEN = (*SH, f"{PY} open; true")
CONNECT = (*APP, "connect")


def main(report, stability_seconds):
    result = {}
    try:
        first = new_folder()
        result["folder"] = first.name
        with collector(first, "V4") as pid, Sampler(pid, [[], []], first / "resources.csv"):
            wait_for_reader(first)
            write_json(first / "map-fdinfo.json", map_info(pid))
            result["delivery_latency"] = [wait_until_indexed(attack(first, f"latency-{i}")) for i in range(10)]
            result["reader_restart"] = reader_restart(first)
            result["container_restart"] = container_restart(first)
            result["after_container_restart_delivery"] = wait_until_indexed(attack(first, "recovery"))
            result["stability"] = stability(first, stability_seconds)
            # Druga połowa sekwencji nastąpi już po restarcie kolektora.
            execute(first, "report", SHELL_AND_OPEN, stage="before-collector-restart")
        result["delivery"] = delivered(first)

        second = new_folder()
        with collector(second, "V4"):
            wait_for_reader(second)
            execute(second, "report", CONNECT, stage="after-collector-restart")
            time.sleep(0.5)
            result["collector_restart"] = dict(folder=second.name, r4=count_r4(second))
            result["after_collector_restart_delivery"] = wait_until_indexed(attack(second, "recovery"))
        result["second_delivery"] = delivered(second)
    finally:
        write_json(report / "resilience-results.json", result)


def new_folder():
    folder = ROOT / "runs" / time.strftime("research-resilience-%Y%m%dT%H%M%SZ", time.gmtime())
    folder.mkdir(parents=True, mode=0o700)
    return folder


def map_info(pid):
    """Opisy map eBPF z procfs, m.in. rozmiar pamięci zajętej w jądrze."""
    texts = [path.read_text() for path in Path(f"/proc/{pid}/fdinfo").iterdir()]
    return [text for text in texts if "map_id:" in text]


def attack(folder, stage):
    """Wykonuje pełną sekwencję i zwraca jej cztery alerty."""
    before = len(records(folder / "alerts.jsonl"))
    execute(folder, "report", FULL_SEQUENCE, stage=stage)
    deadline = time.monotonic() + 10
    while len(alerts := records(folder / "alerts.jsonl")) < before + 4:
        if time.monotonic() > deadline:
            raise RuntimeError("Agent nie zgłosił pełnej sekwencji")
        time.sleep(0.1)
    return alerts[before:]


def count_r4(folder):
    return sum(a["rule_id"] == "R4" for a in records(folder / "alerts.jsonl"))


def reader_restart(folder):
    """Alerty z czasu przerwy czytnika powinny dotrzeć po jego ponownym uruchomieniu."""
    alerts = []
    subprocess.run(["docker", "stop", READER], check=True, stdout=subprocess.DEVNULL)
    stopped = time.monotonic()
    try:
        for i in range(5):
            alerts += attack(folder, f"reader-stopped-{i}")
        time.sleep(max(0, stopped + 30 - time.monotonic()))
    finally:
        subprocess.run(["docker", "start", READER], check=True, stdout=subprocess.DEVNULL)
    seconds = time.monotonic() - stopped
    return dict(wait_until_indexed(alerts), stopped_seconds=seconds)


def container_restart(folder):
    """Etapy rozdzielone restartem kontenera nie mogą utworzyć jednej sekwencji."""
    execute(folder, "report", SHELL_AND_OPEN, stage="before-container-restart")
    old = report_instance()
    subprocess.run([*COMPOSE, "restart", "report"], check=True)
    new = report_instance()
    deadline = time.monotonic() + 15
    while new not in (c["container_instance"] for c in records(folder / "health.jsonl")[-1]["contexts"].values()):
        if time.monotonic() > deadline:
            raise RuntimeError("Agent nie rozpoznał nowej instancji kontenera")
        time.sleep(1)
    before = count_r4(folder)
    execute(folder, "report", CONNECT, stage="after-container-restart")
    time.sleep(0.5)
    return dict(old_instance=old, new_instance=new, r4_before=before, r4_after=count_r4(folder))


def report_instance():
    container = subprocess.check_output([*COMPOSE, "ps", "-q", "report"], text=True).strip()
    return subprocess.check_output(["docker", "inspect", "-f", "{{.Id}}@{{.State.StartedAt}}", container],
                                   text=True).strip()


def stability(folder, seconds):
    started, repetitions = time.monotonic_ns(), 0
    while time.monotonic_ns() - started < seconds * 1e9:
        execute(folder, "report", (*APP, "normal", "10"), stage="stability")
        repetitions += 1
        time.sleep(2)
    return dict(started_ns=started, finished_ns=time.monotonic_ns(), repetitions=repetitions)


def delivered(folder):
    time.sleep(10)  # czytnik i indeksator kończą pracę po zatrzymaniu agenta
    epoch = json.loads((folder / "manifest.json").read_text())["collector_epoch"]
    exported = export(epoch)
    write_json(folder / "wazuh-export.json", exported)
    return {name: compare(records(folder / name), exported) for name in ("events.jsonl", "alerts.jsonl", "health.jsonl")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--stability-seconds", type=int, default=300)
    args = parser.parse_args()
    main(args.report, args.stability_seconds)
