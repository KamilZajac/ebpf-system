"""Przeprowadza jedną powtarzalną próbę. Wymaga uprawnień roota i dedykowanego hosta Linux."""
import argparse
import contextlib
import json
import os
import platform
import signal
import subprocess
import time
import uuid
from pathlib import Path

from resources import Sampler, group_paths, snapshot

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "deployment/compose.yml")]
APP = ("python3", "/app/app.py")
PY = " ".join(APP)
SH = ("/bin/sh", "-c")

# Każdy krok próby ma postać (usługa Compose, program, argumenty...).
CASES = {
    "attack-direct": [("report", *SH, f"{PY} direct; true")],
    "attack": [("report", *SH, f"{PY} open; {PY} connect")],
    "repeat-connect": [("report", *SH, f"{PY} open; {PY} connect; {PY} connect; {PY} connect")],
    "openat2": [("report", *SH, f"{PY} open /data/credential openat2; {PY} connect")],
    "alias": [("report", *SH, f"{PY} open /data/alias; {PY} connect")],
    "ipv6": [("report", *SH, f"{PY} open; {PY} connect fd00:eb9f::30")],
    "nonblock": [("report", *SH, f"{PY} open; {PY} connect 172.30.80.30 nonblock")],
    "thread-exec": [("report", *SH, f"{PY} thread-exec")],
    "denied": [("report", *SH, f"{PY} open; {PY} connect")],
    "wrong-order": [("report", *SH, f"{PY} connect; {PY} open")],
    "expired": [("report", *SH, f"{PY} open; sleep 31; {PY} connect")],
    "udp": [("report", *SH, f"{PY} open; {PY} connect 172.30.80.30 udp")],
    "diagnostic": [("diagnostic", *APP, "open")],
    "diagnostic-shell": [("diagnostic", *SH, f"{PY} open; {PY} connect 172.30.80.20")],
    "cross-container": [("report", *SH, f"{PY} open; true"), ("report-peer", *APP, "connect")],
    "unrelated": [("report", *SH, "true"), ("report", *APP, "direct")],
    "direct": [("report", *APP, "direct")],
    "threads": [("report", *APP, "threads")],
    "normal": [("report", *APP, "normal")],
    "normal-parallel": [("report", *APP, "normal-parallel")],
    "flood": [("report", *APP, "flood")],
}
# Przypadki, w których powinien powstać alert R4.
POSITIVE = {"attack-direct", "attack", "repeat-connect", "openat2", "alias", "ipv6", "nonblock", "thread-exec"}
# Przypadki, które przyjmują liczbę operacji.
REPEATED = {"normal", "normal-parallel", "flood"}


def run(case, variant, operations, prepare=None):
    """Zwraca katalog z wynikami. Funkcja prepare(folder) może przygotować próbę przed pomiarem."""
    name = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"-{variant}-{case}-{uuid.uuid4().hex[:8]}"
    folder = ROOT / "runs" / name
    folder.mkdir(parents=True, mode=0o700)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with denied_credential() if case == "denied" else contextlib.nullcontext():
        with collector(folder, variant) as pid:
            if prepare:
                prepare(folder)
            measure(folder, case, variant, operations, pid)
    with (folder / "receiver.jsonl").open("w") as receiver:
        subprocess.run([*COMPOSE, "logs", "--no-log-prefix", "--since", since, "allowed", "suspicious"],
                       stdout=receiver, check=True)
    return folder


@contextlib.contextmanager
def denied_credential():
    """Na czas próby odbiera prawa do fikcyjnego tokenu."""
    def chmod(mode):
        subprocess.run([*COMPOSE, "run", "--rm", "--no-deps", "init", "chmod", mode, "/data/credential"], check=True)
    try:
        chmod("000")
        yield
    finally:
        chmod("444")


@contextlib.contextmanager
def collector(folder, variant):
    """Uruchamia agenta i zwraca jego PID. Wariant V0 to pomiar odniesienia bez agenta."""
    manifest = folder / "manifest.json"
    if variant == "V0":
        manifest.write_text(json.dumps({"variant": "V0", "sensors": False}))
        yield None
        return
    log_path = folder / "terminal.log"
    with log_path.open("w") as log:
        agent = subprocess.Popen([ROOT / "build/observer", "-variant", variant, "-out", folder],
                                 cwd=ROOT, stdout=log, stderr=log)
        try:
            # Agent zapisuje manifest dopiero po podłączeniu wszystkich sond.
            deadline = time.monotonic() + 15
            while not manifest.exists():
                if agent.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"Agent nie wystartował, zobacz {log_path}")
                time.sleep(0.05)
            yield agent.pid
        finally:
            agent.send_signal(signal.SIGINT)
            try:
                agent.wait(timeout=10)
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.wait()
    if agent.returncode != 0:
        raise RuntimeError(f"Agent zakończył się kodem {agent.returncode}, zobacz {log_path}")


def measure(folder, case, variant, operations, pid):
    groups = [group_paths("ebpf-thesis"), group_paths("ebpf-thesis-wazuh")]
    with Sampler(pid, groups, folder / "resources.csv"):
        before = snapshot(pid, groups)
        started = time.monotonic_ns()
        for service, *command in CASES[case]:
            if case in REPEATED:
                command.append(str(operations))
            execute(folder, service, command, case=case)
        finished = time.monotonic_ns()
        after = snapshot(pid, groups)
    write_json(folder / "resource-endpoints.json", dict(before=before, after=after))
    write_json(folder / "trial.json", dict(
        case=case, variant=variant, expected_r4=case in POSITIVE, operations=operations,
        started_ns=started, finished_ns=finished, elapsed_seconds=(finished - started) / 1e9,
        kernel=platform.release(), architecture=platform.machine(), containers=containers()))


def execute(folder, service, command, **labels):
    """Wykonuje polecenie w kontenerze i dopisuje wynik do dziennika generatora, niezależnego od sensora."""
    result = subprocess.run([*COMPOSE, "exec", "-T", service, *command], check=True, stdout=subprocess.PIPE, text=True)
    with (folder / "ground-truth.jsonl").open("a") as truth:
        for line in result.stdout.splitlines():
            truth.write(json.dumps(json.loads(line) | dict(service=service, **labels)) + "\n")


def containers():
    ids = subprocess.check_output([*COMPOSE, "ps", "-q"], text=True).split()
    details = json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True))
    # Pełny opis zawiera zmienne środowiskowe, więc zostają tylko pola potrzebne do powtórzenia próby.
    return [dict(id=c["Id"], image=c["Image"], started_at=c["State"]["StartedAt"]) for c in details]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--variant", choices=["V0", "V1", "V2", "V3", "V4"], default="V4")
    parser.add_argument("--operations", type=int, default=100)
    args = parser.parse_args()
    if os.geteuid() != 0 or platform.machine() != "x86_64" or args.operations < 1:
        parser.error("wymagane: root, Linux x86_64 i dodatnia liczba operacji")
    print(run(args.case, args.variant, args.operations))
