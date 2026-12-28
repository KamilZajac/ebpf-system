"""Zużycie CPU i pamięci przez hosta, agenta oraz kontenery laboratorium i Wazuh."""
import csv
import json
import os
import subprocess
import threading
import time
from pathlib import Path

CLOCK_TICKS = os.sysconf("SC_CLK_TCK")
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
INTERVAL = 0.1
COLUMNS = ["mono_ns", "host_cpu_percent", "agent_cpu_percent", "agent_rss_bytes", "host_available_bytes",
           "lab_cpu_usec", "lab_memory_bytes", "wazuh_cpu_usec", "wazuh_memory_bytes", "host_steal_percent"]


def group_paths(project):
    """Zwraca katalogi cgroup działających kontenerów danego projektu Compose."""
    ids = subprocess.check_output(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"],
                                  text=True).split()
    if not ids:
        return []
    paths = []
    for container in json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True)):
        text = Path(f"/proc/{container['State']['Pid']}/cgroup").read_text()
        path = next(line.removeprefix("0::") for line in text.splitlines() if line.startswith("0::"))
        paths.append(Path("/sys/fs/cgroup") / path.lstrip("/"))
    return paths


def host_ticks():
    """Czasy user, nice, system, idle, iowait, irq, softirq i steal całego hosta."""
    return [int(value) for value in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]


def agent_usage(pid):
    """Czas CPU agenta w taktach zegara i jego pamięć rezydentna w bajtach."""
    if not pid:
        return 0, 0
    # Nazwa programu w nawiasie może zawierać spacje, dlatego pola liczymy dopiero za nią.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12]), int(fields[21]) * PAGE_SIZE


def cpu_stat(path):
    return dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())


def memory_bytes(path):
    return int((path / "memory.current").read_text())


def available_bytes():
    line = next(s for s in Path("/proc/meminfo").read_text().splitlines() if s.startswith("MemAvailable:"))
    return int(line.split()[1]) * 1024


def snapshot(pid, groups):
    """Stan liczników w jednej chwili. Różnica dwóch takich stanów daje średnie zużycie w próbie."""
    result = dict(
        mono_ns=time.monotonic_ns(),
        clock_ticks=CLOCK_TICKS,
        host_ticks=host_ticks(),
        groups=[{str(path): dict(cpu=cpu_stat(path), memory_bytes=memory_bytes(path),
                                 cpu_max=(path / "cpu.max").read_text().strip())
                 for path in paths} for paths in groups])
    if pid:
        result["agent_ticks"], _ = agent_usage(pid)
    return result


class Sampler:
    """Zapisuje przebieg zużycia do pliku CSV, dopóki trwa blok with."""

    def __init__(self, pid, groups, output):
        self.pid, self.groups, self.output = pid, groups, output
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()

    def run(self):
        try:
            self.collect()
        except Exception as error:
            # Wyjątek w wątku nie przerywa próby, więc zostawia ślad dla summary.py.
            self.output.with_suffix(".error").write_text(repr(error))

    def collect(self):
        previous = None
        with self.output.open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(COLUMNS)
            while not self.stop.is_set():
                now, host = time.monotonic_ns(), host_ticks()
                ticks, rss = agent_usage(self.pid)
                # Procenty wymagają dwóch pomiarów, dlatego w pierwszym wierszu ich nie ma.
                host_percent = agent_percent = steal_percent = None
                if previous:
                    seconds = (now - previous[0]) / 1e9
                    host_percent, steal_percent = host_load(previous[1], host)
                    agent_percent = 100 * (ticks - previous[2]) / CLOCK_TICKS / seconds
                writer.writerow([now, host_percent, agent_percent, rss, available_bytes(),
                                 *(value for paths in self.groups for value in group_totals(paths)), steal_percent])
                f.flush()
                previous = now, host, ticks
                self.stop.wait(INTERVAL)


def host_load(before, after):
    """Procent czasu, w którym host pracował, i procent zabrany przez hipernadzorcę (steal)."""
    delta = [b - a for a, b in zip(before, after)]
    total, idle, iowait, steal = sum(delta), delta[3], delta[4], delta[7]
    if not total:
        return 0, 0
    return 100 * (total - idle - iowait - steal) / total, 100 * steal / total


def group_totals(paths):
    if not paths:
        return None, None
    return sum(int(cpu_stat(path)["usage_usec"]) for path in paths), sum(memory_bytes(path) for path in paths)
