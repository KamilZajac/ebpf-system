"""Tworzy zestawienie results.md i wykresy z zakończonych badań. Najpierw trzeba uruchomić research_tables.py."""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from research_tables import OPEN, write_csv
from summary import records

VARIANTS = ("V0", "V1", "V2", "V3", "V4")
CASES = {"normal": "1 wątek", "normal-parallel": "4 wątki"}
COLORS = dict(zip(VARIANTS, ("#8a939c", "#536778", "#24788f", "#7c5b95", "#17634a")))
FAULTS = {
    "original": "zapis bez zmian",
    "drop-shell": "bez uruchomienia powłoki",
    "drop-open": "bez otwarcia pliku",
    "drop-connect": "bez połączenia",
    "drop-fork": "bez zdarzeń fork",
    "duplicates": "każde zdarzenie dwa razy",
    "late-open": "otwarcie dostarczone po połączeniu",
    "marked-loss": "zgłoszona strata przed połączeniem",
    "new-epoch": "restart kolektora przed połączeniem",
    "no-context": "otwarcie bez kontekstu kontenera",
}


def main(report, runs):
    analysis = json.loads((report / "analysis.json").read_text())
    faults = json.loads((report / "fault-results.json").read_text())
    resilience = json.loads((report / "resilience-results.json").read_text())
    performance = read_performance(report / "performance.csv")
    statistics = performance_statistics(performance)
    write_csv(report / "performance-summary.csv", statistics)
    folder = runs / Path(resilience["folder"]).name
    seconds, rss = stability_samples(folder, resilience["stability"])

    sections = [
        "# Wyniki badań",
        "Plik tworzy `analysis/research_report.py` na podstawie zapisów prób.",
        *detection_section(analysis),
        *performance_section(performance, statistics),
        *latency_section(analysis["latency_ms"], resilience),
        *stress_section(report, runs),
        *fault_section(faults),
        *resilience_section(resilience),
        *stability_section(folder, resilience["stability"], rss),
    ]
    (report / "results.md").write_text("\n\n".join(sections) + "\n")

    figures = report / "figures"
    figures.mkdir(exist_ok=True)
    # Stały hashsalt i brak daty w pliku: te same dane dają identyczny wykres.
    plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "svg.hashsalt": "ebpf-thesis"})
    plot_false_sequences(figures, analysis["classification"])
    plot_elapsed(figures, performance)
    plot_agent(figures, statistics)
    plot_stability(figures, seconds, rss)


def read_performance(path):
    """Grupuje ważne próby według obciążenia i wariantu."""
    groups = defaultdict(list)
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if row["valid"] == "True":
                groups[row["case"], row["variant"]].append(row)
    return groups


def column(rows, name):
    return [float(row[name]) for row in rows]


def performance_statistics(performance):
    rng = np.random.default_rng(20261121)
    result = []
    for case in CASES:
        baseline = {row["block"]: float(row["elapsed_seconds"]) for row in performance[case, "V0"]}
        for variant in VARIANTS:
            rows = performance[case, variant]
            # Porównujemy próby z tego samego bloku, czyli wykonane w zbliżonych warunkach.
            changes = [100 * (float(row["elapsed_seconds"]) / baseline[row["block"]] - 1)
                       for row in rows if row["block"] in baseline]
            # Bootstrap: mediana z 10 000 losowań tych samych bloków ze zwracaniem.
            medians = np.median(rng.choice(changes, (10000, len(changes)), replace=True), axis=1)
            low, high = np.quantile(medians, [0.025, 0.975])
            result.append(dict(
                case=case, variant=variant, n=len(rows),
                elapsed_median=float(np.median(column(rows, "elapsed_seconds"))),
                overhead_median=float(np.median(changes)), overhead_ci_low=float(low), overhead_ci_high=float(high),
                agent_cpu_median=float(np.median(column(rows, "agent_cpu_percent"))),
                host_cpu_median=float(np.median(column(rows, "host_cpu_percent"))),
                wazuh_cpu_median=float(np.median(column(rows, "wazuh_cpu_percent"))),
                rss_peak_max=max(column(rows, "agent_rss_max_mib"))))
    return result


def number(value, digits=2):
    return f"{value:.{digits}f}".replace(".", ",")


def table(headers, rows):
    lines = [headers, ["---"] * len(headers), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


def detection_section(analysis):
    rows = []
    for variant in ("V2", "V3", "V4"):
        tp, fp, fn, tn = (analysis["classification"][variant].get(key, 0) for key in ("TP", "FP", "FN", "TN"))
        rows.append([variant, tp, fp, fn, tn, number(100 * tp / (tp + fp), 1), number(100 * tp / (tp + fn), 1),
                     number(2 * tp / (2 * tp + fp + fn), 3)])
    checked = analysis["completeness"]
    return [
        "## Wykrywanie pełnej sekwencji",
        table(["Wariant", "TP", "FP", "FN", "TN", "Precyzja [%]", "Czułość [%]", "F1"], rows),
        f"Dziennik generatora zawiera {checked['expected']} operacji. Zdarzenie sensora znaleziono "
        f"dla {checked['matched']}, a brakuje {checked['missing']}.",
        "![Fałszywe wskazania](figures/falszywe-sekwencje.svg)",
    ]


def performance_section(performance, statistics):
    rows = [[CASES[s["case"]], s["variant"], s["n"], number(s["elapsed_median"]), number(s["agent_cpu_median"]),
             number(s["host_cpu_median"]), number(s["wazuh_cpu_median"]), number(s["rss_peak_max"])]
            for s in statistics]
    changes = [[CASES[s["case"]], s["variant"], number(s["overhead_median"]),
                f"od {number(s['overhead_ci_low'])} do {number(s['overhead_ci_high'])}"]
               for s in statistics if s["variant"] != "V0"]
    connects = [[CASES[case], variant,
                 sum(int(row["slow_connects_100ms"]) for row in performance[case, variant]),
                 number(max(column(performance[case, variant], "max_connect_ms")))]
                for case in CASES for variant in ("V0", "V4")]
    everything = [row for rows in performance.values() for row in rows]
    steal = max(column(everything, "host_steal_percent"))
    throttled = sum(int(row["lab_throttled_periods"]) + int(row["wazuh_throttled_periods"]) for row in everything)
    return [
        "## Czas zadania i zużycie zasobów",
        "Mediany z prób. CPU agenta i Wazuh podano w procentach jednego rdzenia, a CPU hosta w procentach całej maszyny.",
        table(["Obciążenie", "Wariant", "n", "Czas [s]", "CPU agenta [%]", "CPU hosta [%]", "CPU Wazuh [%]",
               "Maks. RSS agenta [MiB]"], rows),
        "Zmiana czasu względem V0 z tego samego bloku, z 95-procentowym przedziałem ufności:",
        table(["Obciążenie", "Wariant", "Mediana zmiany [%]", "Przedział [%]"], changes),
        "Połączenia generatora trwające co najmniej 100 ms:",
        table(["Obciążenie", "Wariant", "Liczba", "Najdłuższe [ms]"], connects),
        "Ujemna zmiana czasu nie oznacza, że eBPF przyspiesza aplikację. Bez kolektora było więcej długich połączeń, "
        "więc z czasu całego zadania nie da się wyznaczyć kosztu samych sensorów.",
        f"Największy udział CPU steal: {number(steal)}%. Okresy ograniczania CPU przez cgroups: {throttled}.",
        "![Czas zadania](figures/czas-zadania.svg)",
        "![Zasoby agenta](figures/zasoby-agenta.svg)",
    ]


def latency_section(local, resilience):
    delivery = [ms / 1000 for trial in resilience["delivery_latency"] for ms in trial["latency_upper_bound_ms"].values()]
    rows = [[name, len(values), *(number(value) for value in (np.median(values), np.quantile(values, 0.95), max(values)))]
            for name, values in (("Zgłoszenie R4 przez agenta [ms]", local), ("Pojawienie się w indeksie Wazuh [s]", delivery))]
    return ["## Opóźnienie alertów", table(["Pomiar", "n", "Mediana", "p95", "Maksimum"], rows)]


def stress_section(report, runs):
    rows = []
    for item in sorted(records(report / "stress-results.jsonl"), key=lambda item: item["operations"]):
        if "error" in item:
            rows.append([item["operations"], item["block"], "błąd próby", *["-"] * 5])
            continue
        folder = runs / Path(item["folder"]).name
        flood = records(folder / "ground-truth.jsonl")[0]
        health = records(folder / "health.jsonl")[-1]
        observed = sum(e["Type"] == OPEN and e["requested_path"] == "/data/input"
                       for e in records(folder / "events.jsonl"))
        rate = flood["result"] / ((flood["finished_ns"] - flood["started_ns"]) / 1e9)
        ring_lost = health["kernel"][health["kernel_counter_names"].index("ring_lost")]
        rows.append([item["operations"], item["block"], number(rate, 0), observed, ring_lost,
                     health["ingress_lost"], health["export_lost"], health["state_overflows"]])
    return ["## Przeciążenie", table(["Otwarcia", "Próba", "Otwarcia na sekundę", "Zapisane", "Straty bufora",
                                      "Straty odbioru", "Straty zapisu", "Przepełnienia stanu"], rows)]


def fault_section(faults):
    rows = []
    for mode, name in FAULTS.items():
        results = [r for r in faults if r["mode"] == mode]
        rows.append([name, len(results), sum(r["r4"] for r in results),
                     sum(r["r4"] == r["expected_r4"] for r in results)])
    return ["## Niepełne dane", "Reguły odtworzono na zmienionych kopiach zapisów scenariusza `attack`.",
            table(["Zmiana", "n", "Alerty R4", "Zgodne z oczekiwaniem"], rows)]


def resilience_section(resilience):
    delivery = [[name, file, d["expected"], d["expected"] - len(d["missing"]), len(d["missing"]), len(d["duplicates"])]
                for name, key in (("główny", "delivery"), ("po restarcie kolektora", "second_delivery"))
                for file, d in resilience[key].items()]
    reader, container = resilience["reader_restart"], resilience["container_restart"]
    return [
        "## Dostarczanie do Wazuh i restarty",
        table(["Przebieg", "Plik", "Rekordy", "Odebrane", "Brakujące", "Powtórzone"], delivery),
        f"- Przerwa czytnika Wazuh ({number(reader['stopped_seconds'])} s): dotarło {reader['found']} "
        f"z {reader['expected']} alertów.\n"
        f"- Sekwencja rozdzielona restartem kontenera: nowe alerty R4: {container['r4_after'] - container['r4_before']}.\n"
        f"- Sekwencja rozdzielona restartem kolektora: alerty R4: {resilience['collector_restart']['r4']}.",
    ]


def stability_samples(folder, stability):
    with (folder / "resources.csv").open() as f:
        rows = [row for row in csv.DictReader(f)
                if stability["started_ns"] <= int(row["mono_ns"]) <= stability["finished_ns"]]
    return ([(int(row["mono_ns"]) - stability["started_ns"]) / 1e9 for row in rows],
            [int(row["agent_rss_bytes"]) / 2**20 for row in rows])


def stability_section(folder, stability, rss):
    maps = json.loads((folder / "map-fdinfo.json").read_text())
    memlock = sum(int(line.split(":")[1]) for text in maps for line in text.splitlines() if line.startswith("memlock:"))
    seconds = (stability["finished_ns"] - stability["started_ns"]) / 1e9
    return [
        "## Pamięć w czasie pracy",
        f"Przez {number(seconds, 1)} s generator wykonał {stability['repetitions']} zadań. Pamięć RSS agenta wynosiła "
        f"od {number(min(rss))} do {number(max(rss))} MiB, a mapy eBPF zajmowały {number(memlock / 2**20)} MiB.",
        "![Pamięć agenta](figures/stabilnosc-rss.svg)",
    ]


def save(figure, folder, name):
    figure.tight_layout()
    figure.savefig(folder / f"{name}.svg", metadata={"Date": None})
    plt.close(figure)


def plot_false_sequences(folder, classification):
    variants = ("V2", "V3", "V4")
    figure, axis = plt.subplots(figsize=(7.2, 3.4))
    bars = axis.bar(variants, [classification[v].get("FP", 0) for v in variants], color=[COLORS[v] for v in variants])
    axis.bar_label(bars)
    axis.set_ylabel("Fałszywe wskazania sekwencji")
    save(figure, folder, "falszywe-sekwencje")


def plot_elapsed(folder, performance):
    figure, axes = plt.subplots(1, 2, figsize=(9.5, 3.6))
    for axis, (case, label) in zip(axes, CASES.items()):
        values = [column(performance[case, variant], "elapsed_seconds") for variant in VARIANTS]
        axis.boxplot(values, tick_labels=VARIANTS, showfliers=False)
        for position, (variant, points) in enumerate(zip(VARIANTS, values), start=1):
            axis.scatter([position] * len(points), points, s=12, color=COLORS[variant], zorder=3)
        axis.set_title(label)
        axis.set_ylabel("Czas zadania [s]")
        axis.set_ylim(bottom=0)
    save(figure, folder, "czas-zadania")


def plot_agent(folder, statistics):
    figure, axes = plt.subplots(1, 2, figsize=(9.5, 3.5))
    for axis, name, label in zip(axes, ("agent_cpu_median", "rss_peak_max"),
                                 ("CPU agenta [% jednego rdzenia]", "Maksymalne RSS agenta [MiB]")):
        for offset, (case, case_label) in zip((-0.2, 0.2), CASES.items()):
            values = [s[name] for s in statistics if s["case"] == case and s["variant"] != "V0"]
            axis.bar(np.arange(len(values)) + offset, values, width=0.38, label=case_label,
                     color=COLORS["V2" if case == "normal" else "V1"])
        axis.set_xticks(range(4), VARIANTS[1:])
        axis.set_ylabel(label)
        axis.legend(loc="lower center", bbox_to_anchor=(0.5, 1), ncols=2, frameon=False)
    save(figure, folder, "zasoby-agenta")


def plot_stability(folder, seconds, rss):
    figure, axis = plt.subplots(figsize=(8, 3))
    axis.plot(seconds, rss, color=COLORS["V4"])
    axis.set_xlabel("Czas próby [s]")
    axis.set_ylabel("RSS agenta [MiB]")
    save(figure, folder, "stabilnosc-rss")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("runs", type=Path)
    args = parser.parse_args()
    main(args.report, args.runs)
