# Badania z 21 listopada 2026 r.

Dane z serii badań opisanej w rozdziałach 2 i 3 pracy. Najważniejsze liczby i wykresy są w [results.md](results.md), a plan badań w [PROTOCOL.md](PROTOCOL.md). Protokół uzupełniono jeszcze przed serią wydajnościową, już w trakcie serii funkcjonalnej.

## Pliki

| Plik | Zawartość |
|---|---|
| `*-schedule.json` | kolejność prób, zapisana przed rozpoczęciem serii |
| `functional-results.jsonl` | 95 prób rozpoznawania sekwencji i ich ocena w V2, V3 i V4 |
| `functional-supplement.jsonl` | powtórzenie próby 46, w której zawiódł pomiar zasobów |
| `performance-results.jsonl` | 100 pomiarów czasu i zużycia zasobów |
| `stress-results.jsonl` | 9 prób przeciążenia |
| `fault-results.json` | 50 odtworzeń na celowo uszkodzonych kopiach zapisów |
| `resilience-results.json` | dostarczanie do Wazuh, przerwy, restarty i pamięć agenta |
| `delivery-followup.json` | późniejsze sprawdzenie trzech wpisów diagnostycznych, które nie dotarły do Wazuh |
| `environment-functional.json`, `environment.json` | sprzęt, jądro, kontenery oraz skróty źródeł i programów przed serią funkcjonalną i wydajnościową |
| `*.csv`, `analysis.json`, `results.md`, `figures/` | wyniki obliczone z powyższych danych |

Unieważniona próba 46 pozostała w danych, ale nie wchodzi do porównania wariantów.

## Ponowne obliczenie wyników

Pełne zapisy 207 przebiegów są w archiwum `research-20261121.tar.gz`. Ze względu na rozmiar (63 MB) nie ma go w repozytorium. Jego suma SHA-256:

```text
c39101fb3496dedccaf69a03fd2b5b23b30b99ae1bea4981915f371acfaa3764
```

Po rozpakowaniu archiwum do `runs/research-20261121` wystarczy Python 3.10 z bibliotekami `numpy` i `matplotlib`. Polecenia uruchamia się w głównym katalogu projektu:

```bash
python3 analysis/research_tables.py research/20261121 runs/research-20261121/runs
python3 analysis/research_report.py research/20261121 runs/research-20261121/runs
```

Pomiary wykonano agentem sprzed uporządkowania kodu. Jego źródła i plik wykonywalny są w tym samym archiwum.

## Nowa seria

Wyniki nowych badań należy zapisywać w osobnym katalogu, np. `research/20270115`:

```bash
sudo python3 analysis/research.py functional research/20270115
sudo python3 analysis/research.py performance research/20270115
```
