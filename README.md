# System wykrywania anomalii bezpieczeństwa Linux oparty na eBPF

Projekt do pracy inżynierskiej. Program obserwuje kontenery Dockera z poziomu jądra Linux i zgłasza działania niezgodne z polityką. Najważniejszy jest alert o sekwencji: powłoka uruchomiona w kontenerze, otwarcie chronionego pliku, a potem niedozwolone połączenie TCP.

System wykrywa i zgłasza, ale niczego nie blokuje.

## Jak to działa

```text
jądro:  fork, exec, exit, openat, openat2, connect
          │  sensor eBPF (11 sond), bufor pierścieniowy
          ▼
agent:  dekodowanie → kontener i rola → porządkowanie według czasu → reguły R1–R4
          │  events.jsonl, alerts.jsonl, health.jsonl
          ▼
Wazuh:  poziom ważności i panel
```

| Reguła | Kiedy powstaje alert |
|---|---|
| R1 | w roli, która na to nie pozwala, uruchomiono powłokę |
| R2 | program bez uprawnienia w polityce próbował otworzyć chroniony plik |
| R3 | próbowano połączyć się przez TCP z adresem spoza listy |
| R4 | po R1 nastąpiło udane otwarcie z R2, a po nim R3, w ciągu 30 s i w procesach pochodzących od tej samej powłoki |

Reguły można uruchomić w czterech wariantach (`-variant`), które służą do porównań w pracy:

| Wariant | Działanie |
|---|---|
| V1 | tylko zapis zdarzeń |
| V2 | reguły R1–R3 |
| V3 | R1–R4, a R4 łączy zdarzenia z tego samego kontenera |
| V4 | R1–R4, a R4 wymaga pokrewieństwa procesów (domyślny) |

V0 oznacza w badaniach próbę bez agenta.

## Struktura projektu

| Katalog | Zawartość |
|---|---|
| `bpf/` | sensor eBPF w C |
| `agent/` | agent w Go |
| `policies/` | polityka: role, chroniony plik, dozwolone adresy |
| `workload/` | generator działań w kontenerach laboratorium |
| `deployment/` | laboratorium w Dockerze, Wazuh i usługa systemd |
| `analysis/` | skrypty do prób, podsumowań i badań |
| `research/` | wyniki badań z 21 listopada 2026 r. |
| `tests/` | testy skryptów w Pythonie |

Kod agenta najłatwiej czytać w kolejności: `model.go` (format rekordu), `rules.go` (R1–R3), `process.go` (historia procesów), `correlation.go` (R4), `collector_linux.go` (główna pętla).

## Uruchomienie

Potrzebny jest Linux x86_64 z cgroup v2 i plikiem `/sys/kernel/btf/vmlinux` oraz Docker z wtyczką Compose. Agent ładuje programy do jądra, dlatego działa jako root na hoście.

```bash
sh deployment/build.sh                                  # kompilacja i testy w kontenerze
docker compose -f deployment/compose.yml up -d          # laboratorium
sudo ./build/observer                                   # agent, wyniki w runs/
```

Agent powinien wypisać `11/11 sond` i liczbę kontenerów. Zatrzymuje go Ctrl+C.

Scenariusze uruchamia się w drugim terminalu:

```bash
lab="docker compose -f deployment/compose.yml exec -T"

# Zwykła praca: brak alertów
$lab report python3 /app/app.py normal

# Dozwolony odczyt w roli diagnostic: brak alertów
$lab diagnostic python3 /app/app.py open

# Otwarcie i połączenie bez powłoki: R2 i R3
$lab report python3 /app/app.py direct

# Pełna sekwencja: R1, R2, R3 i R4
$lab report /bin/sh -c 'python3 /app/app.py open; python3 /app/app.py connect'
```

Chroniony plik zawiera fikcyjny token, a sieć laboratorium nie ma dostępu do Internetu.

Instalację na serwerze opisuje [VPS.md](deployment/VPS.md), a integrację z Wazuh [WAZUH.md](deployment/WAZUH.md).

## Próby i odtwarzanie

`run.py` sam uruchamia agenta, wykonuje scenariusz i zapisuje wynik. Ręcznie uruchomionego agenta trzeba wcześniej zatrzymać.

```bash
docker compose -f deployment/compose.yml --profile research up -d
sudo python3 analysis/run.py unrelated --variant V3     # wypisuje katalog próby
sudo python3 analysis/run.py unrelated --variant V4
sudo python3 analysis/summary.py runs/PRÓBA
```

Ten przykład pokazuje różnicę między wariantami. Powłoka i późniejsze operacje należą do niezależnych procesów, więc V3 błędnie zgłasza R4, a V4 nie. Listę scenariuszy wypisuje `python3 analysis/run.py --help`.

Zapisane zdarzenia można ocenić ponownie, bez sensora i uprawnień roota:

```bash
./build/observer -policy runs/PRÓBA/policy.json -replay runs/PRÓBA/events.jsonl -variant V3
```

Wyniki badań opisanych w pracy są w [research/20261121](research/20261121/README.md), a testy w [TESTING.md](TESTING.md).

## Ograniczenia

- Sensor obserwuje `openat`, `openat2` i `connect`. Nie widzi odczytu danych, operacji przez `io_uring` ani treści połączeń, dlatego alert R4 nie dowodzi wycieku pliku.
- Dozwolony program rozpoznajemy po pliku wykonywalnym. Wyjątek dla Pythona w roli `diagnostic` obejmuje więc każdy skrypt uruchomiony tym interpreterem.
- Przy przeciążeniu część zdarzeń może przepaść. Agent zapisuje liczbę strat i przerywa rozpoczęte sekwencje, więc może wtedy pominąć R4.
- Lista kontenerów odświeża się co sekundę. Działania z pierwszych chwil po starcie kontenera nie mają przypisanej roli i nie są oceniane.
- Administrator hosta może wyłączyć lub zmienić system.

## Historia repozytorium

Kod powstał przed założeniem tego repozytorium. Commity z grudnia 2026 r. pokazują jego porządkowanie i dodawanie kolejnych części, a nie pierwotny przebieg prac. Badania wykonano wcześniejszą wersją, zachowaną w archiwum wyników.
