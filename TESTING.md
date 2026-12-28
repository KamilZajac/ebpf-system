# Testy

## Testy bez uprawnień roota

```bash
sh deployment/build.sh
```

Skrypt kompiluje projekt w kontenerze i uruchamia testy Go, `go vet` oraz testy Pythona. Nie podłącza sond do jądra. Jeśli Go, clang i bpftool są na hoście, to samo robi `make check`, uruchamiane bez `sudo`.

| Pliki | Co sprawdzają |
|---|---|
| `model_test.go`, `policy_test.go` | układ rekordu z sensora i odrzucanie błędnej polityki |
| `rules_test.go` | reguły R1–R3, duplikaty, spóźnione zdarzenia i limit stanu |
| `correlation_test.go` | R4: kolejność, okno 30 s, pokrewieństwo procesów i brak każdego z wymaganych dowodów |
| `order_test.go`, `writer_test.go`, `replay_test.go` | porządkowanie, zapis wyników i odtwarzanie |
| `containers_linux_test.go` | rozpoznawanie cgroup i tożsamości pliku |
| `tests/*.py` | generator, podsumowania, harmonogram badań i konfiguracja Wazuh |

## Test na jądrze

Ten test podłącza wszystkie 11 sond i wykonuje prawdziwe operacje. Sprawdza ich liczbę i wyniki, sekwencję R4 oraz `exec` wywołany z wątku pobocznego. Wymaga uprawnień roota, a do kompilacji Go na hoście.

```bash
make
go test -c -o /tmp/observer-test ./agent
cd agent
sudo OBSERVER_KERNEL_TEST=1 /tmp/observer-test -test.run TestKernel -test.v
```

## Sprawdzenie na zapisach z badań

Obecną wersją agenta odtworzono wszystkie 187 zapisów z badań, w których działał sensor (pozostałe 20 przebiegów to próby V0). Wszystkie 358 alertów zgadza się z zapisanymi 21 listopada, z wyjątkiem czasu wykrycia, którego odtwarzanie nie ustala.

Zgodne są też tabele obliczone skryptami z `analysis/` i 50 odtworzeń na uszkodzonych danych.

## Sprawdzone jądra

| Jądro | Zakres |
|---|---|
| Ubuntu 7.0.0-30 | pełne badania z 21 listopada, wersja sprzed uporządkowania kodu |
| Debian 6.1.0-58 | `TestKernel`, wersja z 10 grudnia |
| Ubuntu 6.8.0-163 | `TestKernel` i scenariusze generatora, obecna wersja, maszyna wirtualna bez Dockera |

Sama wersja jądra nie wystarcza. Jeśli jednej z 11 sond nie da się podłączyć, agent kończy działanie z błędem, zamiast pracować z niepełnym obrazem.
