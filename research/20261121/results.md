# Wyniki badań

Plik tworzy `analysis/research_report.py` na podstawie zapisów prób.

## Wykrywanie pełnej sekwencji

| Wariant | TP | FP | FN | TN | Precyzja [%] | Czułość [%] | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| V2 | 40 | 40 | 0 | 15 | 50,0 | 100,0 | 0,667 |
| V3 | 40 | 5 | 0 | 50 | 88,9 | 100,0 | 0,941 |
| V4 | 40 | 0 | 0 | 55 | 100,0 | 100,0 | 1,000 |

Dziennik generatora zawiera 297 operacji. Zdarzenie sensora znaleziono dla 297, a brakuje 0.

![Fałszywe wskazania](figures/falszywe-sekwencje.svg)

## Czas zadania i zużycie zasobów

Mediany z prób. CPU agenta i Wazuh podano w procentach jednego rdzenia, a CPU hosta w procentach całej maszyny.

| Obciążenie | Wariant | n | Czas [s] | CPU agenta [%] | CPU hosta [%] | CPU Wazuh [%] | Maks. RSS agenta [MiB] |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 wątek | V0 | 10 | 9,11 | 0,00 | 24,55 | 4,77 | 0,00 |
| 1 wątek | V1 | 10 | 6,44 | 12,57 | 86,72 | 92,97 | 43,73 |
| 1 wątek | V2 | 10 | 6,49 | 13,43 | 90,74 | 99,19 | 45,36 |
| 1 wątek | V3 | 10 | 6,61 | 12,96 | 86,94 | 95,57 | 44,23 |
| 1 wątek | V4 | 10 | 6,58 | 12,62 | 84,16 | 95,39 | 43,48 |
| 4 wątki | V0 | 10 | 7,28 | 0,00 | 32,22 | 4,76 | 0,00 |
| 4 wątki | V1 | 10 | 4,84 | 13,92 | 86,36 | 86,88 | 45,36 |
| 4 wątki | V2 | 10 | 5,84 | 14,01 | 87,16 | 89,86 | 45,86 |
| 4 wątki | V3 | 10 | 6,67 | 11,96 | 86,11 | 83,95 | 45,60 |
| 4 wątki | V4 | 10 | 5,74 | 14,48 | 87,28 | 88,48 | 44,29 |

Zmiana czasu względem V0 z tego samego bloku, z 95-procentowym przedziałem ufności:

| Obciążenie | Wariant | Mediana zmiany [%] | Przedział [%] |
| --- | --- | --- | --- |
| 1 wątek | V1 | -30,73 | od -43,88 do -18,78 |
| 1 wątek | V2 | -25,70 | od -38,95 do -21,52 |
| 1 wątek | V3 | -27,19 | od -35,77 do -16,09 |
| 1 wątek | V4 | -29,91 | od -38,15 do -17,23 |
| 4 wątki | V1 | -25,35 | od -48,17 do -6,34 |
| 4 wątki | V2 | -15,54 | od -33,99 do 1,35 |
| 4 wątki | V3 | -9,83 | od -20,78 do 13,64 |
| 4 wątki | V4 | -20,92 | od -30,01 do 6,53 |

Połączenia generatora trwające co najmniej 100 ms:

| Obciążenie | Wariant | Liczba | Najdłuższe [ms] |
| --- | --- | --- | --- |
| 1 wątek | V0 | 72 | 1064,34 |
| 1 wątek | V4 | 32 | 1070,61 |
| 4 wątki | V0 | 185 | 1070,59 |
| 4 wątki | V4 | 92 | 1073,72 |

Ujemna zmiana czasu nie oznacza, że eBPF przyspiesza aplikację. Bez kolektora było więcej długich połączeń, więc z czasu całego zadania nie da się wyznaczyć kosztu samych sensorów.

Największy udział CPU steal: 0,00%. Okresy ograniczania CPU przez cgroups: 0.

![Czas zadania](figures/czas-zadania.svg)

![Zasoby agenta](figures/zasoby-agenta.svg)

## Opóźnienie alertów

| Pomiar | n | Mediana | p95 | Maksimum |
| --- | --- | --- | --- | --- |
| Zgłoszenie R4 przez agenta [ms] | 40 | 111,60 | 119,39 | 120,43 |
| Pojawienie się w indeksie Wazuh [s] | 40 | 4,26 | 9,83 | 10,59 |

## Przeciążenie

| Otwarcia | Próba | Otwarcia na sekundę | Zapisane | Straty bufora | Straty odbioru | Straty zapisu | Przepełnienia stanu |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | 1 | 35195 | 1000 | 0 | 0 | 0 | 0 |
| 1000 | 2 | 10550 | 1000 | 0 | 0 | 0 | 0 |
| 1000 | 3 | 15860 | 1000 | 0 | 0 | 0 | 0 |
| 10000 | 1 | 84857 | 7620 | 1326 | 1055 | 0 | 0 |
| 10000 | 2 | 85270 | 8221 | 0 | 1780 | 0 | 0 |
| 10000 | 3 | 27670 | 8004 | 0 | 1997 | 0 | 0 |
| 50000 | 1 | 36997 | 9671 | 25172 | 15158 | 0 | 0 |
| 50000 | 2 | 28508 | 9726 | 26920 | 13355 | 0 | 0 |
| 50000 | 3 | 57782 | 9458 | 8551 | 31992 | 0 | 0 |

## Niepełne dane

Reguły odtworzono na zmienionych kopiach zapisów scenariusza `attack`.

| Zmiana | n | Alerty R4 | Zgodne z oczekiwaniem |
| --- | --- | --- | --- |
| zapis bez zmian | 5 | 5 | 5 |
| bez uruchomienia powłoki | 5 | 0 | 5 |
| bez otwarcia pliku | 5 | 0 | 5 |
| bez połączenia | 5 | 0 | 5 |
| bez zdarzeń fork | 5 | 0 | 5 |
| każde zdarzenie dwa razy | 5 | 5 | 5 |
| otwarcie dostarczone po połączeniu | 5 | 0 | 5 |
| zgłoszona strata przed połączeniem | 5 | 0 | 5 |
| restart kolektora przed połączeniem | 5 | 0 | 5 |
| otwarcie bez kontekstu kontenera | 5 | 0 | 5 |

## Dostarczanie do Wazuh i restarty

| Przebieg | Plik | Rekordy | Odebrane | Brakujące | Powtórzone |
| --- | --- | --- | --- | --- | --- |
| główny | events.jsonl | 35708 | 35708 | 0 | 0 |
| główny | alerts.jsonl | 69 | 69 | 0 | 0 |
| główny | health.jsonl | 437 | 436 | 1 | 0 |
| po restarcie kolektora | events.jsonl | 663 | 663 | 0 | 0 |
| po restarcie kolektora | alerts.jsonl | 5 | 5 | 0 | 0 |
| po restarcie kolektora | health.jsonl | 20 | 18 | 2 | 0 |

- Przerwa czytnika Wazuh (30,35 s): dotarło 20 z 20 alertów.
- Sekwencja rozdzielona restartem kontenera: nowe alerty R4: 0.
- Sekwencja rozdzielona restartem kolektora: alerty R4: 0.

## Pamięć w czasie pracy

Przez 302,1 s generator wykonał 111 zadań. Pamięć RSS agenta wynosiła od 32,15 do 33,15 MiB, a mapy eBPF zajmowały 6,32 MiB.

![Pamięć agenta](figures/stabilnosc-rss.svg)
