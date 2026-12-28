# Protokół badań systemu eBPF

Ustalono 21 listopada 2026 po kalibracji, przed właściwą serią. Badany jest prototyp laboratoryjny na jednym VPS, nie skuteczność ochrony produkcyjnej.

## Pytania i jednostka oceny

P1 dotyczy rozpoznania pełnego wzorca powłoka → udane otwarcie → próba TCP. P2 porównuje korelację kontenerową V3 z pochodzeniem procesów w V4. Role są używane w obu wariantach, więc nie przypisujemy różnicy wyłącznie roli. P3 obejmuje koszt zadania, CPU, pamięć i opóźnienia. P4 dotyczy braków, opóźnień i awarii przesyłania danych.

Jednostką klasyfikacji jest cały przebieg, a nie pojedynczy wiersz logu. Dla V2 sygnałem jest dowolny R1–R3, dla V3/V4 pełny R4. FP w tym porównaniu oznacza błędne wskazanie **pełnej sekwencji**; pojedynczy R2 lub R3 nadal może być uzasadnionym ostrzeżeniem bezpieczeństwa. Brak powłoki nie dowodzi bezpieczeństwa działania.

## Plan serii

1. **Skuteczność i kompletność:** 19 przypadków × 5 powtórzeń V4 na żywo. Osiem dodatnich: attack-direct, attack, repeat-connect, openat2, alias, ipv6, nonblock, thread-exec. Jedenaście ujemnych wobec R4: normal, diagnostic, diagnostic-shell, unrelated, cross-container, direct, threads, denied, wrong-order, expired, udp. Każdy blok zawiera wszystkie przypadki w kolejności losowanej z ziarnem 20261121. Każdy zapis jest następnie odtwarzany przez ten sam silnik w V2, V3 i V4. Identyczne wejście izoluje różnicę reguł. Opóźnienia pochodzą wyłącznie z przebiegów na żywo.
2. **Narzut:** 10 bloków, w każdym obciążenie normal i normal-parallel oraz V0–V4 w losowanej kolejności (ziarno 20261122). Każda próba wykonuje 2000 par openat + TCP. Drugi przypadek rozdziela je między 4 wątki. Rozgrzewka: 20 par poza pomiarem; oczekiwanie na wykrycie plików Wazuh: 12 s poza pomiarem, również w V0. Wazuh działa z jednakową konfiguracją. Wyniki obejmują czas Docker exec i zadania, nie budowę ani uruchomienie kolektora. Nie czyścimy cache. Nie uruchamiamy innych eksperymentów w trakcie próby.
3. **Granice pojemności:** flood 1000, 10000 i 50000 otwarć, po 3 powtórzenia V4. Zapisujemy oczekiwany i odebrany strumień, liczniki strat, przepełnienia stanu oraz zasoby. Próby ze stratą pozostają wynikami testu odporności; nie są prezentowane jako pełnowartościowy szybszy pomiar narzutu.
4. **Kontrolowane uszkodzenie zapisów:** usunięcie każdego z trzech dowodów R4, usunięcie relacji fork, duplikaty, przestawienie otwarcia za połączenie, oznaczona strata przed ostatnim etapem. To jawne przekształcenia rzeczywistych zapisów, a nie awarie sensora. Oryginały pozostają niezmienione.
5. **Integracja i eksploatacja:** nowy przebieg po gotowości czytnika, porównanie identyfikatorów w Wazuh, opóźnienie pojawienia się w indeksie mierzone przez odpytywanie; zatrzymanie i ponowny start czytnika; restart monitorowanego kontenera; dłuższa praca kolektora z obserwacją pamięci. Zakres faktycznie wykonanych prób zostanie wskazany w raporcie.

## Warunki i raportowanie

Przed serią narzutu zweryfikowano, że fabryczne `logcollector.vcheck_files` wynosi 64 s. Dla wszystkich pomiarów narzutu ustawiono tę wartość na 2 s. Po 12 s przygotowania skrypt dodatkowo potwierdza w dzienniku czytnika wykrycie trzech plików próby. Sam upływ czasu nie jest uznawany za gotowość Wazuh. Zmiana dotyczy wyłącznie konfiguracji integracji przed serią narzutu; seria funkcjonalna ocenia lokalny detektor i odtwarzanie danych.

Kalibracyjne próby z backlogiem odbiornika równym 5 nie należą do serii. Powodowały przestoje TCP; przed zamrożeniem konfiguracji ustawiono backlog 128. Weryfikacja generatora obejmuje propagowanie błędów wątków i serializację JSONL. Nie zmieniamy sensorów C, reguł Go ani polityki podczas serii.

Zapisujemy ziarna, harmonogram, skróty źródeł i binariów, jądro, obrazy, konfigurację oraz pełne dzienniki. Nie zapisujemy haseł ani pełnego środowiska kontenerów Wazuh. Żadna próba nie jest usuwana z powodu niekorzystnego wyniku. Błąd uruchomienia, brak dziennika, strata, brak dowodu albo błąd pomiaru otrzymuje osobną etykietę. Dodatkowa próba po naprawie nie zastępuje pierwotnej bez śladu.

CPU procesu odnosimy do jednego rdzenia, CPU hosta do 2 vCPU. CPU steal podajemy osobno, nie jako wykonanie kodu hosta. Liczniki cgroups rozdzielają laboratorium i Wazuh; pamięć cgroup obejmuje także cache. RSS Go nie obejmuje pamięci map eBPF. Czas zadania porównujemy w parach z V0 w tym samym bloku i obciążeniu; podajemy medianę, kwartyle i zakres. Przedział bootstrap dotyczy bloków tego laboratorium, nie wszystkich wdrożeń eBPF. Przy 10 powtórzeniach p99 czasu zadania nie jest miarodajny.

Kompletność operacji generatora sprawdzamy przez typ, wynik, ścieżkę lub cel, rolę i przedział zegara monotonicznego. PID wewnątrz kontenera różni się od PID hosta; nie porównujemy ich bez tłumaczenia. Raport odróżnia brak dopasowania od niejednoznacznego dopasowania.

Pomiary na VPS współdzielącym infrastrukturę z innymi maszynami mają ograniczoną powtarzalność. Wyniki mogą wykazać brak rozstrzygającej różnicy albo ograniczenie prototypu. Nie przeprowadzamy testów na cudzych usługach ani rzeczywistych danych; ruch pozostaje w sieci laboratoryjnej.
