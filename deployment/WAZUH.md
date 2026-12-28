# Integracja z Wazuh

Agent Go sam wykrywa naruszenia i zapisuje je do plików JSONL. Wazuh odczytuje te pliki, nadaje alertom poziom ważności i pokazuje je w panelu. Awaria Wazuh nie zatrzymuje więc wykrywania.

| Plik | Rola |
|---|---|
| `wazuh-compose.yml` | nakładka na oficjalny plik Compose: porty tylko na localhost i dodatkowy czytnik plików |
| `wazuh-agent.conf` | konfiguracja czytnika |
| `wazuh-rules.xml` | reguły 100100–100105 |
| `wazuh-internal.conf` | częstość szukania nowych plików przez czytnik |
| `wazuh-archives.sh` | włącza indeksowanie wszystkich zdarzeń, a nie tylko alertów |

## Uruchomienie

Potrzebne są Git i Docker Compose 2.24.4 lub nowszy. Polecenia zaczynamy w głównym katalogu projektu:

```bash
mkdir -p runs
git clone --depth 1 --branch v4.14.10 https://github.com/wazuh/wazuh-docker.git deployment/wazuh-docker
sudo sysctl -w vm.max_map_count=262144

cd deployment/wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose -f docker-compose.yml -f ../../wazuh-compose.yml up -d
```

Panel działa pod adresem https://localhost:8443. Login i hasło są w oficjalnym `docker-compose.yml`. Są to dane fabryczne, dlatego poza odizolowanym laboratorium trzeba je zmienić.

## Sprawdzenie reguł

W katalogu `single-node`, po próbie, w której powstał alert (`PRÓBA` to nazwa jej katalogu):

```bash
head -n 1 ../../../runs/PRÓBA/alerts.jsonl |
  docker compose -f docker-compose.yml -f ../../wazuh-compose.yml exec -T wazuh.manager /var/ossec/bin/wazuh-logtest
```

| Reguła agenta | Reguła Wazuh | Poziom |
|---|---|---|
| R1 | 100101 | 6 |
| R2 | 100102 | 7 |
| R3 | 100103 | 7 |
| R4 | 100104 | 12 |
| straty zgłoszone przez kolektor | 100105 | 5 |

## Przeglądanie wyników

W widoku **Threat hunting** wystarczy filtr `data.source: "ebpf-thesis"`. Najważniejsze pola to `data.rule_id`, `data.role`, `data.container_instance`, `data.episode_id` i `data.quality`. W alercie R4 pole `data.evidence_ids` wskazuje trzy zdarzenia źródłowe. Same zdarzenia są w indeksie `wazuh-archives-*`.

Czytnik potrzebuje kilku sekund na znalezienie plików nowej próby. Przed pokazem najlepiej uruchomić kolektor, chwilę odczekać i dopiero wtedy wykonać scenariusz.

## Kontrola dostarczenia

Rekordy wybranej próby trzeba wyeksportować z indeksu do tablicy JSON i porównać z lokalnym plikiem:

```bash
python3 analysis/delivery.py runs/PRÓBA/alerts.jsonl eksport.json
```

Skrypt wypisze brakujące i powtórzone identyfikatory. API indeksatora zwraca wyniki stronami, więc eksport musi objąć wszystkie strony.

## Źródła

- [Wdrożenie Wazuh w Dockerze](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
- [Dekoder JSON](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html)
- [Odczyt plików przez localfile](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
