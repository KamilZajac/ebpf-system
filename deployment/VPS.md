# Uruchomienie na serwerze

Badania wykonano na serwerze z Ubuntu 26.04, jądrem 7.0, dwoma vCPU i 4 GB RAM. Agent działa bezpośrednio na hoście jako usługa systemd, a kontenery laboratorium i Wazuh w Dockerze.

Serwer musi mieć architekturę x86_64, cgroup v2, plik `/sys/kernel/btf/vmlinux` oraz Dockera z wtyczką Compose. Polecenia wykonuje root.

## Instalacja

Przed instalacją warto sprawdzić wersję jądra poleceniem `uname -r`. Wersja 7.0.0-44 z Ubuntu gubi część zdarzeń, co opisuje [TESTING.md](../TESTING.md).

Projekt powinien znaleźć się w `/opt/ebpf-thesis`, bo tę ścieżkę zawiera plik usługi.

```bash
git clone <adres-repozytorium> /opt/ebpf-thesis
cd /opt/ebpf-thesis
sh deployment/build.sh

cp deployment/ebpf-thesis.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ebpf-thesis
```

`build.sh` kompiluje sensor i agenta w kontenerze, a potem uruchamia testy. Na serwerze nie trzeba więc instalować Go ani clang.

## Praca z usługą

```bash
systemctl status ebpf-thesis
journalctl -u ebpf-thesis -f      # alerty na bieżąco
systemctl restart ebpf-thesis     # nowy katalog wyników
systemctl stop ebpf-thesis        # przed próbami z analysis/run.py
```

Każde uruchomienie zapisuje wyniki w nowym katalogu `runs/`. Stare wyniki nie są usuwane, a stan kolektora jest zapisywany co sekundę także bez ruchu, więc trzeba pilnować miejsca na dysku.

Po restarcie całego serwera kontenery i agent uruchamiają się prawie jednocześnie. Agent może wtedy zgłosić stratę zdarzeń, a jej licznik nie zeruje się do końca jego pracy. Przed pokazem lub badaniem najlepiej zrestartować samą usługę.

Przykładowy atak, po którym w dzienniku powinny pojawić się R1, R2, R3 i R4:

```bash
docker compose -f deployment/compose.yml exec -T report \
  /bin/sh -c 'python3 /app/app.py open; python3 /app/app.py connect'
```

Skrypt `analysis/run.py` uruchamia własnego agenta. Usługa musi być wtedy zatrzymana, żeby nie działały dwa kolektory naraz.

## Wazuh

Instalację opisuje [WAZUH.md](WAZUH.md). Na serwerze z 4 GB pamięci dochodzi trzeci plik, z limitami:

```bash
cd /opt/ebpf-thesis/deployment/wazuh-docker/single-node
docker compose -f docker-compose.yml -f ../../wazuh-compose.yml -f ../../wazuh-limits.yml up -d
```

Fabryczne hasła trzeba zmienić zgodnie z [dokumentacją Wazuh](https://documentation.wazuh.com/current/deployment-options/docker/container-usage.html#docker-changing-password). Nowych haseł nie wolno zapisywać w repozytorium.

Wszystkie porty Wazuh są dostępne tylko lokalnie. Panel otwiera się przez tunel SSH, uruchomiony na własnym komputerze:

```bash
ssh -N -L 8443:127.0.0.1:8443 root@<adres-vps>
```

Dopóki tunel działa, panel jest pod adresem https://localhost:8443. Certyfikat jest wystawiony przez laboratorium, dlatego przeglądarka pokaże ostrzeżenie.

`docker compose ... stop` zatrzymuje Wazuh bez utraty danych. Usunięcie wolumenów kasuje indeksy.
