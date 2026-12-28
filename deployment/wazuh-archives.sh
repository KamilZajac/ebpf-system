#!/bin/sh
# Włącza zapis i indeksowanie wszystkich zdarzeń, a nie tylko alertów.
# Obraz odtwarza oba pliki przy starcie, dlatego skrypt działa w kontenerze po jego konfiguracji.
set -eu
ossec=/var/ossec/etc/ossec.conf
filebeat=/etc/filebeat/filebeat.yml

sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' "$ossec"
sed -i '/archives:/{n;s/enabled: false/enabled: true/;}' "$filebeat"

grep -q '<logall_json>yes</logall_json>' "$ossec"
grep -A 1 'archives:' "$filebeat" | grep -q 'enabled: true'
