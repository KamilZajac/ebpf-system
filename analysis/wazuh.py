"""Połączenie z laboratoryjnym Wazuh: gotowość czytnika i rekordy w indeksie."""
import base64
import json
import os
import ssl
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CA_FILE = ROOT / "deployment/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem"
READER = "ebpf-thesis-wazuh-ebpf.reader-1"
ARCHIVES = "/wazuh-archives-*/_search"


def request(path, body):
    """Wysyła zapytanie do indeksatora. Hasło konta admin podaje zmienna WAZUH_PASSWORD."""
    context = ssl.create_default_context(cafile=CA_FILE)
    # Laboratoryjny certyfikat nie ma rozszerzenia keyUsage ani nazwy 127.0.0.1.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    context.check_hostname = False
    token = base64.b64encode(f"admin:{os.environ['WAZUH_PASSWORD']}".encode()).decode()
    query = urllib.request.Request(
        "https://127.0.0.1:9200" + path, data=json.dumps(body).encode(),
        headers={"Authorization": "Basic " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(query, context=context, timeout=30) as response:
        return json.load(response)


def wait_for_reader(folder, timeout=90):
    """Czeka, aż czytnik znajdzie pliki próby. Inaczej pominąłby jej początek."""
    pid = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", READER], text=True).strip()
    log = Path(f"/proc/{pid}/root/var/ossec/logs/ossec.log")
    deadline = time.monotonic() + timeout
    while True:
        text = log.read_text(errors="replace")
        if all(f"{folder.name}/{name}.jsonl" in text for name in ("events", "alerts", "health")):
            return
        if time.monotonic() > deadline:
            raise RuntimeError("Czytnik Wazuh nie znalazł plików próby")
        time.sleep(1)


def wait_until_indexed(alerts, timeout=120):
    """Mierzy czas od wykrycia do pojawienia się alertu w indeksie.

    Wynik jest górnym oszacowaniem, bo obejmuje też odstęp między zapytaniami.
    """
    detected = {a["event_id"]: a["detected_mono_ns"] for a in alerts}
    latency = {}
    query = {"size": 1000, "_source": ["data.event_id"], "query": {"terms": {"data.event_id": list(detected)}}}
    deadline = time.monotonic() + timeout
    while len(latency) < len(detected) and time.monotonic() < deadline:
        hits = request(ARCHIVES, query)["hits"]["hits"]
        now = time.monotonic_ns()
        for event_id in (hit["_source"]["data"]["event_id"] for hit in hits):
            latency.setdefault(event_id, (now - detected[event_id]) / 1e6)
        time.sleep(0.5)
    return dict(expected=len(detected), found=len(latency), latency_upper_bound_ms=latency,
                missing_ids=sorted(detected.keys() - latency.keys()))


def export(epoch):
    """Pobiera wszystkie rekordy jednego uruchomienia kolektora, strona po stronie."""
    page = request(ARCHIVES + "?scroll=1m", {
        "size": 1000, "sort": ["_doc"], "_source": ["data.event_id", "data.kind", "timestamp"],
        "query": {"term": {"data.collector_epoch": epoch}}})
    rows = []
    while page["hits"]["hits"]:
        rows.extend(page["hits"]["hits"])
        page = request("/_search/scroll", {"scroll": "1m", "scroll_id": page["_scroll_id"]})
    return rows
