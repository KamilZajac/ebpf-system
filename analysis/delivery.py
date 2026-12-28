"""Sprawdza, czy wszystkie lokalne rekordy dotarły do indeksu Wazuh."""
import argparse
import json
from collections import Counter
from pathlib import Path


def load(path):
    """Czyta tablicę JSON (eksport z indeksu) albo plik JSONL (dziennik agenta)."""
    text = path.read_text()
    if text.lstrip().startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def compare(local, exported):
    expected = {record["event_id"] for record in local}
    documents = (item.get("_source", item).get("data", {}) for item in exported)
    received = Counter(data["event_id"] for data in documents if data.get("event_id") in expected)
    return dict(
        expected=len(expected),
        received_unique=len(received),
        missing=sorted(expected - received.keys()),
        duplicates={event_id: n for event_id, n in received.items() if n > 1})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("local", type=Path, help="np. runs/PRÓBA/alerts.jsonl")
    parser.add_argument("export", type=Path, help="dokumenty wyeksportowane z indeksu Wazuh")
    args = parser.parse_args()
    print(json.dumps(compare(load(args.local), load(args.export)), indent=2))
