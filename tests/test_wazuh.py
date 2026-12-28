import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

DEPLOYMENT = Path(__file__).resolve().parents[1] / "deployment"


class WazuhTests(unittest.TestCase):
    def test_each_agent_rule_has_one_wazuh_rule(self):
        rules = ET.parse(DEPLOYMENT / "wazuh-rules.xml").getroot().findall("rule")
        ids = [rule.get("id") for rule in rules]
        self.assertEqual(len(ids), len(set(ids)))
        mapped = {field.text: rule.get("id") for rule in rules
                  for field in rule.findall("field") if field.get("name") == "rule_id"}
        self.assertEqual(mapped, {"^R1$": "100101", "^R2$": "100102", "^R3$": "100103", "^R4$": "100104"})

    def test_reader_sends_only_collector_files(self):
        config = ET.parse(DEPLOYMENT / "wazuh-agent.conf").getroot()
        files = {Path(item.findtext("location")).name for item in config.findall("localfile")}
        self.assertEqual(files, {"events.jsonl", "alerts.jsonl", "health.jsonl"})


if __name__ == "__main__":
    unittest.main()
