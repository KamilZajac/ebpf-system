import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))
from delivery import compare
from resources import host_load
from run import CASES, POSITIVE, REPEATED
from summary import classify, summarize


class AnalysisTests(unittest.TestCase):
    def test_delivery_loss_and_duplicates(self):
        result = compare([{"event_id": "a"}, {"event_id": "b"}], [{"data": {"event_id": "a"}}] * 2)
        self.assertEqual(result["missing"], ["b"])
        self.assertEqual(result["duplicates"], {"a": 2})

    def test_missing_observation_is_not_true_negative(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            trial = dict(case="normal", variant="V4", expected_r4=False, elapsed_seconds=1)
            (folder / "trial.json").write_text(json.dumps(trial))
            result = summarize(folder)
        self.assertFalse(result["technically_valid"])
        self.assertIsNone(result["classification"])

    def test_classification(self):
        single, sequence = Counter(R2=1), Counter(R1=1, R2=1, R3=1, R4=1)
        self.assertEqual(classify("V4", sequence, True), "TP")
        self.assertEqual(classify("V4", single, True), "FN")
        self.assertEqual(classify("V4", single, False), "TN")
        self.assertEqual(classify("V2", single, False), "FP")
        self.assertIsNone(classify("V1", Counter(), False))

    def test_host_load_excludes_waiting_and_steal(self):
        #                    user nice system idle iowait irq softirq steal
        load, steal = host_load([0] * 8, [20, 0, 20, 40, 10, 0, 0, 10])
        self.assertEqual((load, steal), (40, 10))

    def test_case_groups_name_existing_cases(self):
        self.assertLessEqual(POSITIVE | REPEATED, CASES.keys())


if __name__ == "__main__":
    unittest.main()
