import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))
from research import FUNCTIONAL_CASES, schedule
from research_faults import transform
from research_tables import count_workload, match_operations
from run import CASES


def opened(event_id="a", result=3, entered=12, time=16):
    return dict(event_id=event_id, Type=4, Result=result, Entered=entered, Time=time, Syscall=257,
                requested_path="/data/input", context={"role": "report"})


class ResearchTests(unittest.TestCase):
    def test_schedule_is_balanced_and_repeatable(self):
        functional = schedule("functional")
        self.assertEqual(len(functional), 95)
        for block in range(1, 6):
            self.assertEqual({t["case"] for t in functional if t["block"] == block}, set(FUNCTIONAL_CASES))
        performance = schedule("performance")
        self.assertEqual(performance, schedule("performance"))
        self.assertEqual(len({(t["block"], t["case"], t["variant"]) for t in performance}), 100)
        self.assertEqual(len(schedule("stress")), 9)
        self.assertLessEqual(set(FUNCTIONAL_CASES), CASES.keys())

    def test_operation_matches_event_with_same_result_and_time(self):
        truth = [dict(operation="openat", service="report", path="/data/input", result=3, started_ns=10, finished_ns=20)]
        self.assertEqual(match_operations(truth, [opened()])["matched"], 1)
        self.assertEqual(match_operations(truth, [opened(result=-2)])["missing"], 1)
        self.assertEqual(match_operations(truth, [opened(time=21)])["missing"], 1)
        self.assertEqual(match_operations(truth * 2, [opened()])["missing"], 1)

    def test_workload_count_excludes_warmup_and_detects_wrong_result(self):
        truth = [dict(operation="openat", path="/data/input", result=3)]
        warmup = opened("warmup", entered=2, time=6)
        self.assertEqual(count_workload(truth, [warmup, opened()], 10, 20), dict(missing=0, extra=0))
        self.assertEqual(count_workload(truth, [opened(result=-2)], 10, 20), dict(missing=1, extra=1))

    def test_fault_keeps_original_intact(self):
        source = [dict(event_id=str(i), Type=kind, Quality=0, context={}, loss_epoch=0, collector_epoch="epoch")
                  for i, kind in enumerate((2, 1, 4, 5))]
        evidence = ["0", "2", "3"]

        def order(mode):
            return [e["event_id"] for e in transform(source, evidence, mode)]
        self.assertEqual(order("drop-open"), ["0", "1", "3"])
        self.assertEqual(order("drop-fork"), ["0", "2", "3"])
        self.assertEqual(order("late-open"), ["0", "1", "3", "2"])
        self.assertEqual(len(order("duplicates")), 8)
        self.assertEqual([e["loss_epoch"] for e in transform(source, evidence, "marked-loss")], [0, 0, 0, 1])
        self.assertNotIn("context", transform(source, evidence, "no-context")[2])
        self.assertEqual(order("original"), ["0", "1", "2", "3"])
        self.assertIn("context", source[2])


if __name__ == "__main__":
    unittest.main()
