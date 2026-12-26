import errno
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workload"))
import app


class WorkloadTests(unittest.TestCase):
    def test_parallel_workload_preserves_operation_count(self):
        with patch.object(app, "file_open") as opened, patch.object(app, "connection") as connected:
            app.normal_parallel("7")
        self.assertEqual(opened.call_count, 7)
        self.assertEqual(connected.call_count, 7)

    def test_open_reports_real_results(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "record") as record:
            path = str(Path(directory) / "file")
            Path(path).write_text("test")
            for method in ("openat", "openat2"):
                self.assertGreaterEqual(app.file_open(path, method), 0)
                self.assertEqual(app.file_open(path + "-missing", method), -errno.ENOENT)
        self.assertEqual(record.call_count, 4)

    def test_connect_reports_real_results(self):
        with patch.object(app, "record"):
            with socket.create_server(("127.0.0.1", 0)) as receiver, \
                    patch.object(app, "PORT", receiver.getsockname()[1]):
                self.assertEqual(app.connection("127.0.0.1"), 0)
                receiver.close()
                self.assertEqual(app.connection("127.0.0.1"), -errno.ECONNREFUSED)


if __name__ == "__main__":
    unittest.main()
