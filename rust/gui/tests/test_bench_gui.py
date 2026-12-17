# SPDX-License-Identifier: AGPL-3.0-or-later
from pathlib import Path
import tempfile
import unittest

import bench_gui as bench


class BenchmarkChecks(unittest.TestCase):
    def setUp(self):
        self.lines = b"".join(f"{name}=100\n".encode() for name in sorted(bench.METRICS))

    def test_temporary_files_are_rejected_without_disclosing_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "qt"
            nested.mkdir()
            bench.check_scratch(root)
            (nested / "private-name").touch()
            with self.assertRaisesRegex(ValueError, "temporary") as ctx:
                bench.check_scratch(root)
            self.assertNotIn("private-name", str(ctx.exception))

    def test_temporary_directory_links_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alias").symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "temporary"):
                bench.check_scratch(root)

    def test_diagnostics_never_repeat_sensitive_values(self):
        for marker in bench.PRIVATE:
            for stdout, stderr in ((self.lines + marker, b""), (self.lines, marker)):
                with self.assertRaisesRegex(ValueError, "sensitive") as ctx:
                    bench.parse(stdout, stderr)
                self.assertNotIn(marker.decode(), str(ctx.exception))

    def test_malformed_or_incomplete_timings_fail_closed(self):
        self.assertEqual(len(bench.parse(self.lines, b"")), len(bench.METRICS))
        for data in (b"", self.lines + b"ready_us=1\n", self.lines + b"extra=42\n",
                     self.lines.replace(b"100", b"-1"), self.lines.replace(b"100", b"0"),
                     self.lines.replace(b"tick_max_us=100", b"tick_max_us=20")):
            with self.assertRaises(ValueError):
                bench.parse(data, b"")

    def test_p95_uses_nearest_rank_and_enforces_requested_limits(self):
        metrics = bench.summarize([dict.fromkeys(bench.METRICS, n) for n in range(20, 0, -1)])
        self.assertEqual(metrics["lock_us"], {"p50": 10, "p95": 19, "max": 20})
        self.assertEqual(bench.violations(metrics, {"lock_us": 19}), [])
        self.assertEqual(bench.violations(metrics, {"lock_us": 18}), ["lock_us"])
        for bad in ({}, [], {"bad": 1}, {"ready_us": True}, {"ready_us": 0}):
            with self.assertRaises(ValueError):
                bench.violations(metrics, bad)


if __name__ == "__main__":
    unittest.main()
