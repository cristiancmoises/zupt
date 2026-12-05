# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run real child processes against the legacy-reference rejection boundary."""

import sys
import tempfile
import unittest
from pathlib import Path

from extract_native import reject, reject_reference


class ReferenceRejectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="zupt-reference-rejection-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.script = self.work / "process.py"

    def script_body(self, source):
        self.script.write_text(source, encoding="utf-8")
        return (sys.executable, self.work, "-B", self.script)

    def test_reference_allows_silent_exit_one(self):
        reject_reference(*self.script_body("raise SystemExit(1)\n"))
        self.assertEqual({p.name for p in self.work.iterdir()}, {"process.py"})

    def test_reference_allows_diagnostic_exit_one(self):
        reject_reference(
            *self.script_body(
                "import sys\nsys.stderr.write('fixture diagnostic')\nraise SystemExit(1)\n"
            )
        )

    def test_reference_rejects_success_and_other_exit_statuses(self):
        for status in (0, 2, 127):
            with (
                self.subTest(status=status),
                self.assertRaisesRegex(AssertionError, "expected reference exit 1"),
            ):
                reject_reference(*self.script_body(f"raise SystemExit({status})\n"))

    def test_reference_rejects_terminated_process(self):
        with self.assertRaisesRegex(AssertionError, "expected reference exit 1"):
            reject_reference(
                *self.script_body(
                    "import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n"
                )
            )

    def test_reference_rejects_stdout_even_with_exit_one(self):
        with self.assertRaisesRegex(AssertionError, "expected reference exit 1"):
            reject_reference(
                *self.script_body(
                    "print('unexpected plaintext')\nraise SystemExit(1)\n"
                )
            )

    def test_reference_rejects_new_output(self):
        with self.assertRaisesRegex(AssertionError, "changed files or left staging"):
            reject_reference(
                *self.script_body(
                    "from pathlib import Path\nPath('staging').mkdir()\nraise SystemExit(1)\n"
                )
            )

    def test_reference_rejects_existing_output_changes(self):
        (self.work / "sentinel").write_bytes(b"preserve this")
        with self.assertRaisesRegex(AssertionError, "changed files or left staging"):
            reject_reference(
                *self.script_body(
                    "from pathlib import Path\nPath('sentinel').write_bytes(b'changed')\nraise SystemExit(1)\n"
                )
            )

    def test_rust_rejection_still_requires_diagnostic(self):
        with self.assertRaisesRegex(AssertionError, "expected diagnostic and exit 1"):
            reject(*self.script_body("raise SystemExit(1)\n"))
        reject(
            *self.script_body(
                "import sys\nsys.stderr.write('fixture diagnostic')\nraise SystemExit(1)\n"
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
