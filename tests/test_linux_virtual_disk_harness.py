# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check device admission without opening, attaching or writing a device."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_linux_virtual_disk as harness


class DeviceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.image = Path(self.temporary.name) / "owned.img"
        self.image.write_bytes(b"owned fixture")
        info = self.image.stat()
        self.record = {
            "name": "/dev/loop9",
            "back-file": str(self.image),
            "back-ino": info.st_ino,
            # util-linux pads both sides of this display column in JSON.
            "back-maj:min": f"{os.major(info.st_dev):8}:{os.minor(info.st_dev):<3}",
            "ro": True,
            "offset": 0,
            "sizelimit": 0,
            "partscan": False,
        }

    def test_exact_owned_binding(self):
        harness.verify_binding(self.record, "/dev/loop9", self.image, True)

    def test_changed_binding_is_rejected(self):
        for key, value in (
            ("name", "/dev/sda"),
            ("back-file", "/unowned"),
            ("back-ino", self.record["back-ino"] + 1),
            ("back-maj:min", "999:999"),
            ("ro", False),
            ("offset", 512),
            ("sizelimit", 512),
            ("partscan", True),
        ):
            with self.subTest(field=key), self.assertRaises(RuntimeError):
                harness.verify_binding(
                    {**self.record, key: value}, "/dev/loop9", self.image, True
                )

    def test_symlink_is_rejected(self):
        link = self.image.with_name("alias.img")
        link.symlink_to(self.image)
        with self.assertRaises(RuntimeError):
            harness.verify_binding(self.record, "/dev/loop9", link, True)

    def test_hardlinked_image_is_rejected(self):
        self.image.with_name("alias.img").hardlink_to(self.image)
        with self.assertRaises(RuntimeError):
            harness.verify_binding(self.record, "/dev/loop9", self.image, True)

    def test_requires_hosted_runner_before_commands(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(harness, "run") as command,
            self.assertRaises(RuntimeError),
        ):
            harness.main()
        command.assert_not_called()

    def test_expired_budget_starts_no_command(self):
        with (
            patch.object(harness.subprocess, "run") as command,
            self.assertRaises(RuntimeError),
        ):
            harness.run(["losetup"], deadline=harness.time.monotonic() - 1)
        command.assert_not_called()

    def test_command_timeout_is_limited_to_remaining_budget(self):
        with (
            patch.object(harness.time, "monotonic", return_value=100),
            patch.object(harness.subprocess, "run") as command,
        ):
            command.return_value.returncode = 0
            harness.run(["losetup"], deadline=102)
        self.assertEqual(command.call_args.kwargs["timeout"], 2)


if __name__ == "__main__":
    unittest.main()
