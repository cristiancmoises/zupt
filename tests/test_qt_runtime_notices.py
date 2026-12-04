# SPDX-License-Identifier: AGPL-3.0-or-later
"""Focused tests for the offline Qt source-notice extractor."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "prepare-qt-runtime-notices.py"
MODULES = ("qtbase", "qtdeclarative", "qtsvg", "qttools", "qttranslations")

sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("prepare_qt_runtime_notices", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
notices = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = notices
SPEC.loader.exec_module(notices)


def make_archives(directory: Path, contents: dict[str, dict[str, bytes]]):
    pins = {}
    for module in MODULES:
        filename = f"{module}-everywhere-src-6.8.3.zip"
        archive = directory / filename
        root = f"{module}-everywhere-src-6.8.3/"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for relative, data in contents.get(
                module, {"LICENSE": b"original license\n"}
            ).items():
                output.writestr(root + relative, data)
        data = archive.read_bytes()
        pins[module] = notices.ArchivePin(
            filename=filename,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            url=f"https://example.invalid/qt/{filename}",
        )
    return pins


class QtRuntimeNoticesTests(unittest.TestCase):
    def test_preserves_original_notice_bytes_and_emits_deterministic_provenance(self):
        with tempfile.TemporaryDirectory(prefix="qt-notice-test-") as temporary:
            root = Path(temporary)
            archives = root / "archives"
            archives.mkdir()
            attribution = (
                b'{"Name":"fixture","Comment":"first","Comment":"second",'
                b'"Description":"control \x01 byte","Path":"source/tree",'
                b'"LicenseFile":"../LICENSE.txt"}'
            )
            plural_attribution = (
                b'{"Name":"plural fixture","Path":"component/path",'
                b'"LicenseFiles":["LICENSE-A.txt","LICENSE-B.txt"],'
                b'"CopyrightFile":"COPYRIGHT.txt"}'
            )
            pins = make_archives(
                archives,
                {
                    "qtbase": {
                        "LICENSE": b"root legal bytes\n",
                        "LICENSES/README": b"license index bytes\n",
                        "src/gui/qt_attribution.json": attribution,
                        "src/LICENSE.txt": b"component license bytes\n",
                        "src/lib/qt_attribution.json": plural_attribution,
                        "src/lib/LICENSE-A.txt": b"license A\n",
                        "src/lib/LICENSE-B.txt": b"license B\n",
                        "src/lib/COPYRIGHT.txt": b"copyright\n",
                        "bin/ignored.dll": b"not a notice\n",
                    },
                    "qttranslations": {
                        "LICENSES/translations.txt": b"translation license\n"
                    },
                },
            )
            first = root / "first"
            second = root / "second"

            notices.prepare(archives, first, pins=pins)
            notices.prepare(archives, second, pins=pins)

            base = first / "qt-licenses" / "qtbase"
            self.assertEqual(
                (base / "src/gui/qt_attribution.json").read_bytes(), attribution
            )
            self.assertEqual(
                (base / "src/LICENSE.txt").read_bytes(), b"component license bytes\n"
            )
            self.assertEqual(
                (base / "src/lib/LICENSE-A.txt").read_bytes(), b"license A\n"
            )
            self.assertEqual(
                (base / "src/lib/LICENSE-B.txt").read_bytes(), b"license B\n"
            )
            self.assertEqual(
                (base / "src/lib/COPYRIGHT.txt").read_bytes(), b"copyright\n"
            )
            self.assertEqual((base / "LICENSE").read_bytes(), b"root legal bytes\n")
            self.assertEqual(
                (base / "LICENSES/README").read_bytes(), b"license index bytes\n"
            )
            self.assertFalse((base / "bin/ignored.dll").exists())
            self.assertEqual(
                (
                    first / "qt-licenses/qttranslations/LICENSES/translations.txt"
                ).read_bytes(),
                b"translation license\n",
            )
            self.assertEqual(
                (first / "MANIFEST.txt").read_bytes(),
                (second / "MANIFEST.txt").read_bytes(),
            )
            self.assertEqual(
                (first / "QT-NOTICE.txt").read_bytes(),
                (second / "QT-NOTICE.txt").read_bytes(),
            )
            manifest = (first / "MANIFEST.txt").read_text(encoding="utf-8")
            for pin in pins.values():
                self.assertIn(pin.url, manifest)
                self.assertIn(pin.sha256, manifest)
            index = (first / "QT-NOTICE.txt").read_text(encoding="utf-8")
            self.assertIn("installed component inventory", index)

    def test_bad_last_archive_fails_before_creating_output(self):
        with tempfile.TemporaryDirectory(prefix="qt-notice-test-") as temporary:
            root = Path(temporary)
            archives = root / "archives"
            archives.mkdir()
            pins = make_archives(archives, {})
            last = archives / pins["qttranslations"].filename
            last.write_bytes(last.read_bytes() + b"tampered")
            output = root / "out"

            with self.assertRaises(notices.NoticeError):
                notices.prepare(archives, output, pins=pins)

            self.assertFalse(output.exists())
            self.assertEqual(list(root.glob(".out.qt-notices-*")), [])

    def test_unsafe_member_and_missing_license_reference_fail_without_output(self):
        cases = (
            {"qtbase": {"../escape.txt": b"outside"}},
            {
                "qtbase": {
                    "src/qt_attribution.json": b'{"LicenseFile":"missing.txt"}',
                }
            },
            {
                "qtbase": {
                    "src/qt_attribution.json": (
                        b'{"LicenseFile":"one.txt","LicenseFile":"two.txt"}'
                    ),
                    "src/one.txt": b"one",
                    "src/two.txt": b"two",
                }
            },
        )
        for contents in cases:
            with (
                self.subTest(contents=tuple(contents)),
                tempfile.TemporaryDirectory(prefix="qt-notice-test-") as temporary,
            ):
                root = Path(temporary)
                archives = root / "archives"
                archives.mkdir()
                pins = make_archives(archives, contents)
                output = root / "out"

                with self.assertRaises(notices.NoticeError):
                    notices.prepare(archives, output, pins=pins)

                self.assertFalse(output.exists())
                self.assertFalse((root / "escape.txt").exists())

    def test_duplicate_members_and_existing_output_are_rejected_without_replacement(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="qt-notice-test-") as temporary:
            root = Path(temporary)
            archives = root / "archives"
            archives.mkdir()
            pins = make_archives(archives, {})
            path = archives / pins["qtbase"].filename
            root_name = "qtbase-everywhere-src-6.8.3/"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(path, "a") as output:
                    output.writestr(root_name + "LICENSE", b"duplicate")
            data = path.read_bytes()
            pins["qtbase"] = notices.ArchivePin(
                filename=pins["qtbase"].filename,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                url=pins["qtbase"].url,
            )
            with self.assertRaises(notices.NoticeError):
                notices.prepare(archives, root / "bad", pins=pins)

            existing = root / "existing"
            existing.mkdir()
            marker = existing / "keep.txt"
            marker.write_bytes(b"keep")
            with self.assertRaises(notices.NoticeError):
                notices.prepare(archives, existing, pins=pins)
            self.assertEqual(marker.read_bytes(), b"keep")

    def test_duplicate_archive_root_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="qt-notice-test-") as temporary:
            root = Path(temporary)
            archives = root / "archives"
            archives.mkdir()
            pins = make_archives(archives, {})
            path = archives / pins["qtbase"].filename
            archive_root = "qtbase-everywhere-src-6.8.3/"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(path, "a") as output:
                    output.writestr(archive_root, b"")
                    output.writestr(archive_root, b"")
            data = path.read_bytes()
            pins["qtbase"] = notices.ArchivePin(
                filename=pins["qtbase"].filename,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                url=pins["qtbase"].url,
            )

            with self.assertRaises(notices.NoticeError):
                notices.prepare(archives, root / "out", pins=pins)

            self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
