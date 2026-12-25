# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the complete Rust source inventories, including local patches."""

import hashlib
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = "SOURCE-SHA256SUMS"


def regular_files(directory):
    # Path.iterdir propagates enumeration errors. Never follow directory links.
    for path in directory.iterdir():
        if path.is_symlink():
            raise ValueError(f"unexpected symlink: {path}")
        if path.is_dir():
            yield from regular_files(path)
        elif path.is_file():
            yield path
        else:
            raise ValueError(f"expected a regular file: {path}")


def verify(root, relative):
    base = root
    for part in Path(relative).parts:
        base /= part
        if base.is_symlink():
            raise ValueError(f"unexpected symlink: {base}")
    manifest = base / INVENTORY
    files = set(regular_files(base))
    if manifest not in files or len(files) == 1:
        raise ValueError(f"missing inventory or sources in {base}")
    files.remove(manifest)
    # Only paths discovered on disk are opened. An inventory entry cannot
    # redirect a read outside the vendor tree.
    pending = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or not name or name in pending:
            raise ValueError(f"invalid or repeated entry in {manifest}: {name}")
        pending[name] = digest
    for path in sorted(files):
        name = path.relative_to(root).as_posix()
        if name not in pending:
            raise ValueError(f"unlisted source: {name}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != pending.pop(name):
            raise ValueError(f"checksum mismatch: {name}")
    if pending:
        raise ValueError(f"missing source: {min(pending)}")


class VendorSourceTests(unittest.TestCase):
    def test_bundled_sources(self):
        for directory in ("rust/vendor", "rust/gui/vendor"):
            with self.subTest(directory=directory):
                verify(ROOT, directory)

    def test_inventory_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "vendor"
            base.mkdir()
            source = base / "lib.rs"
            source.write_bytes(b"original")
            entry = hashlib.sha256(b"original").hexdigest() + "  vendor/lib.rs\n"
            manifest = base / INVENTORY
            manifest.write_text(entry)
            verify(root, "vendor")
            manifest.write_text(entry * 2)
            with self.assertRaisesRegex(ValueError, "repeated"):
                verify(root, "vendor")
            manifest.write_text(entry)
            source.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                verify(root, "vendor")
            source.write_bytes(b"original")
            extra = base / "ZUPT-PATCH.md"
            extra.write_bytes(b"patch")
            with self.assertRaisesRegex(ValueError, "unlisted"):
                verify(root, "vendor")
            extra.unlink()
            source.rename(root / "outside")
            (base / "empty.rs").write_bytes(b"")
            manifest.write_text(
                entry + hashlib.sha256(b"").hexdigest() + "  vendor/empty.rs\n"
            )
            with self.assertRaisesRegex(ValueError, "missing source"):
                verify(root, "vendor")
            source.symlink_to(root / "outside")
            with self.assertRaisesRegex(ValueError, "symlink"):
                verify(root, "vendor")


if __name__ == "__main__":
    unittest.main()
