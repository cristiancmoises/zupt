# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read standalone libpqvaptvupt 0.6.0 archives using an isolated C reference.

The reference must bind its own legacy KEM, without current ZUPT's ELF symbol
interposition. Public keys carry no profile marker, so this checks legacy
restoration and public export, not Rust encryption to ambiguous legacy keys.
"""

import argparse
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, tree_snapshot
from write_native import executable, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", required=True, type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-pqbox-legacy-") as tmp:
        root = Path(tmp)
        files = {"empty": b"", "ação": bytes(range(256)) * 2304}
        for name, content in files.items():
            (root / name).write_bytes(content)
        private = root / "legacy.key"
        public = root / "legacy.key.pub"
        succeed(args.reference, root, "keygen", "--box", "-o", private)
        succeed(
            args.binary,
            root,
            "keygen",
            "--box",
            "--pub",
            "-k",
            private,
            "-o",
            "exported.pub",
        )
        assert (root / "exported.pub").read_bytes() == public.read_bytes()
        succeed(args.reference, root, "keygen", "--box", "-o", "wrong.key")
        for layout in ("flat", "solid", "dedup"):
            for codec in ("store", "fast", "lzhp", "vv"):
                label = f"{layout}-{codec}"
                archive = root / f"{label}.zupt"
                succeed(
                    args.reference,
                    root,
                    "c",
                    "--pq-box",
                    public,
                    f"--{codec}",
                    *([] if layout == "flat" else [f"--{layout}"]),
                    "-b",
                    65536,
                    "-t",
                    1,
                    archive,
                    *files,
                )
                for command in ("list", "test"):
                    actual = succeed(
                        args.binary, root, command, "--pq-box", private, archive
                    )
                    expected = succeed(
                        args.reference, root, command, "--pq-box", private, archive
                    )
                    assert actual.stdout.strip() == expected.stdout.strip()
                succeed(
                    args.binary, root, "x", "--pq-box", private, "-o", label, archive
                )
                assert tree_snapshot(root / label) == expected_tree(files)
                reject(
                    args.binary,
                    root,
                    "x",
                    "--pq-box",
                    "wrong.key",
                    "-o",
                    "failed",
                    archive,
                )
                damaged = bytearray(archive.read_bytes())
                damaged[-1] ^= 1
                (root / "damaged.zupt").write_bytes(damaged)
                reject(
                    args.binary,
                    root,
                    "x",
                    "--pq-box",
                    private,
                    "-o",
                    "failed",
                    "damaged.zupt",
                )
    print(
        "Legacy PQ-box C archives restored across all layouts/codecs; wrong-key and tamper rejection passed"
    )


if __name__ == "__main__":
    main()
