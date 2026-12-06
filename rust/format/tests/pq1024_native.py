# SPDX-License-Identifier: AGPL-3.0-or-later
"""Versioned ML-KEM-1024 defaults, archive restores, and rejection boundaries."""

import argparse
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, tree_snapshot
from password_write import encrypted_frames
from write_native import executable, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-pq1024-") as tmp:
        root = Path(tmp)
        files = {"data": bytes(range(256)) * 512, "empty": b""}
        for name, data in files.items():
            (root / name).write_bytes(data)
        for flag, kind, private_size, public_size, envelope_size in (
            ("--pq", 7, 4816, 1616, 1617),
            ("--pq-only", 8, 4752, 1584, 1585),
        ):
            options = [] if flag == "--pq" else [flag]
            private = root / f"{kind}.key"
            public = root / f"{kind}.pub"
            wrong = root / f"{kind}.wrong"
            succeed(args.binary, root, "keygen", *options, "-o", private)
            assert private.stat().st_size == private_size
            assert private.read_bytes()[4] == 2
            succeed(
                args.binary,
                root,
                "keygen",
                *options,
                "--pub",
                "-k",
                private,
                "-o",
                public,
            )
            assert public.stat().st_size == public_size
            assert public.read_bytes()[4] == 2
            succeed(args.binary, root, "keygen", *options, "-o", wrong)
            for layout in ("flat", "solid", "dedup"):
                for codec in ("store", "fast", "lzhp", "vv"):
                    label = f"{kind}-{layout}-{codec}"
                    archive = root / f"{label}.zupt"
                    succeed(
                        args.binary,
                        root,
                        "c",
                        flag,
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
                    wire = archive.read_bytes()
                    assert wire[7] == 7
                    frames = list(encrypted_frames(wire))
                    envelope = frames[0][2]
                    assert envelope[0] == kind and len(envelope) == envelope_size
                    info = succeed(args.binary, root, "info", archive)
                    assert b"ML-KEM-1024" in info.stdout
                    for command in ("list", "test"):
                        succeed(args.binary, root, command, flag, private, archive)
                    output = root / label
                    succeed(
                        args.binary, root, "x", flag, private, "-o", output, archive
                    )
                    assert tree_snapshot(output) == expected_tree(files)
                    for key in (wrong, public):
                        reject(
                            args.binary,
                            root,
                            "x",
                            flag,
                            key,
                            "-o",
                            root / "failed",
                            archive,
                        )
                    other = "--pq-only" if flag == "--pq" else "--pq"
                    reject(args.binary, root, "test", other, private, archive)
            archive = root / f"{kind}-flat-store.zupt"
            if args.reference:
                # These old readers also lack this native KEM suite. Rejection here
                # tests unavailable-suite handling, not the v1.7 version gate.
                # Password and ML-KEM-768 parity cover that gate separately.
                (root / "password").write_bytes(b"synthetic wrong-mode password")
                for credentials in (
                    (flag, private),
                    ("--pass-file", root / "password"),
                    (),
                ):
                    reject(
                        args.reference,
                        root,
                        "x",
                        *credentials,
                        "-o",
                        root / "failed",
                        archive,
                    )
            for incompatible in ("--sdk", "--box"):
                reject(
                    args.binary,
                    root,
                    "keygen",
                    "--ml-kem-768",
                    incompatible,
                    "-o",
                    root / "incompatible.key",
                )
            for data in (private.read_bytes()[:-1], private.read_bytes() + b"x"):
                malformed = root / "malformed.key"
                malformed.write_bytes(data)
                reject(args.binary, root, "test", flag, malformed, archive)
    print("ML-KEM-1024 defaults: 24 codec/layout restores and rejection checks passed")


if __name__ == "__main__":
    main()
