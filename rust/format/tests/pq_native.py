# SPDX-License-Identifier: AGPL-3.0-or-later
"""Native legacy key interop, C archive recovery and private Rust archive writes."""

import argparse
import os
import signal
import subprocess
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, reject_reference, tree_snapshot
from password_write import encrypted_frames
from write_native import SENTINEL, executable, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-pq-parity-") as tmp:
        root = Path(tmp)
        for destination in ("new-key/", "new-key/."):
            reject(args.binary, root, "keygen", "-o", destination)
        files = {
            "small": b"small member",
            "empty": b"",
            "ação/猫": bytes(range(256)) * 2304,
        }
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for mode, kind, private_size, public_size in (
            ("pq", 2, 3664, 1232),
            ("pq-only", 6, 3600, 1200),
        ):
            options = [] if mode == "pq" else ["--pq-only"]
            for writer, reader, tag in (
                (args.reference, args.binary, "c"),
                (args.binary, args.reference, "rust"),
            ):
                private = root / f"{mode}-{tag}.key"
                public = private.with_suffix(".pub")
                succeed(
                    writer,
                    root,
                    "keygen",
                    *options,
                    *(["--ml-kem-768"] if tag == "rust" else []),
                    "-o",
                    private,
                )
                assert private.stat().st_size == private_size
                assert private.stat().st_mode & 0o077 == 0
                succeed(
                    writer,
                    root,
                    "keygen",
                    *options,
                    "--pub",
                    "-k",
                    private,
                    "-o",
                    public,
                )
                exported = public.with_suffix(".cross")
                succeed(
                    reader,
                    root,
                    "keygen",
                    *options,
                    "--pub",
                    "-k",
                    private,
                    "-o",
                    exported,
                )
                assert (
                    public.read_bytes() == exported.read_bytes()
                    and public.stat().st_size == public_size
                )
                if tag == "rust":
                    restricted = root / f"{mode}-restricted.key"
                    result = subprocess.run(
                        [
                            str(args.binary),
                            "keygen",
                            *options,
                            "--ml-kem-768",
                            "-o",
                            str(restricted),
                        ],
                        cwd=root,
                        capture_output=True,
                        timeout=20,
                        check=False,
                        preexec_fn=lambda: os.umask(0o777),
                    )
                    assert result.returncode == 0, result.stderr
                    assert restricted.stat().st_mode & 0o777 == 0o600
                    reject(args.binary, root, "keygen", *options, "-o", private)
                    reject(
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
                for layout in ("flat", "solid", "dedup"):
                    for codec in ("store", "fast", "lzhp", "vv"):
                        label = f"{mode}-{tag}-{layout}-{codec}"
                        archive = root / f"{label}.zupt"
                        command = (
                            "c",
                            f"--{mode}",
                            public,
                            f"--{codec}",
                            *([] if layout == "flat" else [f"--{layout}"]),
                            "-b",
                            65536,
                            "-t",
                            1,
                            "--comment",
                            "private comment",
                            archive,
                            *files,
                        )
                        succeed(writer, root, *command)
                        wire = archive.read_bytes()
                        assert wire[7] == (6 if tag == "c" else 7)
                        if tag == "rust":
                            for command_name in ("list", "test"):
                                reject_reference(
                                    reader,
                                    root,
                                    command_name,
                                    f"--{mode}",
                                    private,
                                    archive,
                                )
                            reject_reference(
                                reader,
                                root,
                                "x",
                                f"--{mode}",
                                private,
                                "-o",
                                root / f"old-{label}",
                                archive,
                            )
                            reader_for_archive = args.binary
                        else:
                            reader_for_archive = reader
                        frames = list(encrypted_frames(wire))
                        assert frames[0][2][0] == kind
                        assert len(frames[0][2]) == (1137 if kind == 2 else 1105)
                        assert int.from_bytes(wire[8:12], "little") & 777 == 777
                        assert (
                            b"private comment" not in wire
                            and "ação".encode() not in wire
                        )
                        nonces = [package[:16] for _, _, package in frames[1:]]
                        assert len(set(nonces)) == len(nonces)
                        for command_name in ("list", "test"):
                            result = succeed(
                                reader_for_archive,
                                root,
                                command_name,
                                f"--{mode}",
                                private,
                                archive,
                            )
                            oracle = succeed(
                                writer,
                                root,
                                command_name,
                                f"--{mode}",
                                private,
                                archive,
                            )
                            assert result.stdout.strip() == oracle.stdout.strip()
                        output = root / label
                        succeed(
                            reader_for_archive,
                            root,
                            "x",
                            f"--{mode}",
                            private,
                            "-o",
                            output,
                            archive,
                        )
                        assert tree_snapshot(output) == expected_tree(files)
                        if tag == "rust" and layout == "flat" and codec == "store":
                            succeed(writer, root, *command)
                            assert (
                                next(encrypted_frames(archive.read_bytes()))[2]
                                != frames[0][2]
                            )
                        if tag != "c" or codec != "store":
                            continue
                        for offset in (64, 83, len(wire) - 1, len(wire) // 2):
                            damaged = root / "damaged.zupt"
                            blob = bytearray(wire)
                            blob[offset] ^= 1
                            damaged.write_bytes(blob)
                            reject(
                                args.binary,
                                root,
                                "x",
                                f"--{mode}",
                                private,
                                "-o",
                                root / "failed",
                                damaged,
                            )
            archive = root / f"{mode}-rust-flat-store.zupt"
            private = root / f"{mode}-rust.key"
            public = private.with_suffix(".pub")
            wrong = root / f"{mode}-c.key"
            for key in (wrong, public):
                reject(
                    args.binary,
                    root,
                    "x",
                    f"--{mode}",
                    key,
                    "-o",
                    root / "failed",
                    archive,
                )
            for blob in (
                b"",
                private.read_bytes()[:-1],
                private.read_bytes() + b"x",
                b"ZKEY" + b"\0" * 4000,
            ):
                bad = root / "bad.key"
                bad.write_bytes(blob)
                reject(
                    args.binary,
                    root,
                    "x",
                    f"--{mode}",
                    bad,
                    "-o",
                    root / "failed",
                    archive,
                )
            target = root / "preserve.zupt"
            target.write_bytes(SENTINEL)
            reject(
                args.binary,
                root,
                "c",
                f"--{mode}",
                public,
                "--pass-file",
                "small",
                target,
                "small",
            )
            reject(
                args.binary, root, "c", f"--{mode}", public, "--force", public, "small"
            )
            reject(
                args.binary,
                root,
                "c",
                f"--{mode}",
                private,
                "--force",
                private,
                "small",
            )
            reject(
                args.binary,
                root,
                "c",
                f"--{mode}",
                public,
                f"--{mode}",
                public,
                target,
                "small",
            )

            def fail_write():
                import resource

                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE, (70000, 70000))

            before = tree_snapshot(root, identity=True)
            result = subprocess.run(
                [
                    str(args.binary),
                    "c",
                    f"--{mode}",
                    str(public),
                    "--store",
                    "-b",
                    "65536",
                    str(target),
                    "ação/猫",
                ],
                cwd=root,
                capture_output=True,
                timeout=20,
                check=False,
                preexec_fn=fail_write,
            )
            assert result.returncode == 1 and result.stderr
            assert tree_snapshot(root, identity=True) == before

            def fail_key_write():
                import resource

                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE, (128, 128))

            result = subprocess.run(
                [str(args.binary), "keygen", *options, "-o", "unpublished.key"],
                cwd=root,
                capture_output=True,
                timeout=20,
                check=False,
                preexec_fn=fail_key_write,
            )
            assert result.returncode == 1 and result.stderr
            assert tree_snapshot(root, identity=True) == before
    print(
        "Native legacy key interop and C recovery passed; private Rust writes restored and old readers rejected"
    )


if __name__ == "__main__":
    main()
