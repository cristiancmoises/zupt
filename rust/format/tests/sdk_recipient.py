# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDK-v2/PQ-box key interop, C recovery and private Rust archive writes."""

import argparse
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
    parser.add_argument("--reference", required=True, type=executable)
    parser.add_argument("--mode", choices=("sdk", "box"), default="sdk")
    args = parser.parse_args()
    keygen = "--" + args.mode
    flag = "--pq-" + args.mode
    private_size, public_size, envelope_type, envelope_size = (
        (3686, 1254, 3, 1465) if args.mode == "sdk" else (2441, 1225, 5, 1221)
    )
    with tempfile.TemporaryDirectory(prefix="zupt-sdk-recipient-") as tmp:
        root = Path(tmp)
        files = {
            "small": b"small member",
            "empty": b"",
            "ação/猫": bytes(range(256)) * 2304,
        }
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for binary, tag in ((args.reference, "c"), (args.binary, "rust")):
            private = root / f"{tag}.key"
            public = root / f"{tag}.key.pub"
            succeed(binary, root, "keygen", keygen, "-o", private)
            assert private.is_file() and public.is_file()
            assert (
                private.stat().st_size == private_size
                and public.stat().st_size == public_size
            )
            assert private.stat().st_mode & 0o077 == 0
            exported = root / f"{tag}.exported"
            succeed(
                args.binary,
                root,
                "keygen",
                keygen,
                "--pub",
                "-k",
                private,
                "-o",
                exported,
            )
            assert exported.read_bytes() == public.read_bytes()
            for writer, reader, direction in (
                (args.reference, args.binary, "c-rust"),
                (args.binary, args.reference, "rust-c"),
            ):
                for layout in ("flat", "solid", "dedup"):
                    for codec in ("store", "fast", "lzhp", "vv"):
                        label = f"{tag}-{direction}-{layout}-{codec}"
                        archive = root / f"{label}.zupt"
                        command = (
                            "c",
                            flag,
                            public,
                            f"--{codec}",
                            *([] if layout == "flat" else [f"--{layout}"]),
                            "-b",
                            65536,
                            "-t",
                            1,
                            "--comment",
                            "recipient private comment",
                            archive,
                            *files,
                        )
                        succeed(writer, root, *command)
                        wire = archive.read_bytes()
                        assert wire[7] == (6 if direction == "c-rust" else 7)
                        if direction == "rust-c":
                            for command_name in ("list", "test"):
                                reject_reference(
                                    reader, root, command_name, flag, private, archive
                                )
                            reject_reference(
                                reader,
                                root,
                                "x",
                                flag,
                                private,
                                "-o",
                                root / f"old-{label}",
                                archive,
                            )
                            reader_for_archive = args.binary
                        else:
                            reader_for_archive = reader
                        frames = list(encrypted_frames(wire))
                        envelope = frames[0][2]
                        assert envelope[0] == envelope_type
                        assert len(envelope) == envelope_size
                        assert len(envelope) == 5 + int.from_bytes(
                            envelope[1:5], "little"
                        )
                        assert int.from_bytes(wire[8:12], "little") & 777 == 777
                        assert b"recipient private comment" not in wire
                        for name in ("list", "test"):
                            result = succeed(
                                reader_for_archive, root, name, flag, private, archive
                            )
                            oracle = succeed(writer, root, name, flag, private, archive)
                            assert result.stdout.strip() == oracle.stdout.strip()
                        output = root / label
                        succeed(
                            reader_for_archive,
                            root,
                            "x",
                            flag,
                            private,
                            "-o",
                            output,
                            archive,
                        )
                        assert tree_snapshot(output) == expected_tree(files)
                        if (
                            direction == "rust-c"
                            and layout == "flat"
                            and codec == "store"
                        ):
                            succeed(writer, root, *command)
                            assert (
                                next(encrypted_frames(archive.read_bytes()))[2]
                                != envelope
                            )
                        if direction != "c-rust" or codec != "store":
                            continue
                        for offset in (83, 84, len(wire) // 2, len(wire) - 1):
                            damaged = root / "damaged.zupt"
                            blob = bytearray(wire)
                            blob[offset] ^= 1
                            damaged.write_bytes(blob)
                            reject(
                                args.binary,
                                root,
                                "x",
                                flag,
                                private,
                                "-o",
                                root / "failed",
                                damaged,
                            )
        assert (root / "c.key").stat().st_size == (root / "rust.key").stat().st_size
        assert (root / "c.key.pub").stat().st_size == (
            root / "rust.key.pub"
        ).stat().st_size
        private = root / "rust.key"
        public = root / "rust.key.pub"
        archive = root / "rust-rust-c-flat-store.zupt"
        for key in (root / "c.key", public):
            reject(args.binary, root, "x", flag, key, "-o", root / "failed", archive)
        reject(args.binary, root, "x", "--pq", private, "-o", root / "failed", archive)
        for blob in (b"", private.read_bytes()[:-1], private.read_bytes() + b"x"):
            bad = root / "bad.key"
            bad.write_bytes(blob)
            reject(args.binary, root, "x", flag, bad, "-o", root / "failed", archive)
        target = root / "preserve.zupt"
        target.write_bytes(SENTINEL)
        if args.mode == "box":
            # PQ-box deliberately requires the public role for encryption.
            reject(args.binary, root, "c", flag, private, target, "small")
            bad_publics = [public.read_bytes() + b"trailing"]
            for point in (bytes(32), b"\x01" + bytes(31)):
                bad_publics.append(public.read_bytes()[:-32] + point)
            noncanonical = bytearray(public.read_bytes())
            noncanonical[9] = 255
            noncanonical[10] |= 15  # coefficient 4095 exceeds q=3329
            bad_publics.append(bytes(noncanonical))
            for blob in bad_publics:
                (root / "bad.pub").write_bytes(blob)
                reject(args.binary, root, "c", flag, "bad.pub", target, "small")
            succeed(args.binary, root, "keygen", "--sdk", "-o", "sdk.key")
            reject(args.binary, root, "c", flag, "sdk.key.pub", target, "small")
            reject(args.binary, root, "x", flag, "sdk.key", "-o", "failed", archive)
        for credential in (private, public):
            reject(
                args.binary,
                root,
                "c",
                flag,
                credential,
                "--force",
                credential,
                "small",
            )
        reject(
            args.binary,
            root,
            "c",
            flag,
            public,
            "--pass-file",
            "small",
            target,
            "small",
        )
        reject(args.binary, root, "c", flag, public, "--pq", public, target, "small")
        reject(args.binary, root, "keygen", keygen, "--pq-only", "-o", "conflict.key")
        reject(args.binary, root, "keygen", keygen, "-o", private)
        (root / "occupied.key.pub").write_bytes(SENTINEL)
        reject(args.binary, root, "keygen", keygen, "-o", "occupied.key")
        (root / "link.key.pub").symlink_to("occupied.key.pub")
        reject(args.binary, root, "keygen", keygen, "-o", "link.key")

        def fail_write():
            import resource

            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (128, 128))

        before = tree_snapshot(root, identity=True)
        result = subprocess.run(
            [str(args.binary), "keygen", keygen, "-o", "unpublished.key"],
            cwd=root,
            capture_output=True,
            timeout=20,
            check=False,
            preexec_fn=fail_write,
        )
        assert result.returncode == 1 and result.stderr
        assert tree_snapshot(root, identity=True) == before

        def fail_archive_write():
            import resource

            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (70000, 70000))

        result = subprocess.run(
            [
                str(args.binary),
                "c",
                flag,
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
            preexec_fn=fail_archive_write,
        )
        assert result.returncode == 1 and result.stderr
        assert tree_snapshot(root, identity=True) == before

        def fail_descriptors():
            import resource

            resource.setrlimit(resource.RLIMIT_NOFILE, (6, 6))

        result = subprocess.run(
            [str(args.binary), "keygen", keygen, "-o", "unpublished.key"],
            cwd=root,
            capture_output=True,
            timeout=20,
            check=False,
            preexec_fn=fail_descriptors,
        )
        assert result.returncode == 1 and result.stderr
        assert tree_snapshot(root, identity=True) == before
    print(
        f"{args.mode} key interop and C archive recovery passed; private Rust writes restored and old readers rejected"
    )


if __name__ == "__main__":
    main()
