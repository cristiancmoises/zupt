# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted Rust writer parity, nonce separation and atomic failure handling."""

import argparse
import hashlib
import hmac
import signal
import struct
import subprocess
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, tree_snapshot
from store_native import read_varint
from write_native import SENTINEL, executable, succeed


def encrypted_frames(wire):
    position = 64
    while position < len(wire) - 64:
        kind, codec, flags = struct.unpack_from("<BHH", wire, position + 2)
        raw, p = read_varint(wire, position + 7)
        stored, p = read_varint(wire, p)
        checksum = int.from_bytes(wire[p : p + 8], "little")
        package = wire[p + 8 : p + 8 + stored]
        assert len(package) == stored
        yield (
            kind,
            struct.pack("<BHHQQQ", kind, codec, flags, raw, stored, checksum),
            package,
        )
        position = p + 8 + stored
    assert position == len(wire) - 64


def check_wire(wire, kdf, layout):
    flags = int.from_bytes(wire[8:12], "little")
    assert flags & 769 == 769
    assert bool(flags & 1024) == (layout == "dedup")
    frames = list(encrypted_frames(wire))
    kind, header, envelope = frames[0]
    assert kind == 3 and envelope[0] == (1 if kdf == "pbkdf2" else 4)
    assert len(envelope) == (53 if kdf == "pbkdf2" else 34)
    assert int.from_bytes(header[3:5], "little") == 0
    nonces = []
    for kind, header, package in frames[1:]:
        assert int.from_bytes(header[3:5], "little") == 1
        assert len(package) > 48
        if kind == 4:
            assert len(package) == 64
        nonces.append(package[:16])
    assert len(set(nonces)) == len(nonces)
    if layout == "dedup":
        assert any(kind == 4 for kind, _, _ in frames)
    if kdf == "pbkdf2":
        keys = hashlib.pbkdf2_hmac(
            "sha256", b"writer-fixture-cafe", envelope[1:33], 600000, 64
        )
        assert hmac.digest(keys[32:], wire[:64] + wire[-64:-40], "sha256") == wire[-32:]
        # Metadata frames have fixed sequence numbers independent of layout.
        for kind, header, package in frames[1:]:
            if kind in (2, 5):
                sequence = (1 << 64) - (1 if kind == 2 else 2)
                assert (
                    hmac.digest(
                        keys[32:],
                        header + package[:-32] + sequence.to_bytes(8, "little"),
                        "sha256",
                    )
                    == package[-32:]
                )
    return envelope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    parser.add_argument("--kdf", choices=("pbkdf2", "argon2id"), default="pbkdf2")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-password-write-") as tmp:
        root = Path(tmp)
        (root / "pass").write_bytes(b"writer-fixture-cafe\r\nignored")
        (root / "wrong").write_bytes(b"wrong fixture password")
        files = {
            "first": bytes(range(256)) * 512,
            "empty": b"",
            "secret-name/ação-猫": bytes(range(256)) * 2304,
        }
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        options = ("--pass-file", "pass", "--kdf", args.kdf)
        for layout in ("flat", "solid", "dedup"):
            for codec in ("store", "fast", "lzhp", "vv"):
                label = f"{layout}-{codec}"
                archive = root / f"{label}.zupt"
                command = (
                    "c",
                    *options,
                    *([] if layout == "flat" else [f"--{layout}"]),
                    f"--{codec}",
                    "-t",
                    3,
                    "-b",
                    65536,
                    "--comment",
                    "secret archive comment",
                    archive,
                    *files,
                )
                succeed(args.binary, root, *command)
                wire = archive.read_bytes()
                envelope = check_wire(wire, args.kdf, layout)
                assert (
                    b"secret-name" not in wire and b"secret archive comment" not in wire
                )
                for reader, tag in ((args.reference, "c"), (args.binary, "rust")):
                    succeed(reader, root, "list", "--pass-file", "pass", archive)
                    succeed(reader, root, "test", "--pass-file", "pass", archive)
                    output = root / f"{tag}-{label}"
                    succeed(
                        reader, root, "x", "--pass-file", "pass", "-o", output, archive
                    )
                    assert tree_snapshot(output) == expected_tree(files)
                if codec == "store":
                    reject(
                        args.binary,
                        root,
                        "x",
                        "--pass-file",
                        "wrong",
                        "-o",
                        root / "failed",
                        archive,
                    )
                if layout == "flat" and codec == "store":
                    succeed(args.binary, root, *command)
                    replacement = check_wire(archive.read_bytes(), args.kdf, layout)
                    salt_end = 33 if args.kdf == "pbkdf2" else 17
                    assert envelope[1:salt_end] != replacement[1:salt_end]
        target = root / "preserve.zupt"
        target.write_bytes(SENTINEL)
        for bad in (b"", b"\n", b"nul\0password", b"x" * 256):
            (root / "bad-pass").write_bytes(bad)
            reject(args.binary, root, "c", "--pass-file", "bad-pass", target, "first")
        for options_bad in (
            ("--kdf", "unknown"),
            ("--kdf", "pbkdf2"),
            ("--pass-file", "pass", "--pass-file", "pass"),
        ):
            reject(args.binary, root, "c", *options_bad, target, "first")
        reject(args.binary, root, "c", *options, "--force", "pass", "first")

        def fail_write():
            import resource

            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (70000, 70000))

        before = tree_snapshot(root, identity=True)
        result = subprocess.run(
            [
                str(args.binary),
                "c",
                *options,
                "--store",
                "-b",
                "65536",
                str(target),
                "first",
            ],
            cwd=root,
            capture_output=True,
            timeout=20,
            check=False,
            preexec_fn=fail_write,
        )
        assert result.returncode == 1 and result.stderr
        assert tree_snapshot(root, identity=True) == before
        if args.kdf == "argon2id":

            def limit_memory():
                import resource

                resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))

            result = subprocess.run(
                [str(args.binary), "c", *options, str(target), "first"],
                cwd=root,
                capture_output=True,
                timeout=20,
                check=False,
                preexec_fn=limit_memory,
            )
            assert result.returncode == 1 and any(
                message in result.stderr
                for message in (b"memory allocation failed", b"out of memory")
            ), result.stderr
            assert tree_snapshot(root, identity=True) == before
            default = root / "default.zupt"
            succeed(args.binary, root, "c", "--pass-file", "pass", default, "empty")
            assert next(encrypted_frames(default.read_bytes()))[2][0] == 4
            succeed(args.reference, root, "test", "--pass-file", "pass", default)
    print(
        f"Rust {args.kdf} writer matched C for all layouts/codecs; nonce and atomic failure checks passed"
    )


if __name__ == "__main__":
    main()
