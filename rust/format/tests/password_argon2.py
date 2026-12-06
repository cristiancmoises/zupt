# SPDX-License-Identifier: AGPL-3.0-or-later
"""Argon2id archive compatibility against an explicitly SDK-enabled C reference."""

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, tree_snapshot
from store_native import read_varint
from write_native import executable, run, succeed


def check_fixtures(binary, root):
    fixtures = Path(__file__).resolve().parent / "fixtures"
    (root / "fixture-pass").write_bytes(b"argon2 compatibility fixture")
    for profile in ("modern", "legacy", "profile0"):
        archive = fixtures / f"argon2-{profile}.zupt"
        for command in ("list", "test"):
            succeed(binary, root, command, "--pass-file", "fixture-pass", archive)
        if sys.platform.startswith("linux"):
            destination = root / profile
            succeed(
                binary,
                root,
                "x",
                "--pass-file",
                "fixture-pass",
                "-o",
                destination,
                archive,
            )
            assert tree_snapshot(destination) == expected_tree(
                {"member": b"Argon2id compatibility fixture\n", "empty": b""}
            )
    if sys.platform.startswith("linux"):
        before = tree_snapshot(root, identity=True)

        def limit_memory():
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))

        result = subprocess.run(
            [
                str(binary),
                "x",
                "--pass-file",
                "fixture-pass",
                "-o",
                "unpublished",
                str(fixtures / "argon2-modern.zupt"),
            ],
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
    print(
        "Argon2id current/legacy/profile-0 fixtures and allocation-failure cleanup passed"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-argon2-parity-") as tmp:
        root = Path(tmp)
        check_fixtures(args.binary, root)
        if args.reference is None:
            print("Live Argon2id comparison requires --reference with SDK support")
            return
        if not sys.platform.startswith("linux"):
            parser.error("live extraction comparison requires Linux")
        (root / "pass").write_bytes("argon2-fixture-café".encode() + b"\r\nignored")
        (root / "wrong").write_bytes(b"wrong password")
        block = bytes(range(256)) * 256
        members = {"first": block * 2, "empty": b"", "ação/猫": block * 9}
        for name, data in members.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for layout in ("flat", "solid", "dedup"):
            for codec in ("store", "fast", "lzhp", "vv"):
                label = f"{layout}-{codec}"
                archive = root / f"{label}.zupt"
                succeed(
                    args.reference,
                    root,
                    "c",
                    *([] if layout == "flat" else [f"--{layout}"]),
                    f"--{codec}",
                    "-b",
                    65536,
                    "-t",
                    1,
                    "--kdf",
                    "argon2id",
                    "--pass-file",
                    "pass",
                    "--comment",
                    "Argon2id note",
                    archive,
                    *members,
                )
                wire = archive.read_bytes()
                offset = int.from_bytes(wire[36:44], "little")
                assert wire[offset : offset + 9] == bytes(
                    [0xBB, 1, 3, 0, 0, 0, 0, 34, 34]
                )
                assert wire[offset + 17] == 4 and wire[offset + 50] == 1
                for command in ("list", "test"):
                    oracle = succeed(
                        args.reference, root, command, "--pass-file", "pass", archive
                    )
                    result = succeed(
                        args.binary, root, command, "--pass-file", "pass", archive
                    )
                    assert result.stdout.strip() == oracle.stdout.strip()
                oracle_dir = root / f"c-{label}"
                restored = root / f"rust-{label}"
                succeed(
                    args.reference,
                    root,
                    "x",
                    "--pass-file",
                    "pass",
                    "-o",
                    oracle_dir,
                    archive,
                )
                result = succeed(
                    args.binary,
                    root,
                    "x",
                    "--pass-file",
                    "pass",
                    "-o",
                    restored,
                    archive,
                )
                assert (
                    tree_snapshot(restored)
                    == tree_snapshot(oracle_dir)
                    == expected_tree(members)
                )
                assert b"Argon2id note" in result.stderr
                if codec != "store":
                    continue
                destination = root / "failed" / "nested"
                for command in ("list", "test", "x"):
                    options = ["-o", destination] if command == "x" else []
                    for password in ("wrong", "pass"):
                        damaged = root / f"{label}-{command}-{password}.zupt"
                        changed = bytearray(wire)
                        if password == "pass":
                            changed[-1] ^= 1
                        damaged.write_bytes(changed)
                        reject(
                            args.binary,
                            root,
                            command,
                            "--pass-file",
                            password,
                            *options,
                            damaged,
                        )
                # Corrupt the final DATA or authenticated dedup-reference MAC,
                # after at least one complete member was staged.
                pos = offset + 51
                end = int.from_bytes(wire[44:52], "little")
                while pos < end:
                    _, p = read_varint(wire, pos + 7)
                    stored, p = read_varint(wire, p)
                    pos = p + 8 + stored
                assert pos == end
                changed = bytearray(wire)
                changed[end - 1] ^= 1
                damaged = root / f"{label}-late.zupt"
                damaged.write_bytes(changed)
                reject(
                    args.binary,
                    root,
                    "x",
                    "--pass-file",
                    "pass",
                    "-o",
                    destination,
                    damaged,
                )
                assert (
                    run(
                        args.binary, root, "test", "--pass-file", "pass", damaged
                    ).returncode
                    == 1
                )
    print("Argon2id list/test/extract matched SDK-enabled C; atomic rejection passed")


if __name__ == "__main__":
    main()
