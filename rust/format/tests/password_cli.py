# SPDX-License-Identifier: AGPL-3.0-or-later
"""Password list/test parity and rejection checks against a trusted C CLI."""

import argparse
import tempfile
from pathlib import Path

from write_native import executable, run, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-password-cli-") as tmp:
        root = Path(tmp)
        (root / "pass").write_bytes("fixture-café".encode() + b"\r\nignored")
        (root / "bad").write_bytes(b"wrong password")
        (root / "one").write_bytes(bytes(range(256)) * 513)
        (root / "two").write_bytes(b"second member" * 11)
        (root / "empty").write_bytes(b"")
        for i, flags in enumerate(
            (["--store"], ["--fast"], ["--lzhp"], ["--vv"], ["--solid"], ["--dedup"])
        ):
            archive = root / f"archive-{i}.zupt"
            succeed(
                args.reference,
                root,
                "c",
                *flags,
                "-b",
                65536,
                "-t",
                1,
                "--comment",
                "authenticated note",
                "--kdf",
                "pbkdf2",
                "--pass-file",
                "pass",
                archive,
                "one",
                "empty",
                "two",
            )
            for command in ("list", "test"):
                expected = succeed(
                    args.reference, root, command, "--pass-file", "pass", archive
                )
                result = run(args.binary, root, command, archive, "--pass-file", "pass")
                assert result.returncode == 0, result.stderr
                assert result.stdout.strip() == expected.stdout.strip(), (
                    flags,
                    result.stdout,
                    expected.stdout,
                )
                assert run(args.binary, root, command, archive).returncode == 1
            if i == 0:
                wire = archive.read_bytes()
                for label, position in (
                    ("index", int.from_bytes(wire[-64:-56], "little") + 18),
                    ("comment", int.from_bytes(wire[44:52], "little") + 18),
                    ("data", 64 + 70 + 18),
                    ("trailer", len(wire) - 1),
                ):
                    changed = bytearray(wire)
                    changed[position] ^= 1
                    damaged = root / f"{label}.zupt"
                    damaged.write_bytes(changed)
                    for command in ("test", "list"):
                        result = run(
                            args.binary, root, command, "--pass-file", "pass", damaged
                        )
                        if command == "list" and label == "data":
                            assert result.returncode == 0
                        else:
                            assert result.returncode == 1
                            if label != "data":
                                assert b"one" not in result.stdout
                for value in (b"", b"\n", b"bad\0password", b"x" * 256):
                    (root / "invalid-pass").write_bytes(value)
                    for reader in (args.binary, args.reference):
                        assert (
                            run(
                                reader,
                                root,
                                "list",
                                "--pass-file",
                                "invalid-pass",
                                archive,
                            ).returncode
                            == 1
                        )
        assert {p.name for p in root.iterdir()} == {
            "pass",
            "bad",
            "one",
            "two",
            "empty",
            "invalid-pass",
            "index.zupt",
            "comment.zupt",
            "data.zupt",
            "trailer.zupt",
            *(f"archive-{i}.zupt" for i in range(6)),
        }
    print("Password list/test matched C for flat, solid and deduplicated archives")


if __name__ == "__main__":
    main()
