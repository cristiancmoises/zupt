# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify PBKDF2 metadata authentication against C and Python hashlib/HMAC."""

import argparse
import hashlib
import hmac
import subprocess
import tempfile
from pathlib import Path

from write_native import executable, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-password-") as temp:
        root = Path(temp)
        password = "fixture-café-猫".encode()
        (root / "password").write_bytes(password + b"\n")
        (root / "member").write_bytes(b"password fixture")
        archive = root / "encrypted.zupt"
        succeed(
            args.reference,
            root,
            "c",
            "--kdf",
            "pbkdf2",
            "--pass-file",
            "password",
            archive,
            "member",
        )
        succeed(args.reference, root, "test", "--pass-file", "password", archive)
        wire = archive.read_bytes()
        offset = int.from_bytes(wire[36:44], "little")
        assert wire[offset : offset + 9] == bytes([0xBB, 1, 3, 0, 0, 0, 0, 53, 53])
        envelope = wire[offset + 17 : offset + 70]
        assert envelope[0] == 1
        rounds = int.from_bytes(envelope[49:], "little")
        assert rounds == 600000
        keys = hashlib.pbkdf2_hmac("sha256", password, envelope[1:33], rounds, 64)
        assert hmac.digest(keys[32:], wire[:64] + wire[-64:-40], "sha256") == wire[-32:]

        def check(contents, supplied_password, status):
            target = root / "check.zupt"
            target.write_bytes(contents)
            result = subprocess.run(
                [args.binary, target],
                input=supplied_password,
                capture_output=True,
                timeout=15,
                check=False,
            )
            assert result.returncode == status, (result.returncode, result.stderr)
            if status:
                assert b"authenticated" not in result.stdout
            else:
                assert result.stdout == b"Fixed metadata authenticated\n"
            assert supplied_password not in result.stdout + result.stderr

        check(wire, password, 0)
        check(wire, b"wrong-fixture-password", 1)
        check(wire, password + b"\0extra", 1)
        check(wire, b"x" * 256, 1)
        for position in (12, 44, offset + 18, -56, -32):
            changed = bytearray(wire)
            changed[position] ^= 1
            check(changed, password, 1)
        check(wire[:-32], password, 1)
        # A valid metadata tag says nothing about DATA contents.
        changed = bytearray(wire)
        changed[offset + 70 + 20] ^= 1
        check(changed, password, 0)
    print("PBKDF2 metadata authentication matched C and Python hashlib/HMAC")


if __name__ == "__main__":
    main()
