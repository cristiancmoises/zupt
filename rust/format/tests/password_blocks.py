# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare authenticated block decoding with C archives and independent HMACs."""

import argparse
import hashlib
import hmac
import struct
import subprocess
import tempfile
from pathlib import Path

from store_native import read_varint
from write_native import executable, succeed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-blocks-") as tmp:
        root = Path(tmp)
        password = b"disposable block fixture"
        (root / "password").write_bytes(password)
        data = bytes(range(256)) * 256 + b"partial last block"
        (root / "member").write_bytes(data)
        archive = root / "encrypted.zupt"
        succeed(
            args.reference,
            root,
            "c",
            "--store",
            "-b",
            65536,
            "-t",
            1,
            "--kdf",
            "pbkdf2",
            "--pass-file",
            "password",
            "--comment",
            "block note",
            archive,
            "member",
        )
        succeed(
            args.reference,
            root,
            "x",
            "--pass-file",
            "password",
            "-o",
            root / "c-out",
            archive,
        )
        assert (root / "c-out/member").read_bytes() == data
        wire = archive.read_bytes()
        offset = int.from_bytes(wire[36:44], "little")
        envelope = wire[offset + 17 : offset + 70]
        keys = hashlib.pbkdf2_hmac("sha256", password, envelope[1:33], 600000, 64)
        frames = []
        pos = offset + 70
        block = 0
        while pos < len(wire) - 64:
            assert wire[pos : pos + 2] == b"\xbb\x01"
            kind, codec, flags = struct.unpack_from("<BHH", wire, pos + 2)
            raw, p = read_varint(wire, pos + 7)
            stored, p = read_varint(wire, p)
            checksum = int.from_bytes(wire[p : p + 8], "little")
            package = wire[p + 8 : p + 8 + stored]
            preface = struct.pack("<BHHQQQ", kind, codec, flags, raw, stored, checksum)
            sequence = {0: (1 << 32) + block, 2: (1 << 64) - 1, 5: (1 << 64) - 2}[kind]
            assert (
                hmac.digest(
                    keys[32:],
                    preface + package[:-32] + sequence.to_bytes(8, "little"),
                    "sha256",
                )
                == package[-32:]
            )
            frames.append((preface, package, sequence))
            if kind == 0:
                block += 1
            pos = p + 8 + stored
        assert len(frames) == 4

        def check(arc, preface, package, sequence, expected):
            path = root / "frame"
            path.write_bytes(preface + package)
            result = subprocess.run(
                [args.binary, arc, path, str(sequence)],
                input=password,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if expected is None:
                assert result.returncode != 0 and not result.stdout, result
            else:
                assert result.returncode == 0 and result.stdout == expected, result

        for i, (preface, package, sequence) in enumerate(frames[:3]):
            expected = [data[:65536], data[65536:], b"block note"][i]
            check(archive, preface, package, sequence, expected)
            check(archive, preface, package, sequence ^ 1, None)
            for pos in (0, 16, len(package) - 1):
                changed = bytearray(package)
                changed[pos] ^= 1
                check(archive, preface, changed, sequence, None)
            for pos in (0, 1, 3, 5, 13, 21):
                changed = bytearray(preface)
                changed[pos] ^= 1
                check(archive, changed, package, sequence, None)
            check(archive, preface, package[:47], sequence, None)

        # The tiny single-member INDEX is stored without codec compression.
        preface, package, sequence = frames[3]
        assert struct.unpack_from("<H", preface, 1)[0] == 0
        path = root / "index-frame"
        path.write_bytes(preface + package)
        result = subprocess.run(
            [args.binary, archive, path, str(sequence)],
            input=password,
            capture_output=True,
            timeout=15,
            check=True,
        )
        assert result.stdout[:8] == b"\x01\x06member"
        assert int.from_bytes(result.stdout[8:16], "little") == len(data)
        check(archive, preface, package, sequence ^ 1, None)

        # Reconstruct both historical MAC transcripts independently.
        legacy = bytearray(wire)
        flags = int.from_bytes(legacy[8:12], "little") & ~512
        legacy[8:12] = flags.to_bytes(4, "little")
        legacy[-32:] = hmac.digest(keys[32:], legacy[:64] + legacy[-64:-40], "sha256")
        old = root / "legacy.zupt"
        old.write_bytes(legacy)
        preface, package, sequence = frames[0]
        for suffix in (b"", sequence.to_bytes(8, "little")):
            tag = hmac.digest(keys[32:], package[:-32] + suffix, "sha256")
            check(old, preface, package[:-32] + tag, sequence, data[:65536])
            check(archive, preface, package[:-32] + tag, sequence, None)
    print(
        "Authenticated AES-CTR blocks matched C with preface and sequence tampering rejected"
    )


if __name__ == "__main__":
    main()
