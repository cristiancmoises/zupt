# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify encrypted dedup references against C, including authenticated bad targets."""

import argparse
import hashlib
import hmac
import struct
import tempfile
from pathlib import Path

from store_native import read_varint
from write_native import executable, run, succeed


def frames(wire):
    pos = int.from_bytes(wire[36:44], "little") + 70
    end = int.from_bytes(wire[-64:-56], "little")
    result = []
    while pos < end:
        kind, codec, flags = struct.unpack_from("<BHH", wire, pos + 2)
        raw, p = read_varint(wire, pos + 7)
        stored, p = read_varint(wire, p)
        checksum = int.from_bytes(wire[p : p + 8], "little")
        result.append(
            (
                pos,
                p + 8,
                stored,
                struct.pack("<BHHQQQ", kind, codec, flags, raw, stored, checksum),
            )
        )
        pos = p + 8 + stored
    assert pos == end
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-dedup-auth-") as tmp:
        root = Path(tmp)
        password = b"dedup test password"
        (root / "pass").write_bytes(password)
        a = b"abcdefgh" * 8192
        b = bytes(range(256)) * 256
        (root / "one").write_bytes(a + a + b + a)
        (root / "other").write_bytes(a)
        for codec in ("--store", "--fast", "--lzhp", "--vv"):
            archive = root / f"{codec}.zupt"
            succeed(
                args.reference,
                root,
                "c",
                "-D",
                codec,
                "-b",
                65536,
                "-t",
                1,
                "--kdf",
                "pbkdf2",
                "--pass-file",
                "pass",
                archive,
                "one",
                "other",
            )
            wire = archive.read_bytes()
            parts = frames(wire)
            assert [p[3][0] for p in parts] == [0, 4, 0, 4, 4]
            for command in ("list", "test"):
                oracle = succeed(
                    args.reference, root, command, "--pass-file", "pass", archive
                )
                result = succeed(
                    args.binary, root, command, "--pass-file", "pass", archive
                )
                assert result.stdout.strip() == oracle.stdout.strip()

            if codec != "--store":
                continue
            start, payload, stored, preface = parts[1]
            first = parts[0][0]
            envelope = wire[64 + 17 : 64 + 70]
            keys = hashlib.pbkdf2_hmac("sha256", password, envelope[1:33], 600000, 64)
            package = wire[payload : payload + stored]
            assert stored == 64
            ref_sequence = (1 << 32) | 1
            old = struct.pack("<QQ", first, 1 << 32)
            assert (
                hmac.digest(
                    keys[32:],
                    preface + package[:-32] + ref_sequence.to_bytes(8, "little"),
                    "sha256",
                )
                == package[-32:]
            )

            variants = {}
            for label, at in (
                ("nonce", payload),
                ("ciphertext", payload + 16),
                ("tag", payload + stored - 1),
                ("flags", start + 5),
            ):
                changed = bytearray(wire)
                changed[at] ^= 1
                variants[label] = changed
            # Change the encrypted offset/sequence using CTR's XOR relation,
            # then authenticate with the disposable fixture key. These cases
            # exercise target validation after a successful reference MAC.
            for label, target, sequence in (
                ("self", start, ref_sequence),
                ("forward", parts[2][0], (1 << 32) | 2),
                ("nonframe", first + 1, 1 << 32),
                ("wrong-sequence", first, (1 << 32) | 3),
            ):
                replacement = struct.pack("<QQ", target, sequence)
                changed = bytearray(wire)
                changed[payload + 16 : payload + 32] = bytes(
                    c ^ x ^ y for c, x, y in zip(package[16:32], old, replacement)
                )
                changed[payload + 32 : payload + 64] = hmac.digest(
                    keys[32:],
                    preface
                    + changed[payload : payload + 32]
                    + ref_sequence.to_bytes(8, "little"),
                    "sha256",
                )
                variants[label] = changed
            # Reuse a valid package at another reference position.
            changed = bytearray(wire)
            dest = parts[3][1]
            changed[dest : dest + 64] = package
            variants["reordered"] = changed
            # A valid reference MAC must not conceal mismatched DATA metadata.
            changed = bytearray(wire)
            changed[payload - 8] ^= 1
            changed_preface = bytearray(preface)
            changed_preface[21] ^= 1
            changed[payload + 32 : payload + 64] = hmac.digest(
                keys[32:],
                changed_preface + package[:-32] + ref_sequence.to_bytes(8, "little"),
                "sha256",
            )
            variants["checksum-mismatch"] = changed

            # A backward reference to another reference must be rejected.
            _, dest, _, chained_preface = parts[3]
            chained_package = wire[dest : dest + 64]
            replacement = struct.pack("<QQ", start, ref_sequence)
            changed = bytearray(wire)
            changed[dest + 16 : dest + 32] = bytes(
                c ^ x ^ y for c, x, y in zip(chained_package[16:32], old, replacement)
            )
            changed[dest + 32 : dest + 64] = hmac.digest(
                keys[32:],
                chained_preface
                + changed[dest : dest + 32]
                + ((1 << 32) | 3).to_bytes(8, "little"),
                "sha256",
            )
            variants["reference-chain"] = changed
            for label, changed in variants.items():
                bad = root / f"{label}.zupt"
                bad.write_bytes(changed)
                for reader in (args.binary, args.reference):
                    result = run(reader, root, "test", "--pass-file", "pass", bad)
                    assert result.returncode == 1, (
                        label,
                        reader,
                        result.stdout,
                        result.stderr,
                    )
    print(
        "Encrypted dedup verified across codecs; tampering and authenticated invalid references rejected"
    )


if __name__ == "__main__":
    main()
