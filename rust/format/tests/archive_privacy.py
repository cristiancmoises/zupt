# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject malformed encrypted v1.7 profiles and attempts to relabel them v1.6."""

import argparse
import hashlib
import hmac
import struct
import tempfile
from pathlib import Path

from extract_native import reject
from store_native import read_varint
from write_native import executable, succeed


def records(wire):
    """Walk physical records without calling the Rust reader under test."""
    position = 64
    result = []
    while position < len(wire) - 64:
        assert wire[position : position + 2] in (b"\xbb\x01", b"\xbb\x02")
        kind, codec, flags = struct.unpack_from("<BHH", wire, position + 2)
        raw, cursor = read_varint(wire, position + 7)
        stored, cursor = read_varint(wire, cursor)
        end = cursor + 8 + stored
        assert end <= len(wire) - 64
        result.append((position, kind, codec, flags, raw, cursor, end))
        position = end
    assert position == len(wire) - 64
    return result


def main():
    if not __debug__:
        raise RuntimeError("this acceptance test requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-archive-privacy-") as work:
        root = Path(work)
        payload = bytes(range(256)) * 4
        (root / "input").write_bytes(payload)
        (root / "pass").write_bytes(b"archive privacy fixture")
        credentials = ("--pass-file", "pass")
        archive = root / "private.zupt"
        succeed(
            args.binary,
            root,
            "c",
            *credentials,
            "--kdf",
            "pbkdf2",
            "--store",
            archive,
            "input",
        )
        wire = archive.read_bytes()
        assert wire[:8] == b"ZUPT\x1a\0\x01\x07"
        flags = int.from_bytes(wire[8:12], "little")
        assert flags & 4865 == 4865
        frames = records(wire)
        assert [frame[1] for frame in frames] == [3, 0, 2]
        for start, kind, _, frame_flags, _, checksum, end in frames:
            assert wire[start : start + 2] == b"\xbb\x02"
            assert frame_flags == (0 if kind == 3 else 1)
            if kind != 3:
                assert wire[checksum : checksum + 8] == bytes(8)
                assert end - checksum - 8 >= 56
        succeed(args.binary, root, "test", *credentials, archive)
        succeed(args.binary, root, "x", *credentials, "-o", "restored", archive)
        assert (root / "restored/input").read_bytes() == payload

        mutations = {}
        mutations["gap-before-footer"] = wire[:-64] + b"\xbb\x01unused" + wire[-64:]
        for bit in (1, 256, 512, 4096):
            bad = bytearray(wire)
            bad[8:12] = (flags ^ bit).to_bytes(4, "little")
            mutations[f"missing-flag-{bit}"] = bad
        for minor in (6, 8):
            bad = bytearray(wire)
            bad[7] = minor
            mutations[f"minor-{minor}"] = bad
        for index, (start, _, _, _, _, checksum, end) in enumerate(frames):
            bad = bytearray(wire)
            bad[start + 1] = 1
            mutations[f"mixed-record-{index}"] = bad
            if index:
                for label, offset in (
                    ("checksum", checksum),
                    ("ciphertext", checksum + 8 + 16),
                    ("tag", end - 1),
                ):
                    bad = bytearray(wire)
                    bad[offset] ^= 1
                    mutations[f"{label}-{index}"] = bad
        for name, bad in mutations.items():
            path = root / f"{name}.zupt"
            path.write_bytes(bad)
            reject(args.binary, root, "x", *credentials, "-o", f"out-{name}", path)

        missing = root / "missing-ait.zupt"
        missing.write_bytes(wire[:-32])
        reject(args.binary, root, "test", *credentials, missing)
        reject(
            args.binary,
            root,
            "x",
            *credentials,
            "--allow-legacy-no-ait",
            "-o",
            "out-no-ait",
            missing,
        )

        # Relabel every record and global version. Even an independently forged
        # legacy AIT must not make the v1.7 frame tags valid under legacy keys.
        disguised = bytearray(wire)
        disguised[7] = 6
        disguised[8:12] = (flags & ~4096).to_bytes(4, "little")
        for start, *_ in frames:
            disguised[start + 1] = 1
        for forge_ait in (False, True):
            if forge_ait:
                _, _, _, _, _, checksum, end = frames[0]
                envelope = wire[checksum + 8 : end]
                assert len(envelope) == 53 and envelope[0] == 1
                iterations = int.from_bytes(envelope[49:53], "little")
                assert iterations == 600000
                base = hashlib.pbkdf2_hmac(
                    "sha256", b"archive privacy fixture", envelope[1:33], iterations, 64
                )
                disguised[-32:] = hmac.digest(
                    base[32:], disguised[:64] + disguised[-64:-40], "sha256"
                )
                # Also exercise the INDEX endpoint independently of the physical
                # footer-offset check, with valid v1.7 keys and an updated AIT.
                gap = bytearray(mutations["gap-before-footer"])
                gap[-48:-40] = (len(gap) - 64).to_bytes(8, "little")
                prk = hmac.digest(b"ZUPT-v1.7/encrypted-frame-keys", base, "sha512")
                current = hmac.digest(prk, envelope + b"\x01", "sha512")
                gap[-32:] = hmac.digest(current[32:], gap[:64] + gap[-64:-40], "sha256")
                gap_path = root / "authenticated-gap.zupt"
                gap_path.write_bytes(gap)
                reject(
                    args.binary,
                    root,
                    "x",
                    *credentials,
                    "-o",
                    "out-authenticated-gap",
                    gap_path,
                )
            path = root / f"disguised-{forge_ait}.zupt"
            path.write_bytes(disguised)
            for reader in (args.binary, args.reference):
                if reader is not None:
                    reject(reader, root, "test", *credentials, path)

        plain = root / "plain.zupt"
        succeed(args.binary, root, "c", "--store", plain, "input")
        assert plain.read_bytes()[7] == 6
        if args.reference is not None:
            reject(args.reference, root, "x", *credentials, "-o", "old-output", archive)
            succeed(args.reference, root, "test", plain)
            legacy = root / "legacy.zupt"
            succeed(
                args.reference,
                root,
                "c",
                *credentials,
                "--kdf",
                "pbkdf2",
                "--store",
                legacy,
                "input",
            )
            assert legacy.read_bytes()[7] == 6
            succeed(args.reference, root, "test", *credentials, legacy)
            succeed(args.binary, root, "x", *credentials, "-o", "legacy-output", legacy)
            assert (root / "legacy-output/input").read_bytes() == payload
    print(
        "archive privacy: profile, mutation, AIT, downgrade and restore checks passed"
    )


if __name__ == "__main__":
    main()
