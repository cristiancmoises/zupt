# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted Rust writer parity, nonce separation and atomic failure handling."""

import argparse
import hashlib
import hmac
import shutil
import signal
import struct
import subprocess
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, reject_reference, tree_snapshot
from store_native import read_varint
from write_native import SENTINEL, executable, succeed


def decrypt_fixture(key, nonce, ciphertext):
    # OpenSSL is an independent AES implementation; these keys belong only to
    # the synthetic disposable fixture, never user archives.
    openssl = shutil.which("openssl")
    assert openssl is not None, "OpenSSL is required for independent AES-CTR checks"
    result = subprocess.run(
        [openssl, "enc", "-aes-256-ctr", "-d", "-K", key.hex(), "-iv", nonce.hex()],
        input=ciphertext,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, "independent AES-CTR fixture decoding failed"
    return result.stdout


def xxh64(data):
    """Independent scalar XXH64, seed zero, for known plaintext fixtures."""
    mask = (1 << 64) - 1
    p1, p2, p3 = 11400714785074694791, 14029467366897019727, 1609587929392839161
    p4, p5 = 9650029242287828579, 2870177450012600261

    def rotate(value, bits):
        return ((value << bits) | (value >> (64 - bits))) & mask

    def lane(value, word):
        return (rotate((value + word * p2) & mask, 31) * p1) & mask

    position = 0
    if len(data) >= 32:
        accumulators = [(p1 + p2) & mask, p2, 0, (-p1) & mask]
        while position + 32 <= len(data):
            for i in range(4):
                accumulators[i] = lane(
                    accumulators[i],
                    int.from_bytes(data[position : position + 8], "little"),
                )
                position += 8
        value = (
            sum(rotate(v, shift) for v, shift in zip(accumulators, (1, 7, 12, 18)))
            & mask
        )
        for accumulator in accumulators:
            value = ((value ^ lane(0, accumulator)) * p1 + p4) & mask
    else:
        value = p5
    value = (value + len(data)) & mask
    while position + 8 <= len(data):
        value = (
            rotate(
                value
                ^ lane(0, int.from_bytes(data[position : position + 8], "little")),
                27,
            )
            * p1
            + p4
        ) & mask
        position += 8
    if position + 4 <= len(data):
        value = (
            rotate(
                value
                ^ (int.from_bytes(data[position : position + 4], "little") * p1 & mask),
                23,
            )
            * p2
            + p3
        ) & mask
        position += 4
    for byte in data[position:]:
        value = rotate(value ^ (byte * p5 & mask), 11) * p1 & mask
    value ^= value >> 33
    value = value * p2 & mask
    value ^= value >> 29
    value = value * p3 & mask
    return value ^ (value >> 32)


def encrypted_frames(wire):
    assert wire[:7] == b"ZUPT\x1a\0\x01" and wire[7] in (6, 7)
    private_checksums = wire[7] == 7
    assert bool(int.from_bytes(wire[8:12], "little") & 4096) == private_checksums
    magic = b"\xbb\x02" if private_checksums else b"\xbb\x01"
    position = 64
    while position < len(wire) - 64:
        assert wire[position : position + 2] == magic
        kind, codec, flags = struct.unpack_from("<BHH", wire, position + 2)
        raw, p = read_varint(wire, position + 7)
        stored, p = read_varint(wire, p)
        checksum = int.from_bytes(wire[p : p + 8], "little")
        package = wire[p + 8 : p + 8 + stored]
        assert len(package) == stored
        if private_checksums:
            assert flags == (0 if kind == 3 else 1)
            if kind != 3:
                assert checksum == 0 and stored >= 56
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
            assert len(package) == (72 if wire[7] == 7 else 64)
        nonces.append(package[:16])
    assert len(set(nonces)) == len(nonces)
    if layout == "dedup":
        assert any(kind == 4 for kind, _, _ in frames)
    if kdf == "pbkdf2":
        keys = hashlib.pbkdf2_hmac(
            "sha256", b"writer-fixture-cafe", envelope[1:33], 600000, 64
        )
        if wire[7] == 7:
            extracted = hmac.digest(b"ZUPT-v1.7/encrypted-frame-keys", keys, "sha512")
            keys = hmac.digest(extracted, envelope + b"\x01", "sha512")
        assert hmac.digest(keys[32:], wire[:64] + wire[-64:-40], "sha256") == wire[-32:]
        block = 0
        source = bytes(range(256)) * (512 + 2304)
        consumed = 0
        for kind, header, package in frames[1:]:
            sequence = {2: (1 << 64) - 1, 5: (1 << 64) - 2}.get(kind)
            if sequence is None:
                assert kind in (0, 4)
                # Flat/dedup sequences restart at each member's one-based
                # index; the empty second member contributes no DATA frames.
                sequence = (
                    (3 << 32) + block - 2
                    if layout != "solid" and block >= 2
                    else (1 << 32) + block
                )
                block += 1
            assert (
                hmac.digest(
                    keys[32:],
                    header + package[:-32] + sequence.to_bytes(8, "little"),
                    "sha256",
                )
                == package[-32:]
            )
            if wire[7] == 7:
                plain = decrypt_fixture(keys[:32], package[:16], package[16:-32])
                checksum = int.from_bytes(plain[:8], "little")
                raw = int.from_bytes(header[5:13], "little")
                if kind in (0, 4):
                    expected = source[consumed : consumed + raw]
                    assert len(expected) == raw and checksum == xxh64(expected)
                    consumed += raw
                    if kind == 0 and int.from_bytes(header[1:3], "little") == 0:
                        assert plain[8:] == expected
                elif kind == 5:
                    assert plain[8:] == b"secret archive comment"
                    assert checksum == xxh64(plain[8:])
                elif int.from_bytes(header[1:3], "little") == 0:
                    assert checksum == xxh64(plain[8:])
        assert wire[7] != 7 or consumed == len(source)
    return envelope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    parser.add_argument("--kdf", choices=("pbkdf2", "argon2id"), default="pbkdf2")
    args = parser.parse_args()
    assert xxh64(b"") == 0xEF46DB3751D8E999
    assert xxh64(b"a") == 0xD24EC4F1A98C6E5B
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
        # A supported encrypted archive must work before a newer-format
        # rejection can establish anything about the reference reader.
        baseline = root / "reference-v16.zupt"
        succeed(args.reference, root, "c", *options, "--store", baseline, "first")
        assert baseline.read_bytes()[6:8] == bytes((1, 6))
        for command_name in ("list", "test"):
            succeed(args.reference, root, command_name, "--pass-file", "pass", baseline)
        baseline_output = root / "reference-v16-output"
        succeed(
            args.binary,
            root,
            "x",
            "--pass-file",
            "pass",
            "-o",
            baseline_output,
            baseline,
        )
        assert tree_snapshot(baseline_output) == expected_tree(
            {"first": files["first"]}
        )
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
                assert wire[7] == 7
                envelope = check_wire(wire, args.kdf, layout)
                assert (
                    b"secret-name" not in wire and b"secret archive comment" not in wire
                )
                for command_name in ("list", "test"):
                    reject_reference(
                        args.reference,
                        root,
                        command_name,
                        "--pass-file",
                        "pass",
                        archive,
                    )
                reject_reference(
                    args.reference,
                    root,
                    "x",
                    "--pass-file",
                    "pass",
                    "-o",
                    root / f"c-{label}",
                    archive,
                )
                for reader, tag in ((args.binary, "rust"),):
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
                if layout == "flat" and codec == "store" and args.kdf == "pbkdf2":
                    changed = bytearray(wire)
                    _, checksum_at = read_varint(wire, 71)
                    _, checksum_at = read_varint(wire, checksum_at)
                    payload_at = checksum_at + 8
                    # This legacy envelope nonce was unused by payload CTR.
                    # Recompute its public checksum so only the v1.7 key binding
                    # detects the change before metadata or files are exposed.
                    changed[payload_at + 33] ^= 1
                    changed[checksum_at : checksum_at + 8] = xxh64(
                        changed[payload_at : payload_at + len(envelope)]
                    ).to_bytes(8, "little")
                    damaged = root / "envelope-nonce.zupt"
                    damaged.write_bytes(changed)
                    for command_name in ("list", "test"):
                        reject(
                            args.binary,
                            root,
                            command_name,
                            "--pass-file",
                            "pass",
                            damaged,
                        )
                    reject(
                        args.binary,
                        root,
                        "x",
                        "--pass-file",
                        "pass",
                        "-o",
                        root / "envelope-nonce-output",
                        damaged,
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
            reject_reference(
                args.reference, root, "test", "--pass-file", "pass", default
            )
            succeed(args.binary, root, "test", "--pass-file", "pass", default)
    print(
        f"Rust {args.kdf} v1.7 writer restored all layouts/codecs; old-reader rejection, nonce and atomic failure checks passed"
    )


if __name__ == "__main__":
    main()
