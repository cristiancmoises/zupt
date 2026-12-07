# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare plaintext member reads with real extractions from a trusted ZUPT CLI."""

import argparse
import random
import re
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--reference", default="zupt")
    parser.add_argument(
        "--mixed-reader", type=lambda path: Path(path).resolve(strict=True)
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tree = root / "members"
        (tree / "dados").mkdir(parents=True)
        block_size = 65536
        rng = random.Random(317)
        files = {
            "vazio": b"",
            "curto": b"\x00\xffabc",
            "dados/ação.bin": rng.randbytes(2 * block_size + 3),
            "dois blocos": rng.randbytes(block_size + 41),
        }
        for name, contents in files.items():
            (tree / name).write_bytes(contents)

        def run(*argv, success=True):
            return subprocess.run(
                argv, cwd=root, capture_output=True, timeout=30, check=success
            )

        for threads in ("1", "2"):
            archive = f"store-{threads}.zupt"
            run(
                args.reference,
                "compress",
                "-s",
                "-b",
                str(block_size),
                "-t",
                threads,
                archive,
                tree.name,
            )
            info = run(args.reference, "info", archive).stdout
            expected_blocks = sum(
                (len(value) + block_size - 1) // block_size for value in files.values()
            )
            if not re.search(
                rb"^\s*Blocks:\s+" + str(expected_blocks).encode() + rb"\s*$",
                info,
                re.MULTILINE,
            ):
                raise ValueError("reference did not produce the requested block layout")
            restored = root / f"restored-{threads}"
            run(args.reference, "extract", "-o", str(restored), archive)
            for name, contents in files.items():
                member = f"{tree.name}/{name}"
                reference = (restored / member).read_bytes()
                if (
                    reference != contents
                    or run(args.reader, archive, member).stdout != reference
                ):
                    raise ValueError(f"{member}: STORE bytes differ")
            print(
                f"{threads} thread(s): {len(files)} members, {expected_blocks} DATA blocks match C"
            )

        archive_bytes = bytearray((root / "store-1.zupt").read_bytes())
        member = "dados/ação.bin"
        # Locate a known fragment of the generated fixture in its second block.
        sample = files[member][block_size + 13 : block_size + 45]
        if archive_bytes.count(sample) != 1:
            raise ValueError("expected one stored copy of the test fragment")
        archive_bytes[archive_bytes.index(sample)] ^= 1
        (root / "damaged.zupt").write_bytes(archive_bytes)
        if run(args.reference, "test", "damaged.zupt", success=False).returncode != 1:
            raise ValueError("reference did not reject damaged DATA")
        bad = run(args.reader, "damaged.zupt", f"{tree.name}/{member}", success=False)
        if (
            bad.returncode != 1
            or bad.stdout
            or b"DATA checksum mismatch" not in bad.stderr
        ):
            raise ValueError("expected a DATA checksum failure before publishing bytes")
        missing = run(args.reader, "store-1.zupt", "absent", success=False)
        if (
            missing.returncode != 1
            or missing.stdout
            or b"not found" not in missing.stderr
        ):
            raise ValueError("expected a missing member error")
        if args.mixed_reader:
            check_mixed(root, args.reference, args.reader, args.mixed_reader, run)
            check_lzhp(root, args.reference, args.reader, args.mixed_reader, run)
            check_fast(root, args.reference, args.reader, args.mixed_reader, run)
            check_vv(root, args.reference, args.reader, args.mixed_reader, run)
            check_vv_sequences(root, args.reference, args.mixed_reader, run)
            check_literal_blocks(root, args.reference, args.mixed_reader, run)
            # Executable signature and near branches independent of the host architecture.
            header = bytes.fromhex("7f454c46020101").ljust(18, b"\0") + b"\x3e\0"
            branches = bytes.fromhex("e800000000e9f6ffffff")
            check_vv_bcj(
                root,
                args.reference,
                args.mixed_reader,
                run,
                "x86",
                4,
                header + branches * 2048,
            )
            arm_header = header[:18] + b"\xb7\0"
            # BL, ADRP x5 and an unconditional B, plus a partial final word.
            arm_words = bytes.fromhex("010000940500009001000014")
            check_vv_bcj(
                root,
                args.reference,
                args.mixed_reader,
                run,
                "aarch64",
                8,
                arm_header + arm_words * 2048 + b"end",
            )


def check_mixed(root, reference, strict_reader, reader, run):
    fixture = Path(__file__).resolve().parent / "fixtures/mixed.zupt"
    wire = fixture.read_bytes()
    block_size = 65536
    expected = (b"abacaba" * (block_size // 7 + 1))[:block_size]
    expected += bytes(73 if i % 43 == 0 else 0 for i in range(block_size)) + b"END"

    # Known frame boundaries in the checked-in fixture, written by the 5.2.10
    # archive API with pure LZH (wire ID 9), one thread and 64 KiB blocks.
    # Exercise both LZH modes and the writer's fallback to STORE.
    frames = [
        (wire[i : i + 3], int.from_bytes(wire[i + 3 : i + 5], "little"))
        for i in (64, 142, 203)
    ]
    if frames != [(b"\xbb\x01\x00", codec) for codec in (9, 9, 0)] or (
        wire[83],
        wire[161],
    ) != (0, 1):
        raise ValueError("fixture no longer covers both pure LZH modes and STORE")
    run(reference, "extract", "-o", "mix-restored", fixture)
    restored = (root / "mix-restored/mixed.bin").read_bytes()
    if restored != expected or run(reader, fixture, "mixed.bin").stdout != restored:
        raise ValueError("mixed DATA bytes differ")
    strict = run(strict_reader, fixture, "mixed.bin", success=False)
    if strict.returncode != 1 or strict.stdout:
        raise ValueError("STORE-only reader accepted mixed DATA")
    # A bad checksum in the second LZH frame must prevent publication of the first.
    damaged = bytearray(wire)
    damaged[153] ^= 1
    (root / "damaged-mixed.zupt").write_bytes(damaged)
    bad = run(reader, "damaged-mixed.zupt", "mixed.bin", success=False)
    if bad.returncode != 1 or bad.stdout or b"DATA checksum mismatch" not in bad.stderr:
        raise ValueError("mixed DATA failed to reject a checksum error atomically")
    print(f"LZH + RLE/LZH + STORE: {len(expected)} bytes match C")


def read_varint(wire, pos):
    value = 0
    for shift in range(0, 64, 7):
        byte = wire[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("invalid fixture length")


def check_lzhp(root, reference, strict_reader, reader, run):
    member = "prediction.bin"
    expected = (
        b"K" * 65536
        + bytes(range(256)) * 256
        + bytes(reversed(range(256))) * 256
        + b"END"
    )
    (root / member).write_bytes(expected)
    for threads in ("1", "2"):
        archive = root / f"prediction-{threads}.zupt"
        run(
            reference,
            "compress",
            "--lzhp",
            "-b",
            "65536",
            "-t",
            threads,
            archive,
            member,
        )
        wire = bytearray(archive.read_bytes())
        pos = 64
        predicted_tables = []
        for mode in (0, 1, 1, None):
            codec = 0 if mode is None else 10
            if wire[pos : pos + 7] != bytes((0xBB, 1, 0, codec, 0, 0, 0)):
                raise ValueError("unexpected DATA codec in prediction fixture")
            raw, pos = read_varint(wire, pos + 7)
            stored, pos = read_varint(wire, pos)
            pos += 8  # DATA checksum
            if raw != (3 if mode is None else 65536) or (
                mode is not None and wire[pos] & 1 != mode
            ):
                raise ValueError(
                    "prediction fixture did not exercise the expected modes"
                )
            if mode == 1:
                predicted_tables.append(pos + 1)
            pos += stored
        if pos != int.from_bytes(wire[-64:-56], "little"):
            raise ValueError("unexpected frame after prediction fixture")
        restored = root / f"prediction-restored-{threads}"
        run(reference, "extract", "-o", restored, archive)
        if (restored / member).read_bytes() != expected or run(
            reader, archive, member
        ).stdout != expected:
            raise ValueError("LZHP bytes differ")
        strict = run(strict_reader, archive, member, success=False)
        if strict.returncode != 1 or strict.stdout:
            raise ValueError("STORE-only reader accepted LZHP")
        wire[predicted_tables[-1]] ^= 1
        damaged = root / "damaged-prediction.zupt"
        damaged.write_bytes(wire)
        bad = run(reader, damaged, member, success=False)
        if (
            bad.returncode != 1
            or bad.stdout
            or b"DATA checksum mismatch" not in bad.stderr
        ):
            raise ValueError("damaged prediction table did not fail atomically")
        print(
            f"LZHP with/without prediction + STORE ({threads} threads): {len(expected)} bytes match C"
        )


def check_fast(root, reference, strict_reader, reader, run):
    member = "fast.bin"
    block = 65536
    prefix = random.Random(83).randbytes(1021)
    expected = b"A" * block + (prefix * 65)[:block] + b"END"
    (root / member).write_bytes(expected)
    for threads in ("1", "2"):
        archive = root / f"fast-{threads}.zupt"
        run(
            reference,
            "compress",
            "--fast",
            "-b",
            str(block),
            "-t",
            threads,
            archive,
            member,
        )
        wire = bytearray(archive.read_bytes())
        pos = 64
        for codec, length in [(8, block), (8, block), (0, 3)]:
            if wire[pos : pos + 7] != bytes((0xBB, 1, 0, codec, 0, 0, 0)):
                raise ValueError("unexpected DATA codec in --fast fixture")
            raw, pos = read_varint(wire, pos + 7)
            stored, pos = read_varint(wire, pos)
            if raw != length:
                raise ValueError("unexpected --fast DATA size")
            if codec == 8:
                last_lz_checksum = pos
            pos += 8 + stored
        if pos != int.from_bytes(wire[-64:-56], "little"):
            raise ValueError("unexpected --fast frame layout")
        restored = root / f"fast-restored-{threads}"
        run(reference, "extract", "-o", restored, archive)
        if (restored / member).read_bytes() != expected or run(
            reader, archive, member
        ).stdout != expected:
            raise ValueError("--fast member bytes differ")
        strict = run(strict_reader, archive, member, success=False)
        if strict.returncode != 1 or strict.stdout:
            raise ValueError("STORE-only reader accepted LZ")
        wire[last_lz_checksum] ^= 1
        damaged = root / "damaged-fast.zupt"
        damaged.write_bytes(wire)
        bad = run(reader, damaged, member, success=False)
        if (
            bad.returncode != 1
            or bad.stdout
            or b"DATA checksum mismatch" not in bad.stderr
        ):
            raise ValueError("late LZ checksum error exposed partial output")
        print(f"--fast LZ + STORE ({threads} threads): {len(expected)} bytes match C")


def check_vv(root, reference, strict_reader, reader, run):
    member = "vv.bin"
    raw = random.Random(92).randbytes(1 << 20)
    expected = raw + raw[-4096:] * 256 + b"END"
    (root / member).write_bytes(expected)
    for level in ("1", "2"):
        archive = root / f"vv-{level}.zupt"
        run(
            reference,
            "compress",
            "--vv",
            "-l",
            level,
            "-t",
            level,
            "-b",
            str(2 << 20),
            archive,
            member,
        )
        wire = bytearray(archive.read_bytes())
        length, pos = read_varint(wire, 64 + 7)
        stored, pos = read_varint(wire, pos)
        frame = pos + 8
        if wire[64:71] != bytes.fromhex("bb010010000000") or length != 2 << 20:
            raise ValueError("expected a VaptVupt DATA block")
        if wire[frame : frame + 8] != bytes.fromhex("0001565601000010"):
            raise ValueError("expected an Ultra Fast v1 frame with a 16-bit window")
        first = frame + 16
        second = first + 4 + len(raw)
        if (
            int.from_bytes(wire[first : first + 4], "little") != len(raw) << 3
            or int.from_bytes(wire[second : second + 4], "little")
            != (len(raw) << 3) | 5
        ):
            raise ValueError("expected a RAW block followed by a compressed last block")
        if wire[frame + stored : frame + stored + 7] != bytes.fromhex("bb010000000000"):
            raise ValueError("expected STORE tail")
        restored = root / f"vv-restored-{level}"
        run(reference, "extract", "-o", restored, archive)
        if (restored / member).read_bytes() != expected or run(
            reader, archive, member
        ).stdout != expected:
            raise ValueError("VaptVupt Ultra Fast bytes differ")
        strict = run(strict_reader, archive, member, success=False)
        if strict.returncode != 1 or strict.stdout:
            raise ValueError("STORE-only reader accepted VaptVupt")
        wire[pos] ^= 1
        damaged = root / "damaged-vv.zupt"
        damaged.write_bytes(wire)
        bad = run(reader, damaged, member, success=False)
        if (
            bad.returncode != 1
            or bad.stdout
            or b"DATA checksum mismatch" not in bad.stderr
        ):
            raise ValueError("VaptVupt checksum failure exposed partial output")
        print(f"--vv level {level} (RAW + LZ + STORE): {len(expected)} bytes match C")


def check_vv_sequences(root, reference, reader, run):
    # Check the sequence tag and literal encoding actually selected by C.
    rng = random.Random(17)
    small = bytes(33 + int(rng.random() ** 2 * 3) for _ in range(128))
    rng.seed(17)
    wide = bytes(33 + int(rng.random() ** 2 * 24) for _ in range(1024))
    records = b"".join(
        f"The archive records file {i:04d} and verifies its contents before extraction.\n".encode()
        for i in range(850)
    )
    binary = b"".join(
        i.to_bytes(4, "little") + bytes((i & 255, 0, 255, 0)) for i in range(13999)
    )
    cases = [
        (5, "S", 0, b"the quick brown fox jumps over the lazy dog\n" * 1500),
        (5, "S", 2, small * 375),
        (5, "S", 3, records),
        (5, "S", 4, wide * 46),
        (5, "T", 4, binary),
        (9, "T", 4, binary),
    ]
    for level, tag, literal_format, expected in cases:
        member = f"sequence-{level}-{tag}-{literal_format}"
        archive = root / f"{member}.zupt"
        (root / member).write_bytes(expected)
        run(
            reference,
            "compress",
            "--vv",
            "-l",
            str(level),
            "-b",
            "131072",
            "-t",
            "1",
            archive,
            member,
        )
        wire = bytearray(archive.read_bytes())
        length, pos = read_varint(wire, 71)
        stored, checksum = read_varint(wire, pos)
        frame = checksum + 8
        if (
            wire[64:71] != bytes.fromhex("bb010010000000")
            or length != len(expected)
            or wire[frame + 6] != (1 if level <= 7 else 2)
            or frame + stored != int.from_bytes(wire[-64:-56], "little")
        ):
            raise ValueError("unexpected DATA frame or VaptVupt mode")
        block = frame + 16
        if (
            int.from_bytes(wire[block : block + 4], "little") != (length << 3) | 7
            or wire[block + 7] != ord(tag)
            or wire[block + 12] != literal_format
        ):
            raise ValueError(f"expected {tag} with literal format {literal_format}")
        restored = root / f"restored-{member}"
        run(reference, "extract", "-o", restored, archive)
        if (restored / member).read_bytes() != expected or run(
            reader, archive, member
        ).stdout != expected:
            raise ValueError(
                f"VaptVupt {tag} level {level} format {literal_format}: bytes differ"
            )
        wire[checksum] ^= 1
        damaged = root / "damaged-sequence.zupt"
        damaged.write_bytes(wire)
        bad = run(reader, damaged, member, success=False)
        if (
            bad.returncode != 1
            or bad.stdout
            or b"DATA checksum mismatch" not in bad.stderr
        ):
            raise ValueError("expected atomic rejection of a damaged sequence block")
        print(
            f"VaptVupt {tag} level {level} (literal format {literal_format}): {length} bytes match C"
        )


def check_literal_blocks(root, reference, reader, run):
    # vva_encode and vva_encode4 vectors for six copies of MISSISSIPPI plus M.
    ans_literals = b"MISSISSIPPI" * 6 + b"M"
    frequencies = bytes.fromhex("020449bb054dac0150de0253bb05")
    single = frequencies + bytes.fromhex("090045c15115054755141c5551705445c15115054705")
    four = frequencies + bytes.fromhex(
        "0900040014001000 06000000 05000000 05000000 05000000"
        "0397810d1c00 cbc0062e01 810d5c0606 367019d800"
    )
    # Produced with vva_encode_ctx from src/vv_ans.c using exactly these literals.
    # Rare bytes 128..135 inherit the global table but have separate ANS states.
    ctx_literals = b"".join(b"MISSISSIPPI" + bytes([128 + i % 8]) for i in range(69))
    ctx_encoded = (Path(__file__).parent / "fixtures/ctx-literals.bin").read_bytes()
    # Match lengths make each VV payload fit the original STORE extent exactly.
    cases = [
        (b"H", bytes([0, 1, 1, 0, 1]), bytes([1, 0x11, 0x16]), 35),
        (b"A", ans_literals, single, 6),
        (b"I", ans_literals, four, 30),
        (b"C", ctx_literals, ctx_encoded, 26),
    ]
    for tag, literals, encoded, match_len in cases:
        for width in (2, 3):
            check_literal_archive(
                root,
                reference,
                reader,
                run,
                tag,
                literals,
                encoded,
                width,
                match_len + width - 2,
            )


def check_literal_archive(
    root, reference, reader, run, tag, literals, encoded, width, match_len
):
    window = 16 if width == 2 else 17
    member = f"literal-{tag.decode()}-{window}"
    archive = root / f"{member}.zupt"
    # First a RAW block. After two entropy-coded literals, copy a match
    # across the block boundary and then consume the remaining literals.
    prefix = b"abcd" + literals[:2]
    original = prefix + (prefix * 6)[:match_len] + literals[2:]
    tokens = bytes([0x20 | min(match_len - 4, 15)]) + len(prefix).to_bytes(
        width, "little"
    )
    if match_len >= 19:
        tokens += bytes([match_len - 19])
    tail = len(literals) - 2
    tokens += bytes([min(tail, 15) << 4])
    if tail >= 15:
        repeats, last = divmod(tail - 15, 255)
        tokens += b"\xff" * repeats + bytes([last])
    entropy = (
        tag
        + len(literals).to_bytes(2, "little")
        + len(encoded).to_bytes(2, "little")
        + encoded
        + tokens
    )
    frame = (
        bytes.fromhex("00015656010001")
        + bytes([window])
        + len(original).to_bytes(8, "little")
    )
    frame += (4 << 3).to_bytes(4, "little") + b"abcd"
    frame += (((len(original) - 4) << 3) | 7).to_bytes(4, "little")
    frame += len(entropy).to_bytes(3, "little") + entropy

    (root / member).write_bytes(original)
    run(reference, "compress", "--store", archive, member)
    wire = bytearray(archive.read_bytes())
    raw, pos = read_varint(wire, 71)
    stored, checksum = read_varint(wire, pos)
    start = checksum + 8
    if (
        wire[64:71] != bytes.fromhex("bb010000000000")
        or raw != len(original)
        or stored != len(frame)
        or wire[start : start + stored] != original
    ):
        raise ValueError(f"unexpected STORE layout for {member}")
    wire[67:69] = (16).to_bytes(2, "little")
    wire[start : start + stored] = frame
    archive.write_bytes(wire)
    if archive.read_bytes()[start + 31 : start + 32] != tag:
        raise ValueError(f"missing {tag!r} tag")
    restored = root / f"{member}-restored"
    run(reference, "extract", "-o", restored, archive)
    if (restored / member).read_bytes() != original or run(
        reader, archive, member
    ).stdout != original:
        raise ValueError(f"{member} bytes differ")
    wire[checksum] ^= 1
    damaged = root / f"damaged-{member}.zupt"
    damaged.write_bytes(wire)
    bad = run(reader, damaged, member, success=False)
    if bad.returncode != 1 or bad.stdout or b"DATA checksum mismatch" not in bad.stderr:
        raise ValueError(f"expected atomic rejection of damaged {member}")
    print(f"{tag.decode()} with {width}-byte offsets: {len(original)} bytes match C")


def check_vv_bcj(root, reference, reader, run, arch, flag, original):
    member = f"{arch}.bin"
    archive = root / f"{arch}.zupt"
    (root / member).write_bytes(original)
    run(reference, "compress", "--vv", "-l", "5", "-b", "1048576", archive, member)
    wire = bytearray(archive.read_bytes())
    raw, pos = read_varint(wire, 71)
    stored, checksum = read_varint(wire, pos)
    frame = checksum + 8
    if (
        raw != len(original)
        or wire[64:71] != bytes.fromhex("bb010010000000")
        or wire[frame : frame + 6] != bytes.fromhex("0001565601") + bytes([flag])
        or frame + stored != int.from_bytes(wire[-64:-56], "little")
    ):
        raise ValueError(f"expected a single {arch} BCJ-filtered DATA frame")
    restored = root / f"{arch}-restored"
    run(reference, "extract", "-o", restored, archive)
    if (restored / member).read_bytes() != original or run(
        reader, archive, member
    ).stdout != original:
        raise ValueError(f"{arch} BCJ extraction differs")
    # Without the inverse transform, the outer checksum must catch the changed operands.
    wire[frame + 5] &= ~flag
    damaged = root / f"missing-{arch}-flag.zupt"
    damaged.write_bytes(wire)
    bad = run(reader, damaged, member, success=False)
    if bad.returncode != 1 or bad.stdout or b"DATA checksum mismatch" not in bad.stderr:
        raise ValueError("expected checksum failure on still-filtered bytes")
    print(f"{arch} BCJ: {len(original)} bytes match C")


if __name__ == "__main__":
    main()
