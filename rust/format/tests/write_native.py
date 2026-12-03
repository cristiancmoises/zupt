# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check Rust archive writes against a selected trusted C CLI (one version per run)."""

import argparse
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import tempfile
from pathlib import Path

from store_native import read_varint

SENTINEL = b"existing output must survive\x00\xff\n"
BLOCK_SIZE = 65536


def executable(value):
    found = shutil.which(value)
    if found is None:
        raise argparse.ArgumentTypeError(f"executable not found: {value}")
    return Path(found).resolve(strict=True)


def run(binary, root, *argv):
    result = subprocess.run(
        [str(binary), *map(str, argv)],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    return result


def succeed(binary, root, *argv):
    result = run(binary, root, *argv)
    if result.returncode != 0:
        raise AssertionError(
            f"{result.args!r}: exit {result.returncode}\n"
            f"stdout={result.stdout!r}\nstderr={result.stderr!r}"
        )
    return result


def check_archive(reference, root, archive, expected, tag):
    """Use C to verify integrity, index names, block layout and every byte."""
    listing = succeed(reference, root, "list", archive).stdout
    for name in expected:
        if name.encode("utf-8") not in listing:
            raise AssertionError(f"{tag}: C listing omitted {name!r}: {listing!r}")
    succeed(reference, root, "test", archive)
    info = succeed(reference, root, "info", archive).stdout
    blocks = sum(
        (len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE for data in expected.values()
    )
    if not re.search(
        rb"^\s*Blocks:\s+" + str(blocks).encode() + rb"\s*$", info, re.MULTILINE
    ):
        raise AssertionError(f"{tag}: expected {blocks} DATA blocks: {info!r}")
    restored = root / f"restored-{tag}"
    succeed(reference, root, "extract", "-o", restored, archive)
    actual = {}
    directories = set()
    for path in restored.rglob("*"):
        if path.is_symlink():
            raise AssertionError(f"{tag}: unexpected restored symlink: {path}")
        if path.is_file():
            actual[path.relative_to(restored).as_posix()] = path.read_bytes()
        elif path.is_dir():
            directories.add(path.relative_to(restored).as_posix())
        else:
            raise AssertionError(f"{tag}: unexpected restored object: {path}")
    if actual != expected:
        raise AssertionError(
            f"{tag}: restored names or full bytes differ; "
            f"expected={sorted(expected)!r}, actual={sorted(actual)!r}"
        )
    expected_directories = {
        parent.as_posix()
        for name in expected
        for parent in Path(name).parents
        if parent != Path(".")
    }
    if directories != expected_directories:
        raise AssertionError(
            f"{tag}: restored directories differ (empty directories must be omitted): "
            f"expected={sorted(expected_directories)!r}, actual={sorted(directories)!r}"
        )
    return actual


def check_default_compression(binary, reference, root):
    random_block = random.Random(89).randbytes(BLOCK_SIZE)
    files = {
        "compressible": b"abcdefg" * 14000,
        "uniform": b"x" * BLOCK_SIZE,
        "noise": random_block,
        "mixed-blocks": random_block + b"abcd" * (BLOCK_SIZE // 4),
        "empty-default": b"",
    }
    for name, data in files.items():
        (root / name).write_bytes(data)
    archive = root / "default.zupt"
    succeed(binary, root, "compress", "-b", BLOCK_SIZE, archive, *files)
    check_archive(reference, root, archive, files, "default")
    wire = archive.read_bytes()
    oracle = root / "default-codec-c.zupt"
    succeed(reference, root, "c", "-t", 1, "-b", BLOCK_SIZE, oracle, "compressible")
    codec = data_frames(oracle)[0][1]
    assert codec in (10, 16) and wire[64:71] == bytes([0xBB, 1, 0, codec, 0, 0, 0])
    assert len(wire) < sum(map(len, files.values()))

    # A single outer frame may contain a raw VV block followed by LZ tokens.
    archive = root / "mixed-vv.zupt"
    succeed(binary, root, "c", "--vv", archive, "mixed-blocks")
    succeed(reference, root, "test", archive)
    restored = root / "mixed-vv"
    succeed(reference, root, "x", "-o", restored, archive)
    assert (restored / "mixed-blocks").read_bytes() == files["mixed-blocks"]
    assert archive.stat().st_size < len(files["mixed-blocks"])


def check_vv_levels(binary, reference, root):
    # Repeated four-byte prefixes put the longest match at different depths.
    rng = random.Random(4521)
    chunks = []
    for i, distance in enumerate((6, 50) * 6):
        prefix = bytes((255, i, 254, 253))
        target = prefix + rng.randbytes(90)
        chunks.append(target)
        for _ in range(distance):
            chunks.append(prefix + rng.randbytes(19))
        chunks.append(target)
    data = b"".join(chunks)
    (root / "vv-input").write_bytes(data)
    mode_lengths = {}
    for tag, writer, reader in (("rust", binary, reference), ("c", reference, binary)):
        for level in range(1, 10):
            name = f"vv-{tag}-{level}"
            archive = root / f"{name}.zupt"
            result = succeed(
                writer,
                root,
                "c",
                "-v",
                "-l",
                level,
                "--vv",
                "-t",
                1,
                "-b",
                BLOCK_SIZE,
                archive,
                "vv-input",
            )
            assert b"vv-input" in result.stderr
            assert re.search(
                rb"Codec:\s+VaptVupt \(level " + str(level).encode() + rb"\)",
                result.stderr,
            ), result.stderr
            [(kind, codec, raw, payload)] = data_frames(archive)
            assert (kind, codec, raw) == (0, 16, len(data))
            succeed(reader, root, "test", archive)
            restored = root / name
            succeed(reader, root, "x", "-o", restored, archive)
            assert (restored / "vv-input").read_bytes() == data
            if tag == "rust":
                mode_lengths[level] = len(payload)
    assert mode_lengths[1] > mode_lengths[7] > mode_lengths[9], mode_lengths


def data_frames(archive):
    wire = archive.read_bytes()
    pos = 64
    end = int.from_bytes(wire[-64:-56], "little")
    frames = []
    while pos < end:
        assert wire[pos : pos + 2] == b"\xbb\x01"
        kind = wire[pos + 2]
        codec = int.from_bytes(wire[pos + 3 : pos + 5], "little")
        raw, pos = read_varint(wire, pos + 7)
        stored, pos = read_varint(wire, pos)
        pos += 8
        frames.append((kind, codec, raw, wire[pos : pos + stored]))
        pos += stored
    assert pos == end
    return frames


def check_thread_writes(binary, reference, root):
    work = root / "thread-writes"
    work.mkdir()
    rng = random.Random(7233)
    files = {
        "mixed": b"".join(
            rng.randbytes(BLOCK_SIZE) if i % 2 else bytes([65 + i]) * BLOCK_SIZE
            for i in range(9)
        )
        + b"partial block",
        "empty": b"",
        "tail": b"next member",
    }
    for name, contents in files.items():
        (work / name).write_bytes(contents)
    for codec in ("--store", "--vv", "--fast", "--lzhp"):
        for tag, writer, reader in (
            ("c", reference, binary),
            ("rust", binary, reference),
        ):
            serial_body = None
            for count in (1, 3, 2):
                archive = work / f"{tag}-{codec}-{count}.zupt"
                succeed(
                    writer,
                    work,
                    "c",
                    codec,
                    "--threads",
                    count,
                    "-b",
                    BLOCK_SIZE,
                    archive,
                    *files,
                )
                wire = archive.read_bytes()
                assert bool(wire[8] & 4) == (count > 1)
                # Ignore the fresh archive ID, creation time and matching integrity trailer.
                if count == 1:
                    serial_body = wire[64:-32]
                else:
                    assert wire[64:-32] == serial_body
                    check_archive(reader, work, archive, files, archive.stem)
    for tag, opts in (("auto", ["-t", 0]), ("default", []), ("capped", ["-t", 100])):
        archive = work / f"{tag}.zupt"
        succeed(binary, work, "c", "--store", *opts, "-b", BLOCK_SIZE, archive, *files)
        if tag == "capped":
            assert archive.read_bytes()[8] & 4
        check_archive(reference, work, archive, files, tag)

    # A large block size reduces the raw-block budget to one slot.
    archive = work / "large-block.zupt"
    succeed(binary, work, "c", "-s", "-t", 64, "-b", 256 << 20, archive, "tail")
    assert archive.read_bytes()[8] & 4 == 0
    succeed(reference, work, "test", archive)

    # Linux enforces RLIMIT_NPROC for unprivileged callers. Force the worker
    # startup fallback and verify that the published header describes it.
    if os.geteuid() != 0:

        def disable_worker_creation():
            import resource

            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))

        archive = work / "no-workers.zupt"
        subprocess.run(
            [binary, "c", "-s", "-t", "3", "-b", str(BLOCK_SIZE), archive, *files],
            cwd=work,
            check=True,
            capture_output=True,
            timeout=20,
            preexec_fn=disable_worker_creation,
        )
        assert archive.read_bytes()[8] & 4 == 0
        check_archive(reference, work, archive, files, "no-workers")


def check_comment_writes(binary, reference, root):
    work = root / "comment-writes"
    work.mkdir()
    member = b"a comment does not change member data"
    (work / "entry").write_bytes(member)
    (work / "text").write_bytes(
        "café/猫".encode() + b"\t\xff" + "\u202e".encode() + b"\r\n"
    )
    (work / "nul").write_bytes(b"prefix\n\0ignored\r\n")
    (work / "blank").write_bytes(b"\r\n")
    (work / "limit").write_bytes(b"L" * 4094 + b"\nignored")
    cases = [
        ("inline", ["-c", "猫\r\n"], "猫\r\n".encode(), "猫\\x0D\\x0A".encode()),
        (
            "file",
            ["--solid", "--comment", "old", "--comment-file", "text"],
            "café/猫".encode() + b"\t\xff" + "\u202e".encode(),
            "café/猫".encode() + b"\\x09\\xFF\\xE2\\x80\\xAE",
        ),
        ("nul", ["-D", "--comment-file", "nul"], b"prefix\n", b"prefix\\x0A"),
        ("empty", ["--comment-file", "text", "--comment", ""], b"", b""),
        ("blank", ["--comment-file", "blank"], b"", b""),
        ("maximum", ["--comment", "M" * 4095], b"M" * 4095, b"M" * 4095),
        ("file-limit", ["--comment-file", "limit"], b"L" * 4094, b"L" * 4094),
        (
            "split-utf8",
            ["--comment", "S" * 4094 + "é"],
            b"S" * 4094 + b"\xc3",
            b"S" * 4094 + b"\\xC3",
        ),
    ]
    for tag, options, expected, display in cases:
        reference_frame = None
        for label, writer, reader in [
            ("c", reference, binary),
            ("rust", binary, reference),
        ]:
            archive = work / f"{tag}-{label}.zupt"
            succeed(writer, work, "c", "-t", 1, "--store", *options, archive, "entry")
            wire = archive.read_bytes()
            start = int.from_bytes(wire[44:52], "little")
            end = int.from_bytes(wire[-64:-56], "little")
            count = int.from_bytes(wire[-56:-48], "little")
            assert count == 1 + int("--solid" in options) + int(bool(expected))
            assert bool(start) == bool(expected)
            if expected:
                frame = wire[start:end]
                assert frame[:7] == bytes.fromhex("bb010500000000")
                size, p = read_varint(frame, 7)
                stored, p = read_varint(frame, p)
                assert size == stored == len(expected)
                assert frame[p + 8 :] == expected
                if reference_frame is not None:
                    assert frame == reference_frame
                reference_frame = frame
            info = succeed(reader, work, "info", archive).stdout
            assert (b"Comment:       present" in info) == bool(expected)
            assert b"  Comment: " not in succeed(reader, work, "list", archive).stdout
            succeed(reader, work, "test", archive)
            dest = work / f"out-{tag}-{label}"
            result = succeed(reader, work, "x", "-o", dest, archive)
            assert (dest / "entry").read_bytes() == member
            _, marker, shown = result.stderr.partition(b"\n  Comment: ")
            assert bool(marker) == bool(display) and shown == (
                display + b"\n" if display else b""
            )
            if tag == "file":
                damaged = work / f"bad-{label}.zupt"
                changed = bytearray(wire)
                changed[end - 1] ^= 1
                damaged.write_bytes(changed)
                assert run(reader, work, "test", damaged).returncode == 1
                failed_dest = work / f"bad-out-{label}"
                failed = run(reader, work, "x", "-o", failed_dest, damaged)
                assert failed.returncode == 1 and b"  Comment: " not in failed.stderr
                if reader == binary:
                    assert not failed_dest.exists()
    previous = work / "previous.zupt"
    previous.write_bytes(SENTINEL)
    before = set(work.iterdir())
    failed = run(binary, work, "c", "--comment-file", "missing", previous, "entry")
    assert failed.returncode == 1 and previous.read_bytes() == SENTINEL
    assert set(work.iterdir()) == before


def check_index_encoding(binary, reference, root):
    work = root / "index-encoding"
    work.mkdir()
    rng = random.Random(451)
    files = {"receipt-" + rng.randbytes(12).hex(): rng.randbytes(37)}
    for i in range(48):
        files[f"item-{i:03d}"] = bytes([i]) * 20
        files["long-" + "catalog-" * 24 + f"{i:03d}"] = bytes([i]) * 20
    timestamp = 1723456789123456789
    for name, data in files.items():
        (work / name).write_bytes(data)
        os.utime(work / name, ns=(timestamp, timestamp))
    for label, names, codec, rle in [
        ("tiny", [next(iter(files))], 0, None),
        ("short", [n for n in files if n.startswith("item")], 9, 1),
        ("long", [n for n in files if n.startswith("long")], 9, 0),
    ]:
        for level in (1, 4, 7, 9):
            expected = None
            for tag, writer, reader in [
                ("c", reference, binary),
                ("rust", binary, reference),
            ]:
                archive = work / f"{label}-{level}-{tag}.zupt"
                succeed(
                    writer, work, "c", "--store", "-t", 1, "-l", level, archive, *names
                )
                wire = archive.read_bytes()
                start = int.from_bytes(wire[-64:-56], "little")
                frame = wire[start:-64]
                assert frame[:7] == bytes([0xBB, 1, 2, codec, 0, 0, 0]), (
                    label,
                    level,
                    tag,
                )
                raw, p = read_varint(frame, 7)
                stored, p = read_varint(frame, p)
                assert p + 8 + stored == len(frame)
                if rle is not None:
                    assert stored < raw and frame[p + 8] == rle
                if expected is not None:
                    assert frame == expected, (
                        label,
                        level,
                        "index frame differs from C",
                    )
                expected = frame
                succeed(reader, work, "list", archive)
                succeed(reader, work, "test", archive)
                dest = work / f"x-{label}-{level}-{tag}"
                succeed(reader, work, "x", "-o", dest, archive)
                assert {p.name: p.read_bytes() for p in dest.iterdir()} == {
                    n: files[n] for n in names
                }


def check_lzhp_writes(binary, reference, root):
    work = root / "lzhp-writes"
    work.mkdir()
    rising = bytes(range(256)) * 256
    falling = bytes(reversed(range(256))) * 256
    files = {
        "mixed": b"K" * BLOCK_SIZE + rising + falling + b"END",
        "repeat": rising,
        "noise": random.Random(81).randbytes(BLOCK_SIZE),
        "cutoff": b"ab" * 128,
        "overhead": b"ab" * 128 + b"a",
        "empty": b"",
    }
    for name, content in files.items():
        (work / name).write_bytes(content)
    for label, options in [
        ("default", ["--lzhp"]),
        ("low", ["--lzhp", "-l", 1]),
        ("high", ["--level", 9, "--lzhp"]),
        ("dedup", ["-D", "--lzhp"]),
        ("solid", ["--lzhp", "--solid"]),
        ("store-last", ["--lzhp", "-s"]),
        ("lzhp-last", ["-f", "--lzhp"]),
    ]:
        reference_frames = None
        for tag, writer, reader in [
            ("c", reference, binary),
            ("rust", binary, reference),
        ]:
            archive = work / f"{label}-{tag}.zupt"
            succeed(
                writer, work, "c", "-t", 1, "-b", BLOCK_SIZE, *options, archive, *files
            )
            frames = data_frames(archive)
            if reference_frames is not None:
                assert frames == reference_frames, (
                    label,
                    "DATA payload differs from C",
                )
            reference_frames = frames
            if label == "solid":
                assert frames[0][:2] == (0, 10)
            elif label == "store-last":
                assert all(codec == 0 for _, codec, _, _ in frames)
            else:
                modes = [
                    (kind, codec, payload[0] if codec == 10 else None)
                    for kind, codec, _, payload in frames
                ]
                assert modes[:4] == [(0, 10, 0), (0, 10, 1), (0, 10, 1), (0, 0, None)]
                assert modes[4] == ((4, 0, None) if label == "dedup" else (0, 10, 1))
                assert modes[5:] == [(0, 0, None), (0, 10, 0), (0, 10, 0)]
            succeed(reader, work, "list", archive)
            succeed(reader, work, "test", archive)
            destination = work / f"out-{tag}-{label}"
            succeed(reader, work, "x", "-o", destination, archive)
            assert {p.name: p.read_bytes() for p in destination.iterdir()} == files


def check_fast_writes(binary, reference, root):
    work = root / "fast-writes"
    work.mkdir()
    rng = random.Random(218)
    noise = rng.randbytes(BLOCK_SIZE)
    # Long matches and literals, a maximum-distance match, and overlapping candidates.
    prefix = noise[:65535]
    choices = [rng.randbytes(rng.randrange(4, 90)) for _ in range(140)]
    phrases = b"".join(rng.choice(choices)[: rng.randrange(6, 90)] for _ in range(3400))
    files = {
        "noise": noise,
        "again": noise,
        "empty": b"",
        "long": b"a" * 133000,
        "window": prefix + prefix[:8000],
        "phrases": phrases,
        "short": b"abc",
    }
    for name, content in files.items():
        (work / name).write_bytes(content)
    levels = {}
    for label, options in [
        ("default", ["-f"]),
        ("low", ["--fast", "-l", "1"]),
        ("lazy", ["--level", "3", "-f"]),
        ("high", ["-f", "-l", "9"]),
        *((f"level-{n}", ["-f", "--level", str(n)]) for n in (2, 4, 5, 6, 7, 8)),
        ("dedup", ["-D", "--fast"]),
        ("solid", ["-S", "-f"]),
        ("store-last", ["-f", "--store"]),
        ("fast-last", ["-s", "-f"]),
    ]:
        reference_frames = None
        for tag, writer, reader in [
            ("c", reference, binary),
            ("rust", binary, reference),
        ]:
            archive = work / f"{label}-{tag}.zupt"
            succeed(writer, work, "c", "-t", 1, "-b", 131072, *options, archive, *files)
            frames = data_frames(archive)
            if reference_frames is None:
                reference_frames = frames
            else:
                assert frames == reference_frames, (
                    f"{label}: C and Rust frame payloads differ"
                )
            codecs = {codec for _, codec, _, _ in frames}
            assert codecs == ({0} if label in ("solid", "store-last") else {0, 8})
            assert any(kind == 4 for kind, _, _, _ in frames) == (label == "dedup")
            succeed(reader, work, "t", archive)
            destination = work / f"out-{label}-{tag}"
            succeed(reader, work, "x", "-o", destination, archive)
            assert {p.name: p.read_bytes() for p in destination.iterdir()} == files
        if label in ("low", "high"):
            levels[label] = reference_frames
    assert levels["low"] != levels["high"], (
        "fixture must exercise level-dependent matching"
    )

    # Level 1 selects 128 KiB automatically. Long data crosses that boundary.
    archive = work / "automatic.zupt"
    for writer in (binary, reference):
        succeed(writer, work, "c", "-f", "--level", 1, "-t", 1, archive, "long")
        assert [raw for _, _, raw, _ in data_frames(archive)] == [131072, 1928]
    succeed(binary, work, "c", "--fast", "--vv", archive, "long")
    assert {codec for _, codec, _, _ in data_frames(archive)} == {16}
    succeed(reference, work, "test", archive)
    before = archive.read_bytes()
    failed = run(binary, work, "c", "--fast", "--level", "bad", archive, "long")
    assert failed.returncode == 1 and archive.read_bytes() == before


def check_dedup_writes(binary, reference, root):
    work = root / "dedup-writes"
    work.mkdir()
    for tag, options, size in [
        ("default", ["--dedup"], 262144),
        ("store", ["-D", "-s", "-b", BLOCK_SIZE], BLOCK_SIZE),
    ]:
        repeat = b"abcD" * (size // 4)
        distinct = b"x" + repeat[1:]
        files = {
            "one": repeat + repeat + distinct,
            "empty": b"",
            "two": distinct + repeat,
            "little": b"end",
            "little2": b"end",
        }
        for name, content in files.items():
            (work / name).write_bytes(content)
        for label, writer in [("rust", binary), ("c", reference)]:
            archive = work / f"{label}-{tag}.zupt"
            succeed(writer, work, "c", "-t", 4, *options, archive, *files)
            wire = archive.read_bytes()
            assert int.from_bytes(wire[8:12], "little") == 128
            pos = 64
            starts = []
            for original in [None, 0, None, 2, 0, None, 5]:
                starts.append(pos)
                kind = 0 if original is None else 4
                assert wire[pos : pos + 3] == bytes([0xBB, 1, kind])
                raw, pos = read_varint(wire, pos + 7)
                stored, pos = read_varint(wire, pos)
                pos += 8
                assert raw == (size if len(starts) <= 5 else 3)
                if original is not None:
                    assert stored == 8
                    assert (
                        int.from_bytes(wire[pos : pos + 8], "little")
                        == starts[original]
                    )
                pos += stored
            assert pos == int.from_bytes(wire[-64:-56], "little")
            for reader_tag, reader in [("c", reference), ("rust", binary)]:
                succeed(reader, work, "test", archive)
                dest = work / f"{reader_tag}-{label}-{tag}"
                succeed(reader, work, "x", "-o", dest, archive)
                assert {p.name: p.read_bytes() for p in dest.iterdir()} == files
    for i, flags in enumerate([["-D", "-S"], ["--solid", "--dedup"]]):
        for tag, writer in [("rust", binary), ("c", reference)]:
            archive = work / f"combined-{tag}-{i}.zupt"
            succeed(writer, work, "c", *flags, archive, "one", "two")
            assert int.from_bytes(archive.read_bytes()[8:12], "little") == 2
            succeed(reference, work, "test", archive)
            succeed(binary, work, "test", archive)

    previous = work / "previous.zupt"
    previous.write_bytes(SENTINEL)
    before = set(work.iterdir())
    result = run(binary, work, "c", "-D", previous, "two", "absent")
    assert result.returncode == 1 and previous.read_bytes() == SENTINEL
    assert set(work.iterdir()) == before

    # Force an actual output I/O error after the first DATA and reference.
    def limit_archive_size():
        import resource

        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        limit = BLOCK_SIZE + 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    for options in (["-D"], ["-t", "3"]):
        failed = subprocess.run(
            [binary, "c", *options, "-s", "-b", str(BLOCK_SIZE), previous, "one"],
            cwd=work,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            preexec_fn=limit_archive_size,
            check=False,
        )
        assert failed.returncode == 1 and failed.stderr
        assert previous.read_bytes() == SENTINEL and set(work.iterdir()) == before


def check_solid_writes(binary, reference, root):
    work = root / "solid-writes"
    work.mkdir()
    solid_block = 512 * 1024
    files = {
        "leading-empty": b"",
        "one": b"a" * (solid_block - 7),
        "middle-empty": b"",
        "crosses-猫": bytes(range(256)) * 2049,
        "tail": b"last",
        "trailing-empty": b"",
        "last-seven": b"1234567",
    }
    for name, data in files.items():
        (work / name).write_bytes(data)
    for label, options, names in [
        ("compressed", ["--solid"], list(files)),
        ("stored", ["-S", "-s"], list(files)),
        ("exact", ["-S"], ["one", "last-seven", "trailing-empty"]),
        ("empty", ["--solid"], ["leading-empty", "trailing-empty"]),
    ]:
        size = sum(len(files[name]) for name in names)
        blocks = (size + solid_block - 1) // solid_block
        expected_codec = None
        for writer_tag, writer in [("c", reference), ("rust", binary)]:
            archive = work / f"{writer_tag}-{label}.zupt"
            succeed(
                writer, work, "c", *options, "-t", 1, "-b", BLOCK_SIZE, archive, *names
            )
            wire = archive.read_bytes()
            assert int.from_bytes(wire[8:12], "little") == 2
            assert int.from_bytes(wire[-56:-48], "little") == blocks + 1
            if blocks:
                if writer_tag == "c":
                    expected_codec = int.from_bytes(wire[67:69], "little")
                    assert expected_codec in ((0,) if label == "stored" else (10, 16))
                assert expected_codec is not None
                assert wire[64:71] == bytes([0xBB, 1, 0, expected_codec, 0, 0, 0])
            for tag, reader in [("c", reference), ("rust", binary)]:
                succeed(reader, work, "test", archive)
                destination = work / f"{writer_tag}-{tag}-{label}"
                succeed(reader, work, "extract", "-o", destination, archive)
                actual = {p.name: p.read_bytes() for p in destination.iterdir()}
                assert actual == {name: files[name] for name in names}
    # Reject a sparse input beyond the readers' solid limit before streaming it.
    with (work / "large").open("wb") as sparse:
        sparse.truncate(4 * 1024**3 + 1)
    previous = work / "keep.zupt"
    previous.write_bytes(SENTINEL)
    before = {p.name for p in work.iterdir()}
    result = run(binary, work, "c", "--solid", previous, "one", "large")
    assert result.returncode == 1 and b"solid stream exceeds" in result.stderr
    assert previous.read_bytes() == SENTINEL
    assert {p.name for p in work.iterdir()} == before


def check_writes(binary, reference, root):
    files = {
        "vazio": b"",
        "curto": b"\x00\xffabc\r\n",
        "dados/ação/猫.bin": bytes(range(256)) * 513 + b"END",
        "dados/dois blocos": b"Z" * (BLOCK_SIZE + 41),
    }
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    # Exercise fresh creation and replacement separately for both spellings.
    for command, option in (("compress", "--store"), ("c", "-s")):
        for overwrite in (False, True):
            tag = f"{command}-{'overwrite' if overwrite else 'new'}"
            archive = root / f"{tag}.zupt"
            if overwrite:
                archive.write_bytes(SENTINEL)
            succeed(
                binary,
                root,
                command,
                option,
                "-b",
                BLOCK_SIZE,
                "-t",
                1,
                archive.name,
                *files,
            )
            check_archive(reference, root, archive, files, tag)
            for name, data in files.items():
                if (root / name).read_bytes() != data:
                    raise AssertionError(f"{tag}: input changed: {name}")
            print(f"{tag}: C list/test/extract matched all names and bytes", flush=True)
    # An empty member must also work without any DATA frames at all.
    succeed(
        binary,
        root,
        "compress",
        "--store",
        "-b",
        BLOCK_SIZE,
        "-t",
        1,
        "empty.zupt",
        "vazio",
    )
    check_archive(reference, root, "empty.zupt", {"vazio": b""}, "empty")
    # A symlink in a parent component is accepted; retain the supplied label.
    (root / "link").symlink_to("dados", target_is_directory=True)
    succeed(
        binary,
        root,
        "c",
        "-s",
        "-b",
        BLOCK_SIZE,
        "-t",
        1,
        "parent-link.zupt",
        "link/ação/猫.bin",
    )
    check_archive(
        reference,
        root,
        "parent-link.zupt",
        {"link/ação/猫.bin": files["dados/ação/猫.bin"]},
        "parent-link",
    )


def recursive_fixture(source):
    files = {
        "tree/.hidden": b"hidden\x00\xff",
        "tree/.private/segredo": b"hidden directory member",
        "tree/nested/ação.bin": bytes(range(256)) * 257 + b"END",
        "tree/nested/vazio": b"",
        "tree/nested/snapshot.zupt": b"keep this other file with the destination basename",
        "explicit.bin": b"explicit file outside the directory\x00",
    }
    for name, data in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (source / "tree/empty/deeper").mkdir(parents=True)
    (source / "empty-only/deeper").mkdir(parents=True)
    return files


def check_recursive_writes(binary, reference, root):
    """Compare recursive Rust writes with a C-written fixture, using C to read both."""
    for label, inputs in (
        ("directory", ["tree"]),
        ("mixed", ["explicit.bin", "tree"]),
        ("dot", ["."]),
    ):
        work = root / f"recursive-{label}"
        source = work / "inputs"
        files = recursive_fixture(source)
        expected = {
            name: data
            for name, data in files.items()
            if label != "directory" or name.startswith("tree/")
        }
        # Outputs and restorations stay outside the input tree, especially for '.'.
        native = work / "reference.zupt"
        succeed(
            reference,
            source,
            "compress",
            "--store",
            "-b",
            BLOCK_SIZE,
            "-t",
            1,
            native,
            *inputs,
        )
        c_tree = check_archive(reference, work, native, expected, "reference")
        for command, option in (("compress", "--store"), ("c", "-s")):
            archive = work / f"{command}.zupt"
            succeed(
                binary,
                source,
                command,
                option,
                "-b",
                BLOCK_SIZE,
                "-t",
                1,
                archive,
                *inputs,
            )
            rust_tree = check_archive(reference, work, archive, expected, command)
            if rust_tree != c_tree:
                raise AssertionError(
                    f"{label}/{command}: Rust and C restored trees differ"
                )
        for name, data in files.items():
            if (source / name).read_bytes() != data:
                raise AssertionError(f"{label}: recursive input changed: {name}")
        print(f"recursive {label}: both Rust spellings match C tree/bytes", flush=True)


def check_recursive_reruns(binary, reference, root):
    for command, option in (("compress", "--store"), ("c", "-s")):
        work = root / f"recursive-rerun-{command}"
        source = work / "inputs"
        files = recursive_fixture(source)
        expected = {
            name: data for name, data in files.items() if name.startswith("tree/")
        }
        native = work / "reference.zupt"
        succeed(reference, source, "c", "-s", "-b", BLOCK_SIZE, "-t", 1, native, "tree")
        c_tree = check_archive(reference, work, native, expected, "reference")
        archive = source / "tree/snapshot.zupt"
        for iteration in range(2):
            succeed(
                binary,
                source,
                command,
                option,
                "-b",
                BLOCK_SIZE,
                "-t",
                1,
                "./tree/snapshot.zupt",
                "./tree",
            )
            restored = check_archive(reference, work, archive, expected, str(iteration))
            if restored != c_tree:
                raise AssertionError(f"{command}: rerun included its destination")
        print(f"recursive {command}: in-tree destination excluded on rerun", flush=True)


def check_recursive_errors(binary, root):
    for command, option in (("compress", "--store"), ("c", "-s")):
        for kind in (
            "empty-only",
            "file-link",
            "directory-link",
            "fifo",
            "explicit-output",
            "hardlink-inside",
            "hardlink-explicit",
            "overlap",
        ):
            work = root / f"recursive-error-{command}-{kind}"
            work.mkdir()
            (work / "good").write_bytes(SENTINEL)
            (work / "tree/nested").mkdir(parents=True)
            member = work / "tree/nested/member"
            member.write_bytes(SENTINEL)
            output = work / "output.zupt"
            inputs = ["tree"]
            if kind == "empty-only":
                (work / "empty/deeper").mkdir(parents=True)
                inputs = ["empty"]
            elif kind == "file-link":
                (work / "tree/nested/link").symlink_to("../../good")
            elif kind == "directory-link":
                # A recursive walker must reject the link, rather than follow a cycle.
                (work / "tree/nested/link").symlink_to("..", target_is_directory=True)
            elif kind == "fifo":
                os.mkfifo(work / "tree/nested/fifo")
            elif kind in {"explicit-output", "hardlink-inside", "hardlink-explicit"}:
                output = work / "tree/output.zupt"
                if kind == "explicit-output":
                    inputs.append("./tree/output.zupt")
            elif kind == "overlap":
                inputs.append("tree/nested/member")
            output.write_bytes(SENTINEL)
            alias = None
            if kind == "hardlink-inside":
                alias = work / "tree/nested/alias.zupt"
            elif kind == "hardlink-explicit":
                alias = work / "alias.zupt"
                inputs.append(alias.name)
            if alias is not None:
                os.link(output, alias)
            identity = output.stat()
            reject(
                binary,
                work,
                output,
                command,
                option,
                "-b",
                BLOCK_SIZE,
                "-t",
                1,
                output.relative_to(work),
                *inputs,
            )
            if output.stat().st_ino != identity.st_ino:
                raise AssertionError(f"{kind}: rejected recursive output was replaced")
            if member.read_bytes() != SENTINEL:
                raise AssertionError(f"{kind}: recursive input changed")
            if alias is not None and alias.read_bytes() != SENTINEL:
                raise AssertionError(f"{kind}: output hardlink alias changed")
    print(
        "recursive errors: empty trees, links, FIFO and aliases preserved output",
        flush=True,
    )


def check_errors(binary, root):
    """Every rejected command must leave existing output and input bytes intact."""
    good = root / "good"
    good.write_bytes(SENTINEL)
    (root / "GOOD").write_bytes(b"portable name collision")
    (root / "dir").mkdir()
    unsafe_names = ("bad:name", "bad\\name", "bad\nname", "NUL", "trailing.")
    for name in unsafe_names:
        (root / name).write_bytes(SENTINEL)
    (root / "input-link").symlink_to("good")
    (root / "dir/member").write_bytes(SENTINEL)
    os.mkfifo(root / "fifo")

    cases = [
        ("missing", [], ["absent"]),
        ("late-missing", [], ["good", "absent"]),
        ("duplicate", [], ["good", "good"]),
        ("portable-duplicate", [], ["good", "GOOD"]),
        ("parent-traversal", [], ["dir/../good"]),
        ("input-symlink", [], ["good", "input-link"]),
        ("fifo", [], ["fifo"]),
        ("late-fifo", [], ["good", "fifo"]),
        ("socket", [], ["socket"]),
        ("unknown-option", ["--not-a-zupt-option"], ["good"]),
        ("unknown-after-output", [], ["good", "--not-a-zupt-option"]),
        ("misplaced-password", [], ["good", "-p", "fixture-only-password"]),
        ("password-after-output", [], ["-p", "fixture-only-password", "good"]),
        ("invalid-block", ["-b", "nonsense"], ["good"]),
        ("invalid-threads", ["-t", "nonsense"], ["good"]),
        ("missing-input", [], []),
    ]
    cases.extend(
        (f"unsafe-{i}", [], ["good", name]) for i, name in enumerate(unsafe_names)
    )
    # Keep the socket live so it remains a real nonregular input during the test.
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(root / "socket"))
        for command, option in (("compress", "--store"), ("c", "-s")):
            for label, options, inputs in cases:
                output = root / f"{command}-{label}.zupt"
                output.write_bytes(SENTINEL)
                reject(
                    binary,
                    root,
                    output,
                    command,
                    option,
                    *options,
                    output.name,
                    *inputs,
                )

            for kind in ("self", "hardlink", "symlink"):
                output = root / f"{command}-{kind}.zupt"
                if kind == "self":
                    output.write_bytes(SENTINEL)
                    source = output.name
                elif kind == "hardlink":
                    os.link(good, output)
                    source = "good"
                else:
                    output.symlink_to("good")
                    source = "good"
                identity = output.lstat()
                reject(binary, root, output, command, option, output.name, source)
                if output.lstat().st_ino != identity.st_ino:
                    raise AssertionError(f"{kind}: rejected output was replaced")
                if kind == "symlink" and os.readlink(output) != "good":
                    raise AssertionError("rejected output symlink changed")

    if good.read_bytes() != SENTINEL:
        raise AssertionError("input or alias target changed")
    print("errors: rejected inputs/options preserved sentinel outputs", flush=True)


def reject(binary, root, output, *argv):
    result = run(binary, root, *argv)
    if result.returncode != 1 or not result.stderr:
        raise AssertionError(
            f"expected diagnostic and exit 1: {result.args!r}, "
            f"exit={result.returncode}, stderr={result.stderr!r}"
        )
    if output.read_bytes() != SENTINEL:
        raise AssertionError(f"rejected command changed sentinel output: {argv!r}")
    if (root / "good").read_bytes() != SENTINEL:
        raise AssertionError(f"rejected command changed input: {argv!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    # The caller chooses fixture storage with TMPDIR.
    with tempfile.TemporaryDirectory(prefix="zupt-write-") as temp:
        root = Path(temp)
        check_thread_writes(args.binary, args.reference, root)
        check_comment_writes(args.binary, args.reference, root)
        check_index_encoding(args.binary, args.reference, root)
        check_lzhp_writes(args.binary, args.reference, root)
        check_fast_writes(args.binary, args.reference, root)
        check_dedup_writes(args.binary, args.reference, root)
        check_solid_writes(args.binary, args.reference, root)
        check_vv_levels(args.binary, args.reference, root)
        check_default_compression(args.binary, args.reference, root)
        check_writes(args.binary, args.reference, root)
        check_errors(args.binary, root)
        check_recursive_writes(args.binary, args.reference, root)
        check_recursive_reruns(args.binary, args.reference, root)
        check_recursive_errors(args.binary, root)
    print("Rust compressed and STORE writers passed C differential integration checks")


if __name__ == "__main__":
    main()
