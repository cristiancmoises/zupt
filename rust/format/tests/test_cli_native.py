# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the Rust info, list and test commands with the C CLI."""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

from store_native import read_varint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--reference", default="zupt")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="zupt-cli-") as temp:
        root = Path(temp)
        names = ["first", "bad", "empty", "last"]
        marker = b"distinct payload for a checksum test"
        for name, data in zip(names, [b"first file", marker, b"", b"last file"]):
            (root / name).write_bytes(data)
        out = root / "test"
        out.mkdir()

        def create(name, members, *options):
            path = root / (name + ".zupt")
            subprocess.run(
                [
                    args.reference,
                    "compress",
                    "-t",
                    "1",
                    "-b",
                    "65536",
                    *options,
                    path,
                    *members,
                ],
                cwd=root,
                capture_output=True,
                check=True,
                timeout=20,
            )
            return path

        def compare(status, *argv, counts=None, sdk_v2_529=False):
            results = [
                subprocess.run(
                    [exe, *argv], cwd=out, capture_output=True, timeout=20, check=False
                )
                for exe in (args.reference, args.binary)
            ]
            for proc in results:
                if proc.returncode != status:
                    raise AssertionError((proc.args, proc.returncode, proc.stderr))
                if counts:
                    passed, failed = counts
                    line = f"  Test: {passed} passed, {failed} failed ({passed + failed} files)"
                    if line.encode() not in proc.stdout.splitlines():
                        raise AssertionError((proc.args, proc.stdout, proc.stderr))
            if argv[0] in {"list", "l", "info", "i"}:
                reference, candidate = results
                expected = reference.stdout
                if sdk_v2_529:
                    old = b"  Post-quantum:  YES (ML-KEM-768 + X25519, SDK v2 + HPKE)\n"
                    new = (
                        b"  Post-quantum:  YES (libvuptsdk SDK-v2 recipient envelope)\n"
                    )
                    assert expected.count(old) == 1
                    expected = expected.replace(old, new)
                if candidate.stdout != expected:
                    raise AssertionError((argv, expected, candidate.stdout))
                if (
                    status == 0 or argv[0] in {"info", "i"}
                ) and candidate.stderr != reference.stderr:
                    raise AssertionError((argv, reference.stderr, candidate.stderr))
                return
            rows = [
                re.findall(rb"^  (OK|FAIL): ([^\r\n (]+)", r.stderr, re.MULTILINE)
                for r in results
            ]
            if rows[0] != rows[1]:
                raise AssertionError((argv, rows))

        arc = create("flat", names, "--store", "--comment", "test note")
        compare(0, "info", arc)
        compare(0, "i", arc, "extra")
        compare(1, "info")
        compare(1, "i", "missing.zupt")
        compare(0, "test", arc, counts=(4, 0))
        compare(0, "t", "-v", arc, counts=(4, 0))
        compare(0, "list", arc)
        compare(0, "l", arc, "--verbose")
        unicode_name = "café-" + "猫" * 17
        (root / unicode_name).write_bytes(bytes(1024))
        (root / "ação").write_bytes(b"x")
        unicode_arc = create(
            "índice", ["empty", unicode_name, "ação", "last"], "--store"
        )
        compare(0, "list", unicode_arc)
        compare(0, "info", unicode_arc)
        wire = arc.read_bytes()
        assert wire.count(marker) == 1
        damaged = root / "bad.zupt"
        changed = bytearray(wire)
        changed[wire.index(marker)] ^= 1
        damaged.write_bytes(changed)
        compare(0, "list", damaged)  # Listing only needs the intact index.
        compare(1, "test", damaged, "--verbose", counts=(3, 1))
        compare(1, "test", damaged, counts=(3, 1))

        (root / "big").write_bytes(bytes(range(256)) * 513)
        for opts in ([], ["--comment", "solid note"]):
            solid = create(
                "solid" + str(len(opts)), ["first", "big", "empty"], "--solid", *opts
            )
            compare(0, "info", solid)
            compare(0, "list", solid)
            compare(0, "t", "-v", solid, counts=(3, 0))

        duplicate = bytes(range(256)) * 256
        for name in ("a", "b"):
            (root / name).write_bytes(duplicate)
        dedup = create("dedup", ["a", "b"], "--dedup", "--store")
        compare(0, "test", "-v", dedup, counts=(2, 0))
        compare(0, "info", dedup)
        compare(0, "l", dedup)
        wire_ref = dedup.read_bytes()
        data_start = 64
        _, pos = read_varint(wire_ref, data_start + 7)
        stored, pos = read_varint(wire_ref, pos)
        payload = pos + 8
        ref_start = payload + stored
        assert wire_ref[data_start : data_start + 3] == bytes([0xBB, 1, 0])
        assert wire_ref[ref_start : ref_start + 3] == bytes([0xBB, 1, 4])
        _, pos = read_varint(wire_ref, ref_start + 7)
        stored, pos = read_varint(wire_ref, pos)
        addr = pos + 8
        assert (
            stored == 8
            and int.from_bytes(wire_ref[addr : addr + 8], "little") == data_start
        )
        changed = bytearray(wire_ref)
        changed[payload] ^= 1
        damaged.write_bytes(changed)
        compare(1, "test", damaged, counts=(0, 2))
        changed = bytearray(wire_ref)
        changed[addr : addr + 8] = ref_start.to_bytes(8, "little")
        damaged.write_bytes(changed)
        compare(1, "test", damaged, counts=(1, 1))

        disk = root / "disk.zupt"
        subprocess.run(
            [args.reference, "disk", "backup", disk, "big"],
            cwd=root,
            capture_output=True,
            check=True,
            timeout=20,
        )
        compare(0, "list", disk)
        compare(0, "info", disk)
        (root / "fixture-pass").write_text("disposable fixture")
        encrypted = create("encrypted", ["first"], "--pass-file", "fixture-pass")
        compare(0, "info", encrypted)
        # Exercise each displayed envelope label using only synthetic metadata.
        # These cases describe a header, without creating or authenticating keys.
        envelope = bytearray(encrypted.read_bytes())
        envelope[8] |= 8
        off = int.from_bytes(envelope[36:44], "little")
        _, pos = read_varint(envelope, off + 7)
        _, pos = read_varint(envelope, pos)
        version = subprocess.run(
            [args.reference, "--version"],
            cwd=out,
            capture_output=True,
            check=True,
            timeout=20,
        ).stdout.split()
        for kind in (2, 3, 5, 6, 255):
            envelope[pos + 8] = kind
            damaged.write_bytes(envelope)
            compare(
                0,
                "info",
                damaged,
                sdk_v2_529=(kind == 3 and version[:2] == [b"zupt", b"5.2.9"]),
            )
        envelope[36:44] = bytes([255]) * 8
        damaged.write_bytes(envelope)
        compare(0, "i", damaged)
        # info inspects recognizable headers even when verification is impossible.
        for data, status in [
            (wire[:63], 1),
            (b"NOPE" + wire[4:64], 1),
            (wire[:64], 0),
            (wire[:-1], 0),
            (wire[:-32], 0),
            (wire[:-1] + bytes([wire[-1] ^ 1]), 0),
        ]:
            damaged.write_bytes(data)
            compare(status, "info", damaged)
        # The info command in C accepts unknown versions and footer revisions.
        changed = bytearray(wire)
        changed[4:8] = bytes([0, 1, 12, 34])
        changed[-36] ^= 1
        changed[12:20] = bytes(8)
        damaged.write_bytes(changed)
        compare(0, "info", damaged)

        index_start = int.from_bytes(wire[-64:-56], "little")
        _, pos = read_varint(wire, index_start + 7)
        _, checksum = read_varint(wire, pos)
        changed = bytearray(wire)
        changed[checksum] ^= 1
        damaged.write_bytes(changed)
        compare(1, "list", damaged)

        damaged.write_bytes(wire[:-32])
        compare(1, "list", damaged)
        compare(0, "l", "--allow-legacy-no-ait", damaged)
        compare(1, "test", damaged)
        compare(0, "test", "--allow-legacy-no-ait", damaged, counts=(4, 0))
        damaged.write_bytes(wire[:-1] + bytes([wire[-1] ^ 1]))
        compare(1, "test", "--allow-legacy-no-ait", damaged)
        compare(1, "list", "--allow-legacy-no-ait", damaged)
        for argv in [[], ["absent.zupt"], [arc, arc], ["--unknown", arc]]:
            compare(1, "test", *argv)
            compare(1, "list", *argv)
        assert not any(out.iterdir()), "test command wrote files"

    print("Rust CLI matched C for info, list and test")


if __name__ == "__main__":
    main()
