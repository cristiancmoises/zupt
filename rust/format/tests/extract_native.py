# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare Rust extraction with a selected trusted C CLI (one version per run)."""

import argparse
import os
import shutil
import signal
import stat
import subprocess
import tempfile
from pathlib import Path

from store_native import read_varint
from write_native import BLOCK_SIZE, SENTINEL, executable, run, succeed

LATE_MARKER = b"unique final STORE payload for extraction corruption\x00\xff"


def tree_snapshot(root, *, identity=False):
    """Record every object, without following links; optionally retain inode identity."""
    result = {}
    for path in [root, *root.rglob("*")]:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            value = ("link", str(path.readlink()))
        elif stat.S_ISDIR(metadata.st_mode):
            value = ("directory", b"")
        elif stat.S_ISREG(metadata.st_mode):
            value = ("file", path.read_bytes())
        else:
            value = ("nonregular", b"")
        if identity:
            value += (metadata.st_dev, metadata.st_ino, metadata.st_mode)
        result[path.relative_to(root).as_posix()] = value
    return result


def expected_tree(files):
    result = {".": ("directory", b"")}
    for name, data in files.items():
        result[name] = ("file", data)
        for parent in Path(name).parents:
            result[parent.as_posix()] = ("directory", b"")
    return result


def variants(archive, destination):
    for command in ("extract", "x"):
        for option in ("-o", "--output"):
            for before in (True, False):
                args = (
                    [option, destination, archive]
                    if before
                    else [archive, option, destination]
                )
                tag = f"{command}-{'short' if option == '-o' else 'long'}-{'before' if before else 'after'}"
                for threads in (1, 3):
                    yield f"{tag}-t{threads}", [command, "-t", str(threads), *args]


def reject(binary, work, *argv):
    before = tree_snapshot(work, identity=True)
    result = run(binary, work, *argv)
    if tree_snapshot(work, identity=True) != before:
        raise AssertionError(
            f"failed extraction changed existing objects, published output or left staging: {argv!r}"
        )
    if result.returncode != 1 or not result.stderr:
        raise AssertionError(
            f"expected diagnostic and exit 1: {result.args!r}; "
            f"exit={result.returncode}, stderr={result.stderr!r}"
        )


def check_reference_rejection(result, work, before):
    """Old C readers may return exit 1 without printing a diagnostic.

    Keep this separate from Rust's diagnostic requirement. Signals, loader
    failures, success, plaintext output and filesystem changes are never a pass.
    """
    if tree_snapshot(work, identity=True) != before:
        raise AssertionError("reference rejection changed files or left staging")
    if result.returncode != 1 or result.stdout:
        raise AssertionError(
            f"expected reference exit 1 without stdout; exit={result.returncode}, "
            f"stdout_bytes={len(result.stdout)}"
        )


def reject_reference(binary, work, *argv):
    before = tree_snapshot(work, identity=True)
    result = run(binary, work, *argv)
    check_reference_rejection(result, work, before)


def make_archives(binary, reference, root):
    fixtures = root / "fixtures"
    fixtures.mkdir()
    files = {
        "first.bin": b"first member must never be published on later failure\x00",
        "empty": b"",
        "dados/ação/猫.bin": bytes(range(256)) * 513 + LATE_MARKER,
    }
    for name, data in files.items():
        path = fixtures / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    archives = []
    for writer, executable_path in (("c", reference), ("rust", binary)):
        for label, members in (("mixed", files), ("empty", {"empty": b""})):
            archive = fixtures / f"{writer}-{label}.zupt"
            succeed(
                executable_path,
                fixtures,
                "compress",
                "--store",
                "-b",
                BLOCK_SIZE,
                "-t",
                1,
                archive,
                *members,
            )
            succeed(reference, fixtures, "test", archive)
            restored = root / f"reference-{writer}-{label}"
            succeed(reference, root, "extract", "-o", restored, archive)
            oracle = tree_snapshot(restored)
            if oracle != expected_tree(members):
                raise AssertionError(
                    f"{writer}-{label}: C restored unexpected names/bytes"
                )
            archives.append((f"{writer}-{label}", archive, oracle))
    return fixtures, archives


def check_compressed_archive(reference, root, archives):
    # Checked-in C fixture: a flat member with LZH, RLE/LZH and STORE DATA.
    compressed = Path(__file__).resolve().parent / "fixtures/mixed.zupt"
    wire = compressed.read_bytes()
    raw, position = read_varint(wire, 71)
    stored, _ = read_varint(wire, position)
    if wire[64:71] != bytes.fromhex("bb010009000000") or not 0 < stored < raw:
        raise AssertionError(
            "mixed.zupt must contain a genuinely compressed LZH DATA frame"
        )
    expected = (b"abacaba" * (BLOCK_SIZE // 7 + 1))[:BLOCK_SIZE]
    expected += bytes(73 if i % 43 == 0 else 0 for i in range(BLOCK_SIZE)) + b"END"
    succeed(reference, root, "test", compressed)
    restored = root / "reference-c-compressed"
    succeed(reference, root, "extract", "-o", restored, compressed)
    oracle = tree_snapshot(restored)
    if oracle != expected_tree({"mixed.bin": expected}):
        raise AssertionError("compressed fixture: C restored unexpected names/bytes")
    archives.append(("c-lzh", compressed, oracle))


def add_c_archives(reference, root, fixtures, archives):
    block = bytes(range(256)) * 256
    files = {
        "empty-before": b"",
        "first-data": block + b"tail",
        "empty-middle": b"",
        "second-data": block + b"more data",
        "empty-after": b"",
    }
    for name, data in files.items():
        (fixtures / name).write_bytes(data)
    for mode, options in (
        ("default", []),
        ("dedup", ["--dedup", "--store"]),
        ("solid", ["--solid"]),
    ):
        archive = fixtures / f"{mode}.zupt"
        succeed(
            reference,
            fixtures,
            "c",
            "-t",
            1,
            "-b",
            BLOCK_SIZE,
            "--comment",
            "fixture",
            *options,
            archive,
            *files,
        )
        succeed(reference, fixtures, "test", archive)
        restored = root / f"reference-{mode}"
        succeed(reference, root, "x", "-o", restored, archive)
        oracle = tree_snapshot(restored)
        assert oracle == expected_tree(files)
        archives.append((mode, archive, oracle))


def check_damaged_data(binary, reference, root, archives):
    for label, archive, _ in archives:
        if label not in ("solid", "dedup", "default", "c-lzh"):
            continue
        wire = bytearray(archive.read_bytes())
        # Flip the checksum on the final DATA or reference block. The index
        # stays readable, so the staged restore must handle a payload error.
        pos = 64
        checksum = None
        has_reference = False
        while wire[pos : pos + 3] in (b"\xbb\x01\x00", b"\xbb\x01\x04"):
            has_reference |= wire[pos + 2] == 4
            _, length_pos = read_varint(wire, pos + 7)
            stored, checksum = read_varint(wire, length_pos)
            pos = checksum + 8 + stored
        assert has_reference == (label == "dedup")
        assert bool(wire[8] & 2) == (label == "solid")
        assert checksum is not None
        wire[checksum] ^= 1
        damaged = root / f"damaged-{label}.zupt"
        damaged.write_bytes(wire)
        assert run(reference, root, "test", damaged).returncode == 1
        work = root / f"reject-{label}"
        work.mkdir()
        (work / "unrelated").write_bytes(SENTINEL)
        reject(binary, work, "extract", "-o", "new/out", damaged)


def check_round_trips(binary, root, archives):
    for label, archive, oracle in archives:
        for path_tag, output in (
            ("flat", "restaurado-猫"),
            ("nested", "new-parent/deeper/restaurado-猫"),
        ):
            expected_work = expected_tree(
                {
                    f"{output}/{name}": value[1]
                    for name, value in oracle.items()
                    if value[0] == "file"
                }
            )
            for tag, argv in variants(archive, output):
                work = root / f"success-{label}-{path_tag}-{tag}"
                work.mkdir()
                succeed(binary, work, *argv)
                destination = work / output
                if destination.is_symlink() or not destination.is_dir():
                    raise AssertionError(
                        f"{label}/{tag}: no regular destination directory"
                    )
                if tree_snapshot(destination) != oracle:
                    raise AssertionError(
                        f"{label}/{tag}: Rust and C restored names/bytes differ"
                    )
                if tree_snapshot(work) != expected_work:
                    raise AssertionError(
                        f"{label}/{tag}: extraction left staging or extra output"
                    )
        print(
            f"{label}: extract/x and both output-option positions match C", flush=True
        )


def check_late_corruption(binary, reference, root, archives):
    for label, archive, _ in archives:
        if not label.endswith("mixed"):
            continue
        wire = bytearray(archive.read_bytes())
        if wire.count(LATE_MARKER) != 1:
            raise AssertionError(f"{label}: expected one final STORE payload marker")
        wire[wire.index(LATE_MARKER) + len(LATE_MARKER) - 1] ^= 1
        damaged = archive.with_name(f"damaged-{label}.zupt")
        damaged.write_bytes(wire)
        # The index remains readable; failure is in DATA after earlier valid members/blocks.
        succeed(reference, root, "list", damaged)
        result = run(reference, root, "test", damaged)
        if result.returncode != 1:
            raise AssertionError(f"{label}: C did not reject the damaged payload")
        for path_tag, output in (
            ("flat", "new-output"),
            ("nested", "new-parent/deeper/new-output"),
            ("existing", "."),
        ):
            for tag, argv in variants(damaged, output):
                work = root / f"corrupt-{label}-{path_tag}-{tag}"
                work.mkdir()
                (work / "unrelated").write_bytes(SENTINEL)
                reject(binary, work, *argv)
        print(
            f"{label}: late corruption publishes nothing and leaves no staging",
            flush=True,
        )


def check_merge(binary, reference, root, archive, expected):
    for label, cli in (("c", reference), ("rust", binary)):
        for option in ([], ["-o", "."], ["-o", "existing"]):
            work = (
                root / f"merge-{label}-{len(option)}-{option[-1] if option else 'cwd'}"
            )
            work.mkdir()
            destination = work / "existing" if "existing" in option else work
            destination.mkdir(exist_ok=True)
            (destination / "dados/ação").mkdir(parents=True)
            keep = destination / "dados/ação/keep.bin"
            keep.write_bytes(SENTINEL)
            operand = archive
            if not option:
                operand = work / "input.zupt"
                shutil.copyfile(archive, operand)
            before = tree_snapshot(destination, identity=True)
            succeed(cli, work, "x", operand, *option)
            after = tree_snapshot(destination, identity=True)
            assert all(after[path] == entry for path, entry in before.items())
            restored = tree_snapshot(destination)
            assert all(restored[path] == entry for path, entry in expected.items())
            assert set(restored) == set(before) | set(expected)


def check_existing_destinations(binary, root, archive):
    for kind in (
        "directory",
        "file",
        "symlink",
        "dangling-symlink",
        "member-symlink",
        "member-hardlink",
        "member-parent-link",
        "destination-parent-link",
    ):
        for tag, argv in variants(archive, "existing"):
            work = root / f"existing-{kind}-{tag}"
            work.mkdir()
            destination = work / "existing"
            if kind == "directory":
                destination.mkdir()
                (destination / "first.bin").write_bytes(SENTINEL)
                (destination / "keep").write_bytes(SENTINEL)
            elif kind.startswith("member-"):
                destination.mkdir()
                if kind == "member-parent-link":
                    (work / "target").mkdir()
                    (destination / "dados").symlink_to(work / "target")
                else:
                    target = work / "original"
                    target.write_bytes(SENTINEL)
                    member = destination / "dados/ação/猫.bin"
                    member.parent.mkdir(parents=True)
                    if kind == "member-symlink":
                        member.symlink_to(target)
                    else:
                        os.link(target, member)
            elif kind == "destination-parent-link":
                (work / "target").mkdir()
                destination.symlink_to(work / "target")
                argv = [("existing/new" if arg == "existing" else arg) for arg in argv]
                succeed(binary, work, *argv)
                assert destination.is_symlink()
                assert (work / "target/new/first.bin").is_file()
                continue
            elif kind == "file":
                destination.write_bytes(SENTINEL)
            elif kind == "symlink":
                target = work / "target"
                target.mkdir()
                (target / "first.bin").write_bytes(SENTINEL)
                destination.symlink_to("target", target_is_directory=True)
            else:
                destination.symlink_to("missing-target", target_is_directory=True)
            reject(binary, work, *argv)
    print("existing directories/files/symlinks and their targets preserved", flush=True)


def check_encrypted_and_disk(binary, reference, root, fixtures):
    (fixtures / "fixture-pass").write_bytes(b"disposable extraction fixture password\n")
    for label, options in (
        ("encrypted", ["--store", "--pass-file", "fixture-pass"]),
        ("disk", None),
    ):
        archive = fixtures / f"{label}.zupt"
        if options is None:
            succeed(reference, fixtures, "disk", "backup", archive, "first.bin")
        else:
            succeed(
                reference,
                fixtures,
                "compress",
                "-t",
                1,
                "-b",
                BLOCK_SIZE,
                *options,
                archive,
                "first.bin",
                "empty",
            )
        # Check independent C archives without hostile path entries.
        succeed(reference, fixtures, "info", archive)
        for tag, argv in variants(archive, "new-output"):
            work = root / f"{label}-{tag}"
            work.mkdir()
            (work / "unrelated").write_bytes(SENTINEL)
            if label == "disk":
                succeed(binary, work, *argv)
                expected = expected_tree(
                    {"first.bin": (fixtures / "first.bin").read_bytes()}
                )
                assert tree_snapshot(work / "new-output") == expected
                assert (work / "unrelated").read_bytes() == SENTINEL
                assert {path.name for path in work.iterdir()} == {
                    "unrelated",
                    "new-output",
                }
            else:
                # Supplying no credentials must still reject encrypted archives.
                reject(binary, work, *argv)
    print(
        "disk extraction verified; missing credentials rejected without publication",
        flush=True,
    )


def check_thread_failures(binary, reference, root, archive):
    work = root / "thread-failures"
    work.mkdir()
    destination = work / "output"
    before = tree_snapshot(work, identity=True)

    def fail_write():
        import resource

        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1))

    result = subprocess.run(
        [binary, "x", "-t", "3", "-o", destination, archive],
        capture_output=True,
        timeout=20,
        check=False,
        preexec_fn=fail_write,
    )
    assert result.returncode == 1 and result.stderr
    assert tree_snapshot(work, identity=True) == before
    for count in ("nonsense", "-1"):
        reject(binary, work, "x", "--threads", count, "-o", destination, archive)

    if os.geteuid() != 0:

        def fail_workers():
            import resource

            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))

        subprocess.run(
            [binary, "x", "-t", "3", "-o", destination, archive],
            capture_output=True,
            timeout=20,
            check=True,
            preexec_fn=fail_workers,
        )
        expected = work / "reference"
        succeed(reference, work, "x", "-o", expected, archive)
        assert tree_snapshot(destination) == tree_snapshot(expected)


def check_legacy_extraction(binary, reference, root):
    work = root / "legacy-extraction"
    work.mkdir()
    payload = b"legacy restore fixture" * 8000
    (work / "member").write_bytes(payload)
    (work / "empty").write_bytes(b"")
    for layout in ("--store", "--solid", "--dedup"):
        original = work / f"{layout}.zupt"
        succeed(
            reference,
            work,
            "c",
            layout,
            "--comment",
            "legacy note",
            original,
            "member",
            "empty",
        )
        wire = original.read_bytes()
        legacy = work / f"{layout}-legacy.zupt"
        legacy.write_bytes(wire[:-32])
        for tag, reader in (("c", reference), ("rust", binary)):
            dest = work / f"{layout}-{tag}-restored"
            assert run(reader, work, "x", "-o", dest, legacy).returncode == 1
            if reader == binary:
                assert not dest.exists()
            # C can create an empty output directory before rejecting the archive.
            accepted = work / f"{layout}-{tag}-accepted"
            result = succeed(
                reader,
                work,
                "x",
                "--allow-legacy-no-ait",
                "-t",
                3,
                "-o",
                accepted,
                legacy,
            )
            assert (accepted / "member").read_bytes() == payload
            assert (accepted / "empty").read_bytes() == b""
            assert b"Warning:" in result.stderr and b"legacy" in result.stderr
            assert b"Comment: legacy note" in result.stderr
        for tag, changed in (
            ("trailer", wire[:-1] + bytes([wire[-1] ^ 1])),
            ("data", wire[:73] + bytes([wire[73] ^ 1]) + wire[74:-32]),
        ):
            corrupt = work / f"{layout}-{tag}.zupt"
            corrupt.write_bytes(changed)
            for label, reader in (("c", reference), ("rust", binary)):
                dest = work / f"{layout}-{tag}-{label}"
                if reader == binary:
                    reject(
                        reader,
                        work,
                        "x",
                        "--allow-legacy-no-ait",
                        "-t",
                        3,
                        "-o",
                        dest,
                        corrupt,
                    )
                else:
                    assert (
                        run(
                            reader,
                            work,
                            "x",
                            "--allow-legacy-no-ait",
                            "-o",
                            dest,
                            corrupt,
                        ).returncode
                        == 1
                    )
        result = succeed(
            binary,
            work,
            "x",
            "--allow-legacy-no-ait",
            "-o",
            work / f"{layout}-modern",
            original,
        )
        assert b"Warning:" not in result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    # Honor the parent's private TMPDIR; never build binaries here.
    with tempfile.TemporaryDirectory(prefix="zupt-extract-") as temp:
        root = Path(temp)
        check_legacy_extraction(args.binary, args.reference, root)
        fixtures, archives = make_archives(args.binary, args.reference, root)
        check_compressed_archive(args.reference, root, archives)
        add_c_archives(args.reference, root, fixtures, archives)
        check_thread_failures(args.binary, args.reference, root, archives[0][1])
        check_round_trips(args.binary, root, archives)
        check_damaged_data(args.binary, args.reference, root, archives)
        check_late_corruption(args.binary, args.reference, root, archives)
        check_merge(args.binary, args.reference, root, archives[0][1], archives[0][2])
        check_existing_destinations(args.binary, root, archives[0][1])
        check_encrypted_and_disk(args.binary, args.reference, root, fixtures)
    print("Rust extraction passed C differential integration checks")


if __name__ == "__main__":
    main()
