# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-read regular-file disk images and preserve outputs on rejected restores."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from extract_native import reject_reference
from password_write import encrypted_frames
from write_native import SENTINEL, executable, succeed


def reject(binary, root, *arguments, protected=()):
    before = {p: (p.stat().st_ino, p.read_bytes()) for p in protected}
    before_names = {p.name for p in root.iterdir()}
    result = subprocess.run(
        [str(binary), *map(str, arguments)],
        cwd=root,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert result.returncode != 0, (arguments, result.stdout, result.stderr)
    assert {p.name for p in root.iterdir()} == before_names, (
        "failed command left output or staging files"
    )
    for path, expected in before.items():
        assert (path.stat().st_ino, path.read_bytes()) == expected, path


def interop(candidate, reference, root, sdk_reference=None, box_reference=None):
    block = bytes(range(256)) * 256
    content = block + bytes(65536) + block + b"disk image tail\x00\xff"
    source = root / "imagem-ação.raw"
    source.write_bytes(content)
    password = root / "password"
    password.write_bytes(b"disk-fixture-only-817\n")
    cases = []
    for codec in ("--store", "--lzhp", "--vv"):
        for dedup in ([], ["--dedup"]):
            cases.append(([codec, *dedup], []))
    cases.append(
        (
            ["--store", "--dedup", "--kdf", "pbkdf2", "--pass-file", password],
            ["--pass-file", password],
        )
    )
    for mode in ("--pq", "--pq-only"):
        private = root / (mode + ".key")
        public = root / (mode + ".pub")
        key_flags = [] if mode == "--pq" else [mode]
        succeed(reference, root, "keygen", *key_flags, "-o", private)
        succeed(
            reference, root, "keygen", *key_flags, "--pub", "-k", private, "-o", public
        )
        cases.append((["--lzhp", "--dedup", mode, public], [mode, private]))
    for number, (write_options, read_options) in enumerate(cases):
        for producer, consumer, tag in (
            (reference, candidate, "c-rust"),
            (candidate, reference, "rust-c"),
        ):
            archive = root / f"{number}-{tag}.zupt"
            restored = root / f"{number}-{tag}.raw"
            succeed(
                producer,
                root,
                "disk",
                "backup",
                "-b",
                "65536",
                *write_options,
                archive,
                source,
            )
            wire = archive.read_bytes()
            encrypted = bool(read_options)
            assert wire[7] == (7 if tag == "rust-c" and encrypted else 6)
            if encrypted:
                list(encrypted_frames(wire))
            if tag == "rust-c" and encrypted:
                for command_name in ("list", "test"):
                    reject_reference(
                        consumer, root, command_name, *read_options, archive
                    )
                reject_reference(
                    consumer, root, "disk", "restore", *read_options, archive, restored
                )
                reader = candidate
            else:
                reader = consumer
            flags = int.from_bytes(wire[8:12], "little")
            assert flags & 0x840 == 0x840, (tag, flags)
            succeed(reader, root, "test", *read_options, archive)
            listing = succeed(reader, root, "list", *read_options, archive).stdout
            assert source.name.encode() in listing, (tag, listing)
            succeed(reader, root, "disk", "restore", *read_options, archive, restored)
            assert restored.read_bytes() == content, (number, tag)
    # Keep Rust's Argon2id default; the baseline C binary has no Argon2 provider.
    native = root / "argon2.zupt"
    succeed(
        candidate,
        root,
        "disk",
        "backup",
        "--store",
        "--pass-file",
        password,
        native,
        source,
    )
    output = root / "argon2.raw"
    native_wire = native.read_bytes()
    assert native_wire[7] == 7
    kind, _, envelope = next(encrypted_frames(native_wire))
    assert kind == 3 and envelope[0] == 4 and len(envelope) == 34
    result = subprocess.run(
        [str(candidate), "disk", "restore", "--pass-fd", "0", str(native), str(output)],
        input=password.read_bytes(),
        cwd=root,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert output.read_bytes() == content
    wrong = root / "wrong-password"
    wrong.write_bytes(b"incorrect-disk-fixture\n")
    reject(
        candidate,
        root,
        "disk",
        "restore",
        "--pass-file",
        wrong,
        native,
        root / "wrong.raw",
    )
    assert not (root / "wrong.raw").exists()
    for flag, key_flag, oracle in (
        ("--pq-sdk", "--sdk", sdk_reference),
        ("--pq-box", "--box", box_reference),
    ):
        private = root / (key_flag + ".key")
        succeed(candidate, root, "keygen", key_flag, "-o", private)
        public = Path(str(private) + ".pub")
        archive = root / (key_flag + ".zupt")
        restored = root / (key_flag + ".raw")
        succeed(
            candidate,
            root,
            "disk",
            "backup",
            "--lzhp",
            "--dedup",
            "-b",
            "65536",
            flag,
            public,
            archive,
            source,
        )
        assert archive.read_bytes()[7] == 7
        list(encrypted_frames(archive.read_bytes()))
        succeed(candidate, root, "test", flag, private, archive)
        succeed(candidate, root, "disk", "restore", flag, private, archive, restored)
        assert restored.read_bytes() == content
        if oracle is not None:
            # C's disk command has no SDK/box switches; its generic readers do.
            reject_reference(oracle, root, "test", flag, private, archive)
            extracted = root / (key_flag + "-c-extracted")
            reject_reference(
                oracle, root, "extract", flag, private, "-o", extracted, archive
            )
            assert not extracted.exists()
    for name in ("CON.raw", "image:stream.raw"):
        path = root / name
        path.write_bytes(b"portable label fixture")
        archive = root / (name + ".zupt")
        succeed(candidate, root, "disk", "backup", "--store", archive, path)
        assert b"disk-image.raw" in succeed(reference, root, "list", archive).stdout
        restored = root / (name + ".restored")
        succeed(reference, root, "disk", "restore", archive, restored)
        assert restored.read_bytes() == path.read_bytes()
    return source, root / "0-c-rust.zupt", password


def preservation(candidate, reference, root, source, archive, password):
    target = root / "existing.raw"
    target.write_bytes(SENTINEL)
    # C publishes disk archives and regular-file restores by atomic replacement.
    succeed(candidate, root, "disk", "backup", target, source)
    succeed(candidate, root, "test", target)
    succeed(candidate, root, "disk", "restore", archive, target)
    assert target.read_bytes() == source.read_bytes()
    target.write_bytes(SENTINEL)
    for name, payload in (
        ("truncated", archive.read_bytes()[:90]),
        ("corrupt", archive.read_bytes()[:-1] + bytes([archive.read_bytes()[-1] ^ 1])),
    ):
        damaged = root / f"{name}.zupt"
        damaged.write_bytes(payload)
        reject(candidate, root, "disk", "restore", damaged, target, protected=[target])
        new = root / f"{name}.raw"
        reject(candidate, root, "disk", "restore", damaged, new)
        assert not new.exists()
    ordinary = root / "ordinary.zupt"
    succeed(reference, root, "compress", "--store", ordinary, source)
    reject(candidate, root, "disk", "restore", ordinary, root / "ordinary.raw")
    assert not (root / "ordinary.raw").exists()
    # Restore refuses every multiply linked target. Backup must refuse aliases
    # of files it consumes, including the credential.
    for name, original in (
        ("source-alias", source),
        ("archive-alias", archive),
        ("password-alias", password),
    ):
        alias = root / name
        os.link(original, alias)
        reject(
            candidate,
            root,
            "disk",
            "restore",
            archive,
            alias,
            protected=[original, alias, archive],
        )
        if original != archive:
            reject(
                candidate,
                root,
                "disk",
                "backup",
                "--pass-file",
                password,
                alias,
                source,
                protected=[original, alias, source, password],
            )

    # An older archive is independent of this backup's image and password.
    # Both writers may replace its selected hardlink; the peer must keep its
    # original inode and contents. Rust verifies new ciphertext after old C rejects it.
    before = {p: (p.stat().st_ino, p.read_bytes()) for p in (archive, source, password)}
    for label, writer, reader in (
        ("c", reference, candidate),
        ("rust", candidate, reference),
    ):
        output = root / f"{label}-unrelated-hardlink"
        os.link(archive, output)
        succeed(
            writer,
            root,
            "disk",
            "backup",
            "--kdf",
            "pbkdf2",
            "--pass-file",
            password,
            output,
            source,
        )
        assert not output.samefile(archive)
        for path, expected in before.items():
            assert (path.stat().st_ino, path.read_bytes()) == expected, path
        assert output.read_bytes()[7] == (6 if label == "c" else 7)
        if label == "rust":
            reject_reference(
                reader,
                root,
                "test",
                "--pass-file",
                password,
                output,
            )
            reader = candidate
        succeed(reader, root, "test", "--pass-file", password, output)
        restored = root / f"{label}-hardlink-restored.raw"
        succeed(
            reader, root, "disk", "restore", "--pass-file", password, output, restored
        )
        assert restored.read_bytes() == source.read_bytes()
    reject(candidate, root, "disk", "backup", source, source, protected=[source])
    reject(candidate, root, "disk", "restore", archive, archive, protected=[archive])
    link = root / "target-link"
    link.symlink_to(target)
    reject(candidate, root, "disk", "restore", archive, link, protected=[target])
    assert link.is_symlink()
    source_link = root / "source-link"
    source_link.symlink_to(source)
    reject(
        candidate,
        root,
        "disk",
        "backup",
        root / "link.zupt",
        source_link,
        protected=[source],
    )
    assert not (root / "link.zupt").exists()
    fifo = root / "fifo"
    os.mkfifo(fifo)
    reject(candidate, root, "disk", "backup", root / "fifo.zupt", fifo)
    reject(candidate, root, "disk", "restore", fifo, root / "fifo.raw")
    reject(candidate, root, "disk", "restore", archive, fifo)
    assert not (root / "fifo.zupt").exists() and not (root / "fifo.raw").exists()
    empty = root / "empty.raw"
    empty.touch()
    reject(candidate, root, "disk", "backup", root / "empty.zupt", empty)
    assert not (root / "empty.zupt").exists()
    for args in (
        [],
        ["invalid"],
        ["backup"],
        ["restore"],
        ["backup", "--allow-legacy-no-ait", root / "invalid.zupt", source],
        ["backup", "--comment", "unsupported", root / "invalid.zupt", source],
        ["backup", "--comment-file", password, root / "invalid.zupt", source],
    ):
        reject(candidate, root, "disk", *args)
    assert not (root / "invalid.zupt").exists()


def legacy_disk(candidate, root):
    fixture = (
        Path(__file__).resolve().parents[3]
        / "tests/fixtures/v5.2.1-encrypted-dedup-disk.zupt.hex"
    )
    archive = root / "legacy.zupt"
    archive.write_bytes(bytes.fromhex(fixture.read_text()))
    password = root / "legacy-password"
    password.write_bytes(b"vaptvupt-5.2.1-fixture\n")
    expected = b"A" * 65536 + b"B" * 131072 + b"C" * 65536
    for command in ("list", "test"):
        succeed(candidate, root, command, "--pass-file", password, archive)
    extracted = root / "legacy-extracted"
    succeed(
        candidate, root, "extract", "--pass-file", password, "-o", extracted, archive
    )
    assert (extracted / "legacy-abbc.img").read_bytes() == expected
    restored = root / "legacy.raw"
    succeed(
        candidate, root, "disk", "restore", "--pass-file", password, archive, restored
    )
    assert restored.read_bytes() == expected

    # This old format cannot authenticate a valid reference retargeting. It
    # must still reject references outside exact earlier DATA frame positions.
    wire = archive.read_bytes()
    frame = bytes.fromhex("bb01040000000080800408647dfd91a6b9e6c00e01000000000000")
    position = wire.index(frame)
    pointer = position + len(frame) - 8
    for offset in (0, position, position + 1, 271, 569):
        damaged = root / f"legacy-ref-{offset}.zupt"
        damaged.write_bytes(
            wire[:pointer] + offset.to_bytes(8, "little") + wire[pointer + 8 :]
        )
        target = root / f"legacy-ref-{offset}.raw"
        reject(
            candidate, root, "disk", "restore", "--pass-file", password, damaged, target
        )
        assert not target.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=executable)
    parser.add_argument("--reference", type=executable, required=True)
    parser.add_argument(
        "--sdk-reference", type=executable, default=os.environ.get("ZUPT_SDK_REFERENCE")
    )
    parser.add_argument(
        "--box-reference",
        type=executable,
        default=os.environ.get("ZUPT_PQBOX_REFERENCE"),
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-disk-images-") as temporary:
        root = Path(temporary)
        source, archive, password = interop(
            args.candidate, args.reference, root, args.sdk_reference, args.box_reference
        )
        preservation(args.candidate, args.reference, root, source, archive, password)
        legacy_disk(args.candidate, root)
    print(
        "PASS: plaintext cross-restores, encrypted C recovery and private Rust recovery; old-reader rejection, Argon2id, legacy disk, labels and preservation"
    )


if __name__ == "__main__":
    main()
