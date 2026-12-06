# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-version encrypted restores and atomic failure handling."""

import argparse
import signal
import subprocess
import tempfile
from pathlib import Path

from extract_native import expected_tree, reject, tree_snapshot
from password_dedup import frames
from write_native import executable, succeed


def fail_write():
    import resource

    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=executable)
    parser.add_argument("--reference", default="zupt", type=executable)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zupt-password-extract-") as tmp:
        root = Path(tmp)
        (root / "pass").write_bytes("fixture-café".encode() + b"\r\nignored")
        (root / "wrong").write_bytes(b"wrong password")
        block = bytes(range(256)) * 256
        # C solid mode enforces a 512 KiB minimum block: exceed it so late
        # corruption occurs after the first member has been written and flushed.
        files = {"first": block * 2, "empty": b"", "ação/猫": block * 9}
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for layout in ("flat", "solid", "dedup"):
            for codec in ("store", "fast", "lzhp", "vv"):
                label = f"{layout}-{codec}"
                archive = root / f"{label}.zupt"
                succeed(
                    args.reference,
                    root,
                    "c",
                    *([] if layout == "flat" else [f"--{layout}"]),
                    f"--{codec}",
                    "-b",
                    65536,
                    "-t",
                    1,
                    "--kdf",
                    "pbkdf2",
                    "--pass-file",
                    "pass",
                    "--comment",
                    "authenticated note",
                    archive,
                    *files,
                )
                oracle = root / f"c-{label}"
                succeed(
                    args.reference,
                    root,
                    "x",
                    "--pass-file",
                    "pass",
                    "-o",
                    oracle,
                    archive,
                )
                assert tree_snapshot(oracle) == expected_tree(files)
                for command, threads in (("extract", 1), ("x", 3)):
                    destination = root / f"rust-{label}-{command}"
                    result = succeed(
                        args.binary,
                        root,
                        command,
                        archive,
                        "--pass-file",
                        "pass",
                        "-t",
                        threads,
                        "--output",
                        destination,
                    )
                    assert tree_snapshot(destination) == tree_snapshot(oracle)
                    assert b"authenticated note" in result.stderr
                if codec != "store":
                    continue
                destination = root / "failed" / "nested"
                options = ("x", "--pass-file", "pass", "-o", destination)
                reject(args.binary, root, *options, archive, "--pass-file", "pass")
                reject(
                    args.binary,
                    root,
                    "x",
                    "--pass-file",
                    "wrong",
                    "-o",
                    destination,
                    archive,
                )
                reject(args.binary, root, "x", "-o", destination, archive)
                wire = archive.read_bytes()
                parts = [p for p in frames(wire) if p[3][0] in (0, 4)]
                assert len(parts) >= 2, (label, parts)
                if layout == "dedup":
                    assert parts[-1][3][0] == 4
                for name, position in (
                    ("late-data", parts[-1][1] + parts[-1][2] - 1),
                    ("comment", int.from_bytes(wire[44:52], "little") + 18),
                    ("index", int.from_bytes(wire[-64:-56], "little") + 18),
                    ("trailer", len(wire) - 1),
                ):
                    changed = bytearray(wire)
                    changed[position] ^= 1
                    damaged = root / f"{label}-{name}.zupt"
                    damaged.write_bytes(changed)
                    reject(args.binary, root, *options, damaged)
                truncated = root / f"{label}-missing-trailer.zupt"
                truncated.write_bytes(wire[:-32])
                reject(args.binary, root, *options, truncated, "--allow-legacy-no-ait")
                before = tree_snapshot(root, identity=True)
                result = subprocess.run(
                    [str(args.binary), *map(str, options), str(archive)],
                    cwd=root,
                    capture_output=True,
                    timeout=20,
                    preexec_fn=fail_write,
                    check=False,
                )
                assert result.returncode == 1 and result.stderr
                assert tree_snapshot(root, identity=True) == before
        plain = root / "plain.zupt"
        succeed(args.reference, root, "c", plain, "empty")
        restored = root / "plain-restored"
        succeed(args.binary, root, "x", "--pass-file", "pass", "-o", restored, plain)
        assert tree_snapshot(restored) == expected_tree({"empty": b""})
    print("Encrypted flat/solid/dedup restores matched C; failure cleanup passed")


if __name__ == "__main__":
    main()
