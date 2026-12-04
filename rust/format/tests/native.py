# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the structural reader with a trusted installed ZUPT CLI."""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inspector", type=lambda value: Path(value).resolve(strict=True)
    )
    parser.add_argument("--reference", default="zupt")
    parser.add_argument("--lister", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "payload").write_bytes(bytes(range(256)) * 17)
        (root / "pass").write_text("synthetic test fixture\n")

        def run(*argv):
            return subprocess.run(
                argv, cwd=root, check=True, capture_output=True, text=True, timeout=20
            ).stdout

        for filename, flags in [
            ("plain.zupt", []),
            ("encrypted.zupt", ["--pass-file", "pass"]),
        ]:
            run(args.reference, "compress", "-t", "1", *flags, filename, "payload")
            native = run(args.reference, "info", filename)
            rust = dict(
                line.split("=", 1)
                for line in run(args.inspector, filename).splitlines()
            )
            for label, expected in [
                ("Format", "v" + rust["format"]),
                ("Blocks", rust["blocks"]),
                ("Flags", f"0x{int(rust['flags']):04X}"),
            ]:
                if not re.search(
                    rf"^\s*{label}:\s+{re.escape(expected)}\s*$", native, re.MULTILINE
                ):
                    raise ValueError(f"{filename}: {label} differs from reference")
            status = "encrypted_unverified" if flags else "metadata_xxh64_match"
            if rust["trailer_present"] != "true" or rust["integrity"] != status:
                raise ValueError(f"{filename}: unexpected integrity status")
            print(f"{filename}: C/Rust metadata match")

        # Each change starts from the same valid archive produced by C.
        run(args.reference, "test", "plain.zupt")
        original = (root / "plain.zupt").read_bytes()
        for offset in (12, 52, -64 + 16, -32, -1):
            changed = bytearray(original)
            changed[offset] ^= 1
            (root / "changed.zupt").write_bytes(changed)
            for command in ([args.reference, "test"], [args.inspector]):
                result = subprocess.run(
                    [*command, "changed.zupt"],
                    cwd=root,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if result.returncode != 1:
                    raise ValueError(
                        f"unexpected exit {result.returncode} at offset {offset}"
                    )
                if (
                    command[0] == args.inspector
                    and "metadata checksum mismatch" not in result.stderr
                ):
                    raise ValueError(f"unexpected Rust error at offset {offset}")
        print("C and Rust rejected all five metadata/trailer alterations")
        if args.lister:
            check_listing(run, root, args.reference, args.lister)


def check_listing(run, root, reference, lister):
    codecs = set()
    for count in (1, 24, 180):
        folder = root / f"corpus-{count}"
        folder.mkdir()
        for i in range(count):
            (folder / f"ação {i}.bin").write_bytes(bytes([i]) * i)
        name = f"index-{count}.zupt"
        run(reference, "compress", "--comment", "fixture", "-t", "1", name, folder.name)
        archive = (root / name).read_bytes()
        offset = int.from_bytes(archive[-64:-56], "little")
        codecs.add(int.from_bytes(archive[offset + 3 : offset + 5], "little"))
        native = run(reference, "list", name)
        rows = [
            (int(a), int(b), path)
            for path, a, b in re.findall(
                r"^ (corpus-[^\n]+?) +([0-9]+) B +([0-9]+) B +[.0-9]+%$",
                native,
                re.MULTILINE,
            )
        ]
        rust = []
        for line in run(lister, name).splitlines():
            a, b, path = line.split("\t")
            rust.append((int(a), int(b), path))
        if len(rows) != count or rows != rust:
            raise ValueError(f"index listing differs for {name}")
    if codecs != {0, 9}:
        raise ValueError(f"expected STORE and LZH fixtures, got {codecs}")
    encrypted = subprocess.run(
        [lister, "encrypted.zupt"],
        cwd=root,
        check=False,
        capture_output=True,
        timeout=20,
    )
    if (
        encrypted.returncode != 1
        or encrypted.stdout
        or b"requires authentication" not in encrypted.stderr
    ):
        raise ValueError("encrypted archive returned an unexpected listing result")
    print(
        "205 listing rows match C (order, original bytes, compressed bytes; STORE and LZH)"
    )


if __name__ == "__main__":
    main()
