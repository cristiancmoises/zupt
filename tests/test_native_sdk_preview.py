# SPDX-License-Identifier: AGPL-3.0-or-later
"""Link and exercise the full SDK preview in a native macOS or MSVC environment."""

import argparse
import ctypes as c
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    result = subprocess.run(
        args, cwd=ROOT, text=True, check=False, stdout=subprocess.PIPE
    )
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return result.stdout


def build(work: Path, names: set[str]) -> Path:
    if sys.platform not in ("darwin", "win32"):
        raise RuntimeError("native preview linking requires macOS or Windows")
    target_dir = ROOT / "rust/sdk/target"
    result = subprocess.run(
        [
            "cargo",
            "rustc",
            "--locked",
            "--offline",
            "--target-dir",
            str(target_dir),
            "--manifest-path",
            "rust/sdk/Cargo.toml",
            "--features",
            "full-sdk-fields",
            "--lib",
            "--",
            "--print",
            "native-static-libs",
        ],
        cwd=ROOT,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    print(result.stdout, flush=True)
    result.check_returncode()
    notes = re.findall(r"^note: native-static-libs: (.+)$", result.stdout, re.MULTILINE)
    if len(notes) != 1:
        raise ValueError("expected one system library list from rustc")
    target = target_dir / "debug"
    if sys.platform == "darwin":
        library = work / "libvuptsdk-fields-preview.dylib"
        exports = work / "exports.txt"
        exports.write_text("".join("_" + name + "\n" for name in sorted(names)))
        run(
            [
                "cc",
                "-dynamiclib",
                "-Xlinker",
                "-force_load",
                "-Xlinker",
                str(target / "libzuptsdk.a"),
                "-Xlinker",
                "-exported_symbols_list",
                "-Xlinker",
                str(exports),
                *shlex.split(notes[0]),
                "-o",
                str(library),
            ]
        )
        actual = {
            s.removeprefix("_") for s in run(["nm", "-gUj", library]).splitlines()
        }
    else:
        library = work / "vuptsdk-fields-preview.dll"
        exports = work / "exports.def"
        exports.write_text(
            "EXPORTS\n" + "\n".join(sorted(names)) + "\n", encoding="ascii"
        )
        run(
            [
                "link.exe",
                "/NOLOGO",
                "/DLL",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                f"/DEF:{exports}",
                f"/OUT:{library}",
                f"/IMPLIB:{work / 'preview.lib'}",
                str(target / "zuptsdk.lib"),
                *notes[0].split(),
            ]
        )
        table = run(["dumpbin.exe", "/NOLOGO", "/EXPORTS", library])
        actual = set(
            re.findall(
                r"^\s*\d+\s+[\dA-Fa-f]+\s+[\dA-Fa-f]+\s+(\S+)", table, re.MULTILINE
            )
        )
    if actual != names:
        raise ValueError(
            f"export mismatch: missing {names - actual}, unexpected {actual - names}"
        )
    return library


def exercise(library: Path, work: Path) -> None:
    sdk = c.CDLL(str(library.resolve()))

    def bind(name, result, *args):
        fn = getattr(sdk, "zuptsdk_" + name)
        fn.restype, fn.argtypes = result, args
        return fn

    handle = c.c_void_p
    slot = c.POINTER(handle)
    version = bind("version_string", c.c_char_p)
    strerror = bind("strerror", c.c_char_p, c.c_int)
    wipe = bind("secure_zero", None, handle, c.c_size_t)
    assert version() == b"0.0.0-rust-preview"
    assert strerror(-18) == b"CSPRNG failure"
    assert strerror(1) == b"Unknown error"
    scratch = (c.c_ubyte * 5)(1, 2, 0, 4, 5)
    wipe(c.byref(scratch, 1), 3)
    assert bytes(scratch) == bytes([1, 0, 0, 0, 5])
    wipe(None, 0)
    generate = bind("keypair_generate", c.c_int, handle, slot)
    create_context = bind("ctx_create", c.c_int, slot)
    destroy_context = bind("ctx_destroy", None, handle)
    detail = bind("last_error_detail", c.c_char_p)
    save = bind("keypair_save_private", c.c_int, handle, c.c_char_p)
    load_private = bind("privkey_load", c.c_int, c.c_char_p, slot)
    derive = bind("privkey_get_public", c.c_int, handle, slot)
    destroy_pair = bind("keypair_destroy", None, handle)
    destroy_private = bind("privkey_destroy", None, handle)
    destroy_public = bind("pubkey_destroy", None, handle)
    decode = bind("pubkey_from_bytes", c.c_int, handle, c.c_size_t, slot)
    fingerprint = bind("pubkey_fingerprint", c.c_int, handle, handle)
    context, pair, private, public, imported = (handle() for _ in range(5))
    try:
        path = work / "recipient.key"
        key_path = os.fsencode(path)
        assert detail() == b""
        assert load_private(key_path, c.byref(private)) != 0 and not private.value
        previous_error = detail()
        assert previous_error
        assert create_context(c.byref(context)) == 0 and context.value
        assert detail() == previous_error
        assert generate(context, c.byref(pair)) == 0 and pair.value
        assert save(pair, key_path) == 0
        encoded = path.read_bytes()
        assert len(encoded) == 4816 and encoded[:5] == b"ZKEY\x02"
        assert save(pair, key_path) != 0 and path.read_bytes() == encoded
        assert load_private(key_path, c.byref(private)) == 0 and private.value
        assert derive(private, c.byref(public)) == 0 and public.value
        raw = bytes(i % 251 for i in range(1216))
        assert decode(raw, len(raw), c.byref(imported)) == 0 and imported.value
        out = (c.c_ubyte * 32)()
        assert fingerprint(imported, out) == 0
        assert (
            bytes(out)
            == hashlib.sha3_256(b"ZUPTSDK-v1/pubkey-fingerprint" + raw).digest()
        )
    finally:
        destroy_public(imported)
        destroy_public(public)
        destroy_private(private)
        destroy_pair(pair)
        destroy_context(context)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--library", type=Path, help="exercise an existing preview library"
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("run with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="zupt-preview-") as tmp:
        work = Path(tmp)
        if args.library:
            exercise(args.library, work)
        else:
            symbol_map = (ROOT / "rust/sdk/tests/fields/fields.map").read_text()
            names = set(re.findall(r"\b(zuptsdk_\w+)\s*;", symbol_map))
            library = build(work, names)
            # A child process releases the DLL before Windows removes the directory.
            subprocess.run(
                [sys.executable, "-B", __file__, "--library", str(library)], check=True
            )
    print("PASS: native preview diagnostics, memory wiping and recipient keys")


if __name__ == "__main__":
    main()
