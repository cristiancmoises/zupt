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
    set_log = bind("ctx_set_log_callback", c.c_int, handle, handle, c.c_int, handle)
    set_progress = bind("ctx_set_progress_callback", c.c_int, handle, handle, handle)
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
        for level in (-1, 0, 3, 99):
            assert set_log(context, None, level, None) == 0
        assert set_progress(context, None, None) == 0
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
    # Failure cases run last: the checks above require an empty detail first.
    check_version = bind("version_check", c.c_int, c.c_int, c.c_int, c.c_int)
    assert check_version(0, 0, 0) == 0
    assert check_version(0, 0, 1) == -15 and check_version(2, 0, 3) == -15
    secure_create = bind("secure_buf_create", c.c_int, c.c_size_t, slot)
    secure_copy = bind("secure_buf_from_data", c.c_int, c.c_char_p, c.c_size_t, slot)
    secure_get = bind(
        "secure_buf_get",
        c.c_int,
        handle,
        c.POINTER(c.POINTER(c.c_ubyte)),
        c.POINTER(c.c_size_t),
    )
    secure_destroy = bind("secure_buf_destroy", None, handle)
    marker = handle(0x1000)
    assert secure_create(0, c.byref(marker)) == -1 and marker.value == 0x1000
    assert secure_create(65537, c.byref(marker)) == -1 and marker.value == 0x1000
    assert secure_copy(None, 1, c.byref(marker)) == -1 and marker.value == 0x1000
    secret = handle()
    storage, size = c.POINTER(c.c_ubyte)(), c.c_size_t()
    try:
        assert secure_copy(b"p\x00ss", 4, c.byref(secret)) == 0 and secret.value
        assert secure_get(secret, c.byref(storage), c.byref(size)) == 0
        assert size.value == 4 and bytes(storage[:4]) == b"p\x00ss"
        storage[0] = 0x50
        assert secure_get(secret, c.byref(storage), c.byref(size)) == 0
        assert bytes(storage[:4]) == b"P\x00ss"
    finally:
        secure_destroy(secret)
    secure_destroy(None)
    assert set_log(None, None, 0, None) == -1 and set_progress(None, None, None) == -1
    record = bind("_metrics_record", None, c.c_char_p, c.c_int, c.c_size_t, c.c_uint64)
    reset = bind("metrics_reset", None)
    snapshot = bind("metrics_snapshot", None, handle)
    render = bind("metrics_render_prometheus", c.c_int, c.c_char_p, c.c_size_t)
    reset()
    record(b"encrypt_field", 0, 12, 2)
    record(b"decrypt_field", -8, 3, 2**64 - 1)
    counters = (c.c_uint64 * 14)()
    snapshot(counters)
    # Measured on the historical 2.0.3 runtime; latency wraps like C.
    assert list(counters) == [0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 12, 0, 1]
    text = c.create_string_buffer(1024)
    length = render(text, len(text))
    assert length == len(text.value) and b'{op="field"} 1\n' in text.value
    assert render(text, length) == -1 and render(None, 0) == -1
    reset()
    build_info = bind("build_info", c.c_char_p)
    assert build_info().startswith(b"libvuptsdk 0.0.0-rust-preview\n")
    params_create = bind("password_params_create", c.c_int, c.c_int, slot)
    params_set = bind(
        "password_params_set_custom",
        c.c_int,
        handle,
        c.c_uint32,
        c.c_uint32,
        c.c_uint32,
    )
    params_destroy = bind("password_params_destroy", None, handle)
    params = handle(0x1000)
    assert params_create(0, c.byref(params)) == -1 and params.value == 0x1000
    params = handle()
    assert params_create(1, c.byref(params)) == 0 and params.value
    values = c.cast(params, c.POINTER(c.c_uint32 * 3)).contents
    assert list(values) == [65536, 2, 4]
    assert params_set(params, 19455, 2, 1) == -1 and list(values) == [65536, 2, 4]
    assert params_set(params, 19456, 2, 1) == 0 and list(values) == [19456, 2, 1]
    params = handle()
    assert params_create(1, c.byref(params)) == 0
    assert params_set(params, 19456, 2, 1) == 0
    u8p = c.POINTER(c.c_ubyte)
    encrypt_pw = bind(
        "encrypt_password",
        c.c_int,
        handle,
        handle,
        handle,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
        c.c_size_t,
        c.POINTER(u8p),
        c.POINTER(c.c_size_t),
        c.POINTER(u8p),
        c.POINTER(c.c_size_t),
    )
    decrypt_pw = bind(
        "decrypt_password",
        c.c_int,
        handle,
        handle,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
        c.c_size_t,
        c.POINTER(u8p),
        c.POINTER(c.c_size_t),
    )
    free = bind("free", None, handle)
    secret = handle()
    assert secure_copy(b"pw\x00", 3, c.byref(secret)) == 0
    head, head_len, sealed, sealed_len = u8p(), c.c_size_t(), u8p(), c.c_size_t()
    args = (c.byref(head), c.byref(head_len), c.byref(sealed), c.byref(sealed_len))
    assert encrypt_pw(None, secret, params, b"abc", 3, None, 2, *args) == -1
    assert encrypt_pw(None, secret, params, b"abc", 3, b"AD", 2, *args) == 0
    assert (head_len.value, sealed_len.value) == (108, 19)
    header = bytes(head[: head_len.value])
    body = bytes(sealed[: sealed_len.value])
    free(head)
    free(sealed)
    plain, plain_len = u8p(), c.c_size_t()
    out = (c.byref(plain), c.byref(plain_len))
    assert decrypt_pw(None, secret, header, 108, body, 19, b"AE", 2, *out) == -5
    assert decrypt_pw(None, secret, header, 108, body, 19, b"AD", 2, *out) == 0
    assert bytes(plain[: plain_len.value]) == b"abc"
    free(plain)
    secure_destroy(secret)
    secret_file = handle()
    assert secure_copy(b"file-pw", 7, c.byref(secret_file)) == 0
    # Historical ML-KEM-768 recipient envelopes are read, never written.
    encrypt_v2 = bind("encrypt_pq_v2", c.c_int, *([handle] * 2), c.c_int, c.c_int)
    assert encrypt_v2(None, None, 1, 0) == -13
    encrypt_v1 = bind("encrypt_pq", c.c_int, handle, handle)
    assert encrypt_v1(None, None) == -13

    class HeaderInfo(c.Structure):
        _fields_ = [
            ("version", c.c_int),
            ("mode", c.c_int),
            ("aead", c.c_int),
            ("memory", c.c_uint32),
            ("passes", c.c_uint32),
            ("lanes", c.c_uint32),
            ("fingerprint", c.c_ubyte * 32),
        ]

    inspect = bind("inspect_header", c.c_int, c.c_char_p, c.c_size_t, c.c_void_p)
    info = HeaderInfo(-7, -7, -7, 7, 7, 7)
    assert inspect(header[:7], 7, c.byref(info)) == -4 and info.mode == -7
    assert inspect(header, len(header), c.byref(info)) == 0
    assert (info.version, info.mode, info.aead) == (1, 2, 1)
    assert (info.memory, info.passes, info.lanes) == (19456, 2, 1)
    assert inspect(header[:107], 107, c.byref(info)) == -4 and info.memory == 0
    assert inspect(header, len(header), None) == -1

    enc_file = bind(
        "encrypt_file_password",
        c.c_int,
        handle,
        handle,
        handle,
        c.c_char_p,
        c.c_char_p,
        c.c_char_p,
        c.c_size_t,
    )
    dec_file = bind(
        "decrypt_file_password",
        c.c_int,
        handle,
        handle,
        c.c_char_p,
        c.c_char_p,
        c.c_char_p,
        c.c_size_t,
    )
    source, sealed_file, restored = (work / n for n in ("in.bin", "in.zsdk", "out.bin"))
    source.write_bytes(bytes(range(256)) * 20)
    paths = [os.fsencode(x) for x in (source, sealed_file, restored)]
    assert enc_file(None, secret_file, params, paths[0], paths[1], b"AD", 2) == 0
    assert sealed_file.stat().st_size == 108 + 5120 + 16
    assert dec_file(None, secret_file, paths[1], paths[2], b"AD", 2) == 0
    assert restored.read_bytes() == source.read_bytes()
    # Unlike 2.0.3, an existing output is preserved rather than replaced.
    assert dec_file(None, secret_file, paths[1], paths[2], b"AD", 2) == -3
    assert bind("encrypt_file_pq", c.c_int, handle, handle)(None, None) == -13

    # Stream and callback writers need ML-KEM-768; their readers need 2.0.3
    # input and are compared with that runtime outside this test.
    assert bind("stream_pq_init_encrypt", c.c_int, handle, handle)(None, None) == -13
    assert bind("encrypt_stream_pq", c.c_int, handle, handle)(None, None) == -13
    assert bind("encrypt_pq_fs", c.c_int, handle, handle)(None, None) == -13
    assert bind("stream_chunk_encrypt", c.c_int, handle, c.c_int)(None, 0) == -1
    assert bind("stream_rekey", c.c_int, handle)(None) == -1
    bind("stream_state_destroy", None, handle)(None)
    state = handle(0x1000)
    init_stream = bind(
        "stream_pq_init_decrypt",
        c.c_int,
        handle,
        handle,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
        c.c_size_t,
        slot,
    )
    assert init_stream(None, None, b"x", 1, None, 0, c.byref(state)) == -1
    assert state.value == 0x1000
    decrypt_cb = bind("decrypt_stream_pq", c.c_int, *([handle] * 6))
    assert decrypt_cb(None, None, None, None, None, None) == -1
    params_destroy(params)
    params_destroy(None)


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
    print(
        "PASS: native preview diagnostics, memory wiping, secure buffers and recipient keys"
    )


if __name__ == "__main__":
    main()
