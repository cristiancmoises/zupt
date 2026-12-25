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
from contextlib import ExitStack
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
    with ExitStack() as resources:
        exercise_sdk(c.CDLL(str(library.resolve())), work, resources)


def exercise_sdk(sdk: c.CDLL, work: Path, resources: ExitStack) -> None:
    def bind(name, result, *args):
        fn = getattr(sdk, "zuptsdk_" + name)
        fn.restype, fn.argtypes = result, args
        return fn

    handle = c.c_void_p
    slot = c.POINTER(handle)
    u8p = c.POINTER(c.c_ubyte)
    byte_span = (u8p, c.c_size_t)
    byte_output = (c.POINTER(u8p), c.POINTER(c.c_size_t))

    def octets(data):
        return (c.c_ubyte * len(data)).from_buffer_copy(data)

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
    log_fn = c.CFUNCTYPE(None, handle, c.c_int, c.c_char_p)
    progress_fn = c.CFUNCTYPE(c.c_int, handle, c.c_uint64, c.c_uint64)
    set_log = bind("ctx_set_log_callback", c.c_int, handle, log_fn, c.c_int, handle)
    set_progress = bind(
        "ctx_set_progress_callback", c.c_int, handle, progress_fn, handle
    )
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
    decode = bind("pubkey_from_bytes", c.c_int, *byte_span, slot)
    fingerprint = bind("pubkey_fingerprint", c.c_int, handle, u8p)
    context, pair, private, public, imported = (handle() for _ in range(5))
    marker = handle(0x1000)
    try:
        path = work / "recipient.key"
        key_path = os.fsencode(path)
        assert detail() == b""
        assert load_private(key_path, c.byref(marker)) == -3 and marker.value == 0x1000
        previous_error = detail()
        assert previous_error
        assert create_context(c.byref(context)) == 0 and context.value
        for level in (-1, 0, 3, 99):
            assert set_log(context, log_fn(), level, None) == 0
        assert set_progress(context, progress_fn(), None) == 0
        assert detail() == previous_error
        assert generate(context, c.byref(pair)) == 0 and pair.value
        assert save(pair, key_path) == 0
        encoded = path.read_bytes()
        assert len(encoded) == 4816 and encoded[:5] == b"ZKEY\x02"
        assert save(pair, key_path) == -3 and path.read_bytes() == encoded
        assert load_private(key_path, c.byref(private)) == 0 and private.value
        assert derive(private, c.byref(public)) == 0 and public.value
        raw = bytes(i % 251 for i in range(1216))
        assert decode(octets(raw), len(raw), c.byref(imported)) == 0 and imported.value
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
    secure_copy = bind("secure_buf_from_data", c.c_int, *byte_span, slot)
    secure_get = bind("secure_buf_get", c.c_int, handle, *byte_output)
    secure_destroy = bind("secure_buf_destroy", None, handle)
    assert secure_create(0, c.byref(marker)) == -1 and marker.value == 0x1000
    assert secure_create(65537, c.byref(marker)) == -1 and marker.value == 0x1000
    assert secure_copy(None, 1, c.byref(marker)) == -1 and marker.value == 0x1000
    limit = 65536
    boundary = octets(bytes(range(256)) * 256 + b"x")
    for length in (0, limit + 1, c.c_size_t(-1).value):
        assert secure_copy(boundary, length, c.byref(marker)) == -1
        assert marker.value == 0x1000
    assert secure_copy(boundary, 1, None) == -1
    for data, length in ((boundary, 1), (octets(b"p\x00ss"), 4), (boundary, limit)):
        secret = handle()
        storage, size = u8p(), c.c_size_t()
        try:
            assert secure_copy(data, length, c.byref(secret)) == 0 and secret.value
            assert secure_get(secret, c.byref(storage), c.byref(size)) == 0
            assert storage and size.value == length
            expected = bytearray(data[:length])
            assert bytes(storage[:length]) == expected
            storage[0] ^= 0x20
            assert data[0] == expected[0]
            expected[0] ^= 0x20
            assert secure_get(secret, c.byref(storage), c.byref(size)) == 0
            assert storage and size.value == length
            assert bytes(storage[:length]) == expected
        finally:
            secure_destroy(secret)
    secure_destroy(None)
    assert set_log(None, log_fn(), 0, None) == -1
    assert set_progress(None, progress_fn(), None) == -1
    record = bind("_metrics_record", None, c.c_char_p, c.c_int, c.c_size_t, c.c_uint64)
    reset = bind("metrics_reset", None)
    counter_array = c.c_uint64 * 14
    snapshot = bind("metrics_snapshot", None, c.POINTER(counter_array))
    render = bind("metrics_render_prometheus", c.c_int, c.POINTER(c.c_char), c.c_size_t)
    reset()
    record(b"encrypt_field", 0, 12, 2)
    record(b"decrypt_field", -8, 3, 2**64 - 1)
    counters = counter_array()
    snapshot(c.byref(counters))
    # Measured on the historical 2.0.3 runtime; latency wraps like C.
    assert list(counters) == [0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 12, 0, 1]
    text = c.create_string_buffer(1024)
    length = render(text, len(text))
    rendered = text.value
    assert length == len(rendered) and b'{op="field"} 1\n' in rendered
    assert render(text, length) == -1 and text.value == rendered[:-1]
    assert render(None, 0) == -1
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
    assert params_create(0, c.byref(marker)) == -1 and marker.value == 0x1000
    params = handle()
    assert params_create(1, c.byref(params)) == 0 and params.value
    resources.callback(params_destroy, params)
    values = c.cast(params, c.POINTER(c.c_uint32 * 3)).contents
    assert list(values) == [65536, 2, 4]
    assert params_set(params, 19455, 2, 1) == -1 and list(values) == [65536, 2, 4]
    assert params_set(params, 19456, 2, 1) == 0 and list(values) == [19456, 2, 1]

    # Detached writers take two input spans and return two owned spans.
    envelope_args = (*byte_span, *byte_span, *byte_output, *byte_output)
    encrypt_pw = bind(
        "encrypt_password", c.c_int, handle, handle, handle, *envelope_args
    )
    decrypt_pw = bind(
        "decrypt_password",
        c.c_int,
        handle,
        handle,
        *byte_span,
        *byte_span,
        *byte_span,
        *byte_output,
    )

    def check_envelope_error(code, writer, *inputs):
        # Output-only sentinels belong to Python and must survive rejection.
        sentinel = c.c_ubyte()
        head, sealed = c.pointer(sentinel), c.pointer(sentinel)
        head_len, sealed_len = c.c_size_t(77), c.c_size_t(88)
        outputs = (
            c.byref(head),
            c.byref(head_len),
            c.byref(sealed),
            c.byref(sealed_len),
        )
        assert writer(*inputs, *outputs) == code
        assert c.cast(head, handle).value == c.addressof(sentinel)
        assert c.cast(sealed, handle).value == c.addressof(sentinel)
        assert (head_len.value, sealed_len.value) == (77, 88)

    free = bind("free", None, handle)
    password = handle()
    assert secure_copy(octets(b"pw\x00"), 3, c.byref(password)) == 0 and password.value
    resources.callback(secure_destroy, password)
    message, aad = octets(b"abc"), octets(b"AD")
    check_envelope_error(-1, encrypt_pw, None, password, params, message, 3, None, 2)
    head, head_len, sealed, sealed_len = u8p(), c.c_size_t(), u8p(), c.c_size_t()
    args = (c.byref(head), c.byref(head_len), c.byref(sealed), c.byref(sealed_len))
    assert encrypt_pw(None, password, params, message, 3, aad, 2, *args) == 0
    resources.callback(free, head)
    assert c.cast(head, handle).value != c.cast(sealed, handle).value
    resources.callback(free, sealed)
    assert head and sealed and (head_len.value, sealed_len.value) == (108, 19)
    envelope = (head, head_len.value, sealed, sealed_len.value)
    sentinel = c.c_ubyte()
    rejected, rejected_len = c.pointer(sentinel), c.c_size_t(99)
    rejected_out = (c.byref(rejected), c.byref(rejected_len))
    assert decrypt_pw(None, password, *envelope, octets(b"AE"), 2, *rejected_out) == -5
    assert c.cast(rejected, handle).value == c.addressof(sentinel)
    assert rejected_len.value == 99
    plain, plain_len = u8p(), c.c_size_t()
    out = (c.byref(plain), c.byref(plain_len))
    assert decrypt_pw(None, password, *envelope, aad, 2, *out) == 0
    resources.callback(free, plain)
    assert plain and plain_len.value == len(message)
    assert bytes(plain[: plain_len.value]) == b"abc"
    # Historical ML-KEM-768 recipient envelopes are read, never written.
    encrypt_v2 = bind(
        "encrypt_pq_v2", c.c_int, handle, handle, c.c_int, c.c_int, *envelope_args
    )
    encrypt_v1 = bind("encrypt_pq", c.c_int, handle, handle, *envelope_args)
    encrypt_fs = bind("encrypt_pq_fs", c.c_int, handle, handle, c.c_int, *envelope_args)
    check_envelope_error(-13, encrypt_v2, None, None, 1, 0, message, 3, aad, 2)
    check_envelope_error(-13, encrypt_v1, None, None, message, 3, aad, 2)
    check_envelope_error(-13, encrypt_fs, None, None, 1, message, 3, aad, 2)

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

    inspect = bind("inspect_header", c.c_int, *byte_span, c.POINTER(HeaderInfo))
    info = HeaderInfo(-7, -7, -7, 7, 7, 7)
    before = bytes(info)
    assert inspect(head, 7, c.byref(info)) == -4 and bytes(info) == before
    assert inspect(head, head_len.value, c.byref(info)) == 0
    assert (info.version, info.mode, info.aead) == (1, 2, 1)
    assert (info.memory, info.passes, info.lanes) == (19456, 2, 1)
    assert inspect(head, 107, c.byref(info)) == -4
    assert (info.version, info.mode, info.aead) == (1, 2, 1)
    assert (info.memory, info.passes, info.lanes) == (0, 0, 0)
    assert inspect(head, head_len.value, None) == -1

    enc_file = bind(
        "encrypt_file_password",
        c.c_int,
        handle,
        handle,
        handle,
        c.c_char_p,
        c.c_char_p,
        *byte_span,
    )
    dec_file = bind(
        "decrypt_file_password",
        c.c_int,
        handle,
        handle,
        c.c_char_p,
        c.c_char_p,
        *byte_span,
    )
    source, sealed_file, restored = (work / n for n in ("in.bin", "in.zsdk", "out.bin"))
    source.write_bytes(bytes(range(256)) * 20)
    paths = [os.fsencode(x) for x in (source, sealed_file, restored)]
    secret_file = handle()
    assert secure_copy(octets(b"file-pw"), 7, c.byref(secret_file)) == 0
    assert secret_file.value
    resources.callback(secure_destroy, secret_file)
    assert enc_file(None, secret_file, params, paths[0], paths[1], aad, 2) == 0
    assert sealed_file.stat().st_size == 108 + 5120 + 16
    # No plaintext or temporary output may survive a rejected envelope.
    encoded_file = sealed_file.read_bytes()
    damaged = work / "damaged.zsdk"
    for content, error in (
        (encoded_file[:107], -4),
        (encoded_file[: 108 + 15], -4),
        (encoded_file[:-1] + bytes([encoded_file[-1] ^ 1]), -5),
    ):
        damaged.write_bytes(content)
        before_files = set(work.iterdir())
        assert (
            dec_file(None, secret_file, os.fsencode(damaged), paths[2], aad, 2) == error
        )
        assert set(work.iterdir()) == before_files and not restored.exists()
    assert dec_file(None, secret_file, paths[1], paths[2], aad, 2) == 0
    assert restored.read_bytes() == source.read_bytes()
    # Unlike 2.0.3, an existing output is preserved rather than replaced.
    restored.write_bytes(b"keep existing output")
    assert dec_file(None, secret_file, paths[1], paths[2], aad, 2) == -3
    assert restored.read_bytes() == b"keep existing output"
    enc_file_pq = bind(
        "encrypt_file_pq", c.c_int, handle, handle, c.c_char_p, c.c_char_p, *byte_span
    )
    pq_output = work / "unsupported.zsdk"
    assert enc_file_pq(None, None, paths[0], os.fsencode(pq_output), aad, 2) == -13
    assert not pq_output.exists()

    # Stream and callback writers need ML-KEM-768; their readers need 2.0.3
    # input and are compared with that runtime outside this test.
    init_encrypt = bind(
        "stream_pq_init_encrypt",
        c.c_int,
        handle,
        handle,
        *byte_span,
        *byte_output,
        slot,
    )
    state = handle(0x1000)
    stream_header, stream_len = c.pointer(sentinel), c.c_size_t(77)
    stream_out = (c.byref(stream_header), c.byref(stream_len), c.byref(state))
    assert init_encrypt(None, None, aad, 2, *stream_out) == -13
    assert c.cast(stream_header, handle).value == c.addressof(sentinel)
    assert stream_len.value == 77 and state.value == 0x1000
    chunk_encrypt = bind(
        "stream_chunk_encrypt",
        c.c_int,
        handle,
        c.c_int,
        *byte_span,
        *byte_span,
        *byte_span,
        c.POINTER(c.c_size_t),
    )
    chunk = octets(b"output")
    assert (
        chunk_encrypt(
            None, 0, message, 3, aad, 2, chunk, len(chunk), c.byref(stream_len)
        )
        == -1
    )
    assert bytes(chunk) == b"output" and stream_len.value == 77
    assert bind("stream_rekey", c.c_int, handle)(None) == -1
    bind("stream_state_destroy", None, handle)(None)
    init_stream = bind(
        "stream_pq_init_decrypt", c.c_int, handle, handle, *byte_span, *byte_span, slot
    )
    assert init_stream(None, None, octets(b"x"), 1, None, 0, c.byref(state)) == -1
    assert state.value == 0x1000
    io_fn = c.CFUNCTYPE(c.c_int64, handle, *byte_span)
    callback_args = (handle, handle, io_fn, handle, io_fn, handle, *byte_span)
    encrypt_cb = bind("encrypt_stream_pq", c.c_int, *callback_args)
    decrypt_cb = bind("decrypt_stream_pq", c.c_int, *callback_args)
    null_callbacks = (None, None, io_fn(), None, io_fn(), None, None, 0)
    assert encrypt_cb(*null_callbacks) == -13
    assert decrypt_cb(*null_callbacks) == -1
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
