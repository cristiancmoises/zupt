# libzuptsdk

Public C ABI for the [ZUPT](https://github.com/cristiancmoises/zupt) backup compression library.

Provides post-quantum encrypted compression as a stable, embeddable shared library, independent of the `zupt` CLI. The default implementation uses the Rust archive engine and bundled, pinned Rust cryptography dependencies; it does not invoke the C CLI.

- **Version:** 1.0.0
- **Licenses:** see [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md), the source headers, and installed dependency notices. The Rust and C implementations use different dependency sets.
- **ABI:** Stable across 1.x; ELF exports retain their individual version tags
- **Public header:** C99, usable from C++17; Rust implementation with Linux, macOS and Windows adapters, retained C11 reference implementation

This in-tree compatibility SDK is named **libzuptsdk**. It is not the separately
packaged **libvuptsdk** dependency used by the CLI's optional `WITH_SDK=1`
integration. Running `make sdk` builds `libzuptsdk` from this repository; it does
not enable an external provider. The Rust CLI implements its supported recipient formats and Argon2id directly; the retained C CLI needs `IMPLEMENTATION=c WITH_SDK=1` for libvuptsdk-backed features.

## Rust implementation scope

The Rust SDK preserves the `ZUPTSDK_1.0` symbol set and public structures.
`make sdk-verify-symbols` checks the exported ABI; `make test-rust-sdk` tests
callbacks, buffer ownership, errors, disk images, progress and secure buffers.
Builds use `--locked --offline`; `make sdk-install` includes the original
bundled-crate license files. No provider library is downloaded during a build.

Native Make builds produce Linux ELF and macOS dylib/static libraries. The
[Windows MSVC script](../INSTALL.md#native-windows-development-build) produces
a DLL, import library and static library with the same 56 public entry points.
Its callback interface stages data rather than implementing an incremental decoder. The v1 extraction calls do not take
an options argument, so their Rust implementation enforces a 16 GiB default
maximum decompressed size. Password writes retain the SDK's PBKDF2 format;
the Rust CLI's default Argon2id choice does not change that ABI behavior.
Native Windows product verification and broader platform/release qualification remain unfinished.

Rust key generation now emits version 2 native keys. Archives encrypted to these
keys require an updated reader. Loading an old version 1 key preserves its
ML-KEM-768 archive profile; key bytes cannot be upgraded in place. The C ABI
signatures are unchanged. See [PQ format and migration](../THREAT_MODEL.md#current-rust-native-pq-profile).


### Historical full SDK field preview

On Linux, `make rust-sdk-fields` builds `libvuptsdk-fields-preview.so.0`.
To use the original Python ctypes binding, set `ZUPTSDK_LIBRARY` to the
absolute path of this shared library before importing `vuptsdk`. Its
`version()` returns `0.0.0-rust-preview`. The separate SONAME and version
identify the partial Rust ABI. `zuptsdk_strerror` returns the historical full
SDK's static error descriptions. `zuptsdk_secure_zero` wipes the requested
byte count, including bytes after an embedded NUL.

Enable the corresponding Cargo feature with `full-sdk-fields`. The preview
exports the historical `zuptsdk_easy_encrypt_field`, `zuptsdk_easy_decrypt_field`,
`zuptsdk_set_allocator` and `zuptsdk_free` functions. Install allocator hooks
before use and release both successful field outputs with `zuptsdk_free`.
The preview preserves the caller’s output pointer on every failure, including
allocation failure. The historical library could clear it on a late allocation
failure.

Two more exports operate on caller-provided buffers. `zuptsdk_easy_random_salt`
writes 16 bytes of operating-system randomness. `zuptsdk_easy_derive_key`
writes the 32-byte raw Argon2id v1.3 result using 256 MiB, three passes and one
lane. It reads password bytes through the first NUL. Both functions reject
null arguments with `-1` and preserve the output buffer on failure. Derivation
failure returns `-16`. If entropy is unavailable, the preview returns `-3`. The
historical runtime could terminate the process.

Two binary APIs, `zuptsdk_easy_encrypt_password` and
`zuptsdk_easy_decrypt_password`, take a nonempty C password of up to 65,536
bytes and an explicit input length. Encryption uses the historical 108-byte
ZSDK header, a 32-byte salt and Argon2id at 256 MiB, three passes and **four
lanes**. XChaCha20-Poly1305 authenticates the complete header. Decryption
checks the key commitment and the authentication tag before returning plaintext.
Both APIs return a buffer owned by the configured allocator on success,
including a freeable pointer for an empty plaintext. Release it with
`zuptsdk_free`. On error the output pointer and length retain their input values.

The preview accepts 19,456–262,144 KiB, two or three passes and 1–16 lanes.
It rejects higher-cost envelopes, including the low-level SDK SENSITIVE preset,
before running Argon2id. The historical easy writer always uses the supported
MODERATE preset. The password-blob KDF is distinct from the one-lane field-key
derivation above.

`zuptsdk_easy_keygen(public_path, private_path)` creates a hybrid ML-KEM-1024
and X25519 key pair in the native CLI's ZKEY v2 format. Supply two distinct,
unused paths. The public file has role 0 and is 1,616 bytes. The private file
has role 1 and is 4,816 bytes. Each file is installed with create-new semantics
in its pinned parent directory. The public file is installed first. A later
failure or interruption can leave that public file without a matching private
file. Existing files are preserved. For two names in the same pinned directory,
ASCII names must differ beyond case. The names must omit tildes and trailing
dots or spaces to avoid short-name and normalization aliases. When either
name contains non-ASCII bytes, both must have different ASCII alphanumeric
extensions, such as `ç.pub` and `ç.key`. These conservative checks happen
before key generation. Names in distinct pinned directories can share a suffix.

`zuptsdk_easy_encrypt` takes this public file and produces a ZSDK v3 binary
buffer. Its little-endian 32-bit prefix gives the 1,681-byte header length.
The header contains `ZSDK`, version 3, recipient mode 1, AEAD 1, reserved 0,
the 1,617-byte native suite-7 envelope, a fresh 24-byte nonce and a 32-byte
key commitment. The envelope combines FIPS 203 ML-KEM-1024 and X25519 and
binds the recipient public key. Its complete 64-byte native derived secret is
the input to HKDF-SHA3-256 with ASCII salt `ZUPTSDK-v3/hybrid1024-buffer`,
empty info and 32-byte output. Two more HKDF-SHA3-256 calls take this output
as input with empty info and the respective ASCII salts `ZUPTSDK-v1/aead-key`
and `ZUPTSDK-v1/key-commitment`. All labels omit the NUL terminator.
XChaCha20-Poly1305 authenticates the prefix and full header as associated
data. Ciphertext and the 16-byte tag follow. The wire overhead is 1,701 bytes.

`zuptsdk_easy_decrypt` accepts these v3 buffers with the matching private
file. It also reads the historical 2.1.5 easy writer's v2 recipient buffers
using a regular 3,686-byte SDK ZKEY v1 role-2 private file. The v2 reader checks
the original recipient context, key commitment, full 1,408-byte authenticated
header and payload tag. New v3 buffers require a v3-capable reader.

Both recipient formats support up to 64 MiB of plaintext and return `-15`
for larger bodies before opening the key file. Decryption checks the key
commitment before allocating zeroizing temporary storage and verifies the tag
before allocating the caller's output. Recipient authentication failures
return `-7` and preserve both output slots. Release successful buffers,
including empty plaintext, with `zuptsdk_free`.

The file entry points `zuptsdk_easy_encrypt_file` and
`zuptsdk_easy_decrypt_file` use the same recipient buffers. Encryption writes
ZSDK v3. Decryption accepts v3 and the historical v2 XChaCha recipient format.
Both APIs read a regular file into memory, with the same 64 MiB plaintext
limit. A length change observed during the read returns an I/O error.
Concurrent same-length writes can affect the bytes read. On Unix the selected
input may be a symlink to a regular file. Windows requires a regular input
through its existing reparse-point checks.

Supply a new output name. A successful call publishes the complete file from
private staging, with mode 0600 on Unix or a caller-only DACL on Windows.
Unix stages in an owner-controlled or trusted sticky directory on the destination
filesystem. When neither the selected directory nor the temporary directory
can supply that staging area, publication returns an I/O error.
Existing files, symlinks and hard links survive a collision. The 2.1.5 C
library overwrites existing files and buffers the complete input despite the
historical Python streaming description. On Windows, a final handle-close
error after the atomic install can return an I/O error and leave the complete
new output in place.

The optional C callback takes `(uint64_t done, uint64_t total, void *userdata)`
and returns void. It runs synchronously on the calling thread. After a
successful input read it receives `(0, input_file_bytes, userdata)`. Successful
cryptography produces a second call with both counts equal to the plaintext
length, including zero for an empty file. This happens before publication.
The SDK pins the selected key and output directory (or retains their lookup
errors) before the first callback. A callback may reenter the SDK. An input
read or size failure precedes both callbacks, and an authentication failure
produces only the first.

Create an opaque context with `zuptsdk_ctx_create(&ctx)`. It leaves the
output slot untouched on failure. `zuptsdk_ctx_destroy(ctx)` wipes the
handle before returning it to the configured allocator and accepts null.
Keep the installed allocator and its userdata valid until all objects and
buffers allocated with it are released.

`zuptsdk_last_error_detail()` returns a borrowed, NUL-terminated string for
the calling thread. A fresh thread sees an empty string. A failed call that
records a diagnostic replaces it. Successful calls preserve it. Copy the
string before another failure or before the thread exits. Diagnostics include
the Rust source location and a description of the failure.

Pass a live context or null to `zuptsdk_keypair_generate` to create a native
ML-KEM-1024/X25519 keypair. The keypair has its own lifetime.
`zuptsdk_keypair_save_private` and `zuptsdk_keypair_save_public` install each
complete output at a new name. Unix modes are 0600 and 0644 respectively.
Windows uses a caller-only DACL. A collision returns `-3` and preserves the
existing entry. Each save is independent. The staging-directory and Windows
post-install handle-close conditions above apply to these functions too.

`zuptsdk_privkey_load` accepts a validated native ZKEY v2 private file or a
validated historical full-SDK ZKEY v1 private file. `zuptsdk_pubkey_load`
also accepts either family's public file and can derive a public-only handle
from a private file. `zuptsdk_privkey_get_public` derives a separate owned
public handle. The historical public/private file lengths are 1,254/3,686
bytes, including the six-byte header and SHA3-256 checksum. The native
public/private lengths are 1,616/4,816 bytes. These loaders reject the other
ZKEY v1 archive profile, invalid roles, bad checksums and trailing bytes.

Generation, load and public derivation update the caller's handle slot only
on success. Release each handle with its corresponding `zuptsdk_keypair_destroy`,
`zuptsdk_privkey_destroy` or `zuptsdk_pubkey_destroy`. Each destructor accepts
null. The private key material lives in zeroizing Rust storage. The SDK clears
the opaque handle allocation before returning it to the configured allocator.

Validated historical public handles support the 1,216-byte export and
fingerprint below. Native keys have no encoding in that historical API.
Both serialization calls return `-13` for native handles and preserve every
output slot. Historical key handles support reading and public derivation.
New key files and recipient ciphertext use the native profile.

The historical public-key serialization functions accept exactly 1,216 raw
bytes, comprising 1,184 legacy KEM public bytes and 32 X25519 public bytes.
`zuptsdk_pubkey_from_bytes` copies this representation into an opaque handle
using the configured allocator. An import failure preserves the output slot.
Arbitrary values of this length can be stored and fingerprinted. Cryptographic
operations require separately validated recipient keys. The native
ML-KEM-1024 key files used by the easy API have their own encoding.

`zuptsdk_pubkey_to_bytes` writes to caller-owned storage. A short non-null
buffer returns `-10`, leaves the buffer untouched, and writes the required
length to the supplied size slot. A null buffer returns `-1`. The fingerprint
function writes 32 bytes of SHA3-256 over the ASCII label
`ZUPTSDK-v1/pubkey-fingerprint` (no NUL) followed by all 1,216 bytes.
It needs no scratch allocation, including when an allocator hook denies
new requests. Release handles with `zuptsdk_pubkey_destroy`, which wipes
the handle storage before calling the matching free hook.

`zuptsdk_constant_time_compare(a, b, n)` compares two readable ranges of
public length `n` using the existing constant-time comparison primitive. It
returns 0 for equal bytes and 1 for unequal bytes. Empty ranges compare equal,
including null pointers. For nonempty ranges a null pointer or a length above
`isize::MAX` returns 1 without reading either range.

`zuptsdk_secure_buf_create`, `zuptsdk_secure_buf_from_data`,
`zuptsdk_secure_buf_get` and `zuptsdk_secure_buf_destroy` keep the
historical 1–65,536-byte limit and `ZUPTSDK_1.0` symbol versions. Both the
handle and its page-aligned storage come from the installed allocator hooks.
A failed create or copy leaves the caller's slot unchanged. Destroy wipes the
complete storage allocation and the handle before the matching free hook. The
historical runtime continued without locked memory when `mlock` failed; the
preview reports `-2` instead, so a successful handle is always locked.

`zuptsdk_version_check` compares against the preview's own `0.0.0` version
and returns `-15` for any higher request. An incomplete preview therefore
never satisfies a caller that requires a released full SDK.

`zuptsdk_ctx_set_progress_callback` and `zuptsdk_ctx_set_log_callback` store
the callback, user data and, for logging, any level value unchanged, as the
2.0.3 runtime does; a null function clears the callback and a null context
returns `-1`. The in-tree ABI still rejects levels outside 0–3. No preview
operation currently invokes either callback with a context.

The `ZUPTSDK_2.1` metrics exports from the full SDK's `zuptsdk_metrics.h`
keep process-wide counters. As in 2.0.3, no SDK operation records them
implicitly; callers report each operation through `zuptsdk__metrics_record`,
which also invokes the callback installed with `zuptsdk_set_op_log`.
Counter selection, failure classification (`-7` MAC, `-8` commitment, `-20`
fault), wrapping arithmetic and the Prometheus text were checked against the
2.0.3 machine code and runtime. `zuptsdk_metrics_render_prometheus` returns
the text length, or `-1` when the buffer cannot also hold the NUL; a short
buffer still receives a truncated, NUL-terminated prefix. Contrary to the
historical header comment, a null buffer returns `-1`, not the required size.
A null operation name is ignored instead of crashing.

`zuptsdk_password_params_create` accepts the historical presets 1, 2 and 3
(64 MiB/2 passes, 256 MiB/3 passes and 1 GiB/4 passes, all with four lanes).
`zuptsdk_password_params_set_custom` requires at least 19,456 KiB, two
passes and one lane and, like 2.0.3, sets no upper bound; operations that
consume these parameters must apply their own cost limits. Failures leave
the output slot and stored values unchanged. These semantics and the
12-byte handle layout were recovered from the 2.0.3 machine code and DWARF
types and checked against that runtime. An unknown preset is rejected
before allocation. `zuptsdk_build_info` keeps the historical layout but
describes this Rust preview's primitives instead of the 2.1.5 C runtime.

`zuptsdk_encrypt_password` and `zuptsdk_decrypt_password` produce and read
the detached form of the easy password envelope: a 108-byte header and
`ciphertext || tag`. The AEAD covers the caller's associated data followed
by the header; with empty associated data and the MODERATE preset the
result is the easy blob without its length prefix. A null parameter handle
selects MODERATE and a null context is accepted. Plaintext must be non-null
even when empty, and null associated data is accepted only with length 0
(2.0.3 crashed otherwise). Writers are held to the reader's cost bounds of
19,456–262,144 KiB, two or three passes and 1–16 lanes, so the SENSITIVE
preset is rejected with `-1` rather than producing an envelope this reader
refuses. Envelopes interoperate with the 2.0.3 runtime in both directions.

`zuptsdk_decrypt_pq_v2` reads the detached 2.0.3 recipient envelope: a
1,408-byte header and `ciphertext || tag` for a historical ML-KEM-768/X25519
private key. The header context hashes `[1, 2, aead, flag]` and the caller's
associated data, and the AEAD covers that data followed by the header. Both
values of the forward-secrecy flag are read; in 2.0.3 the flag only changes
this domain separation. A request with any other nonzero flag was stored as
1 but derived with the raw value, so 2.0.3 itself cannot open such envelopes,
and neither can this reader. Context and commitment failures return `-8` and
other envelope failures `-7`, as in 2.0.3; the easy reader now reports the
same codes. Only the XChaCha20-Poly1305 suite is supported; suite 2 returns
`-13`. A public key handle returns `-6`. `zuptsdk_encrypt_pq_v2` returns
`-13`: new recipient data is written only for native ML-KEM-1024 keys.

Version 1 envelopes have a 1,312-byte header without the context block. The
hybrid secret alone keys the AEAD, and associated data is bound only by the
AEAD, so a mismatch returns `-7`. `zuptsdk_decrypt_pq` reads version 1 only;
`zuptsdk_decrypt_pq_v2` and the easy reader accept both versions, as in
2.0.3. Readers and error codes were compared with 2.0.3 across 32 mutation
cases. `zuptsdk_encrypt_pq` takes the context first, as the 2.0.3 machine
code and C++ binding do, and returns `-13`.

`zuptsdk_inspect_header` reports unauthenticated header fields, following
rules measured on 2.0.3. Input shorter than 8 bytes or without the `ZSDK`
magic returns `-4` and leaves the output untouched. Otherwise the output is
cleared and the version, mode and AEAD bytes are copied without validation.
Password headers (mode 2) need 108 bytes for the Argon2id costs; recipient
headers (mode 1) need 1,312 bytes for the fingerprint. A shorter header or
another mode returns `-4` with those partial fields, as 2.0.3 did.

The file variants store `header || ciphertext || tag` without a length
prefix, as 2.0.3 did: `zuptsdk_encrypt_file_password` and
`zuptsdk_decrypt_file_password` use the 108-byte password header and
`zuptsdk_decrypt_file_pq` reads version 1 recipient files. Inputs are read
from regular files of at most 64 MiB of plaintext plus the envelope.
Outputs are created privately and atomically and never replace an existing
entry, which returns `-3`; 2.0.3 created world-readable files and
overwrote existing ones. `zuptsdk_encrypt_file_pq` returns `-13`. Files
written by 2.0.3 decrypt in both directions where writing is supported.

Security note on historical version 1 envelopes: the 2.0.3 version 1
writer left uninitialized heap memory in header bytes 1152–1247, which
are stored in clear. In observed envelopes of 1,000 bytes or more these
bytes held process addresses. The reader accepts them because the AEAD
authenticates the header, but such envelopes may disclose memory contents of
the process that wrote them. Version 2 envelopes kept these bytes zero.

The chunked stream readers follow the 2.0.3 construction recovered from its
machine code. A 1,456-byte stream header is a version 2 recipient envelope
around a 32-byte seed, opened with associated data
`"ZUPTSDK-v2/stream-init|" || caller data`. HKDF-SHA3-256 expands the seed
into a key and a 24-byte base nonce. Each chunk is `u32_le(len) || tag ||
ciphertext || mac`; its nonce XORs the little-endian counter into the last
eight base-nonce bytes, its associated data is the caller's data, the tag and
the counter, and after every chunk the counter advances and the key is
replaced. `zuptsdk_stream_rekey` replaces the key without advancing the
counter. Failures leave the stream unchanged, bytes after a chunk are
ignored, and a FINAL chunk closes it. Error codes match 2.0.3, including
`-21` for a chunk shorter than 21 bytes, a value outside its error table.
Chunk sequences of up to 70,000 bytes with explicit rekeys were compared
with that runtime.

`zuptsdk_decrypt_stream_pq` reads a version 1 envelope through callbacks
in 4,096-byte requests up to the 64 MiB plaintext bound and makes a single
write, including an empty one; 2.0.3 grew its requests with its buffer and
crashed on null callbacks, which return `-1` here. The stream, callback and
`zuptsdk_encrypt_pq_fs` writers return `-13` because they produce
ML-KEM-768 envelopes. Chunk encryption therefore has no valid state and
returns `-1`, as 2.0.3 did for a decryption state.

Fields use canonical padded Base64 of a 24-byte nonce, XChaCha20-Poly1305
ciphertext and a 16-byte tag. The reader accepts canonical fields written by
the historical 2.1.5 runtime distributed as `libvuptsdk.so.2.0.3`.
`make test-rust-sdk-fields` checks the wire vectors, shared-library ABI and a
C caller with a custom allocator. The preview now provides all 68
historical exports; writers that would produce ML-KEM-768 data return `-13`.

## Features

- **Hybrid post-quantum encryption** — new Rust SDK keys use ML-KEM-1024 + X25519; legacy ML-KEM-768 keys remain readable
- **Authenticated encryption** — AES-256-CTR + HMAC-SHA256, PBKDF2-SHA256 KDF
- **Hardware-adaptive compression** — VaptVupt on AVX2/NEON, LZHP elsewhere
- **Streaming I/O** — read/write callbacks for sockets, pipes, encrypted volumes
- **Secure memory** — mlock-backed buffers for passwords and keys, zeroed on destroy
- **Reference implementation** — `IMPLEMENTATION=c` retains the optional Jasmin path for C regression checks
- **Per-context operations** — concurrent calls use distinct contexts; allocator hooks are process-wide
- **Custom allocator hooks** — supply your own malloc/free

## Quick start (C)

```c
#include <zuptsdk.h>

zuptsdk_ctx_t *ctx;
zuptsdk_ctx_create(&ctx);

zuptsdk_secure_buf_t *pw;
zuptsdk_secure_buf_from_data((const uint8_t *)"mypassword", 10, &pw);

uint8_t *archive;
size_t archive_sz;
zuptsdk_compress_buffer(ctx, NULL, "data.bin",
                        my_data, my_data_size,
                        pw, NULL,
                        &archive, &archive_sz);

/* ... store archive somewhere ... */

uint8_t *out;
size_t out_sz;
zuptsdk_extract_buffer(ctx, archive, archive_sz, pw, NULL, &out, &out_sz);

zuptsdk_free(archive);
zuptsdk_free(out);
zuptsdk_secure_buf_destroy(pw);
zuptsdk_ctx_destroy(ctx);
```

Build with `pkg-config`:

```sh
gcc myapp.c $(pkg-config --cflags --libs zuptsdk) -o myapp
```

## Quick start (Python)

The reference binding in `bindings/python/zuptsdk.py` uses CFFI. Native caller
checks pin CFFI and its parser in `tests/requirements.txt`. Put the binding on
Python's import path and build the SDK first. Linux uses `.so` names and macOS
uses `.dylib` names, including the repository's `sdk/build` output directory.
On Windows, place `zuptsdk.dll` next to the binding or set `ZUPTSDK_LIBRARY` to
its absolute path (for example, the MSVC build's `bin/zuptsdk.dll`). Windows
default discovery does not search the current directory. An explicit
`ZUPTSDK_LIBRARY` must identify the Rust SDK. During automatic discovery the binding skips candidates that lack the Rust identity and continues the search.

```python
import zuptsdk

with zuptsdk.Context() as ctx:
    archive = ctx.compress_buffer(b"hello world",
                                   name="hello.txt",
                                   password=b"secret")

    data = ctx.extract_buffer(archive, password=b"secret")
    assert data == b"hello world"
```

Post-quantum mode:

```python
with zuptsdk.Context() as ctx:
    kp = ctx.generate_keypair()
    kp.save("/tmp/mykey")  # writes mykey.key (priv, 0600) + mykey.pub (pub, 0644)

    archive = ctx.compress_buffer(b"secret data",
                                   name="s.txt",
                                   public_key=kp.public)

    data = ctx.extract_buffer(archive, private_key=kp.private)
```

## Build & install

```sh
git clone https://github.com/cristiancmoises/zupt
cd zupt
make            # builds the Rust CLI on Linux/macOS (Rust/Cargo >= 1.93)
make sdk        # builds libzuptsdk.so.1.0.0 + libzuptsdk.a + zuptsdk.pc
make sdk-test   # SDK runtime tests and focused regression groups
sudo make sdk-install PREFIX=/usr/local
```

This SDK is built from source via `make sdk`; the previously vendored prebuilt
`vendor/zuptsdk/libzuptsdk.so` has been removed from the tree. Build output is
written by Cargo below `build/rust/` (`RUST_TARGET_DIR` overrides that location).
Make publishes the selected shared/static libraries, library symlinks and
pkg-config metadata in `sdk/build/` for consumers. macOS builds use `.dylib`
files instead of `.so`. Generated output is excluded from Git and source archives.

### Retained C implementation checks

The remaining C-specific build and fault-injection checks exercise the retained
reference implementation. They do not establish Rust implementation behavior.
Use `make test-rust-sdk` for the native Rust ABI suite, or `make sdk-test` for
both the selected implementation's public roundtrip and the C fault regressions.

With `IMPLEMENTATION=c`, the in-tree SDK shares the CLI's `WITH_JASMIN` selection: on supported x86_64
targets, `WITH_JASMIN=1` enables the checked-in assembly and its C call sites in
both builds. The SDK receives only the assembly-selection macro, without the
CLI's external SDK/PQBOX provider definitions or libraries. The public ABI and
archive format are unchanged.

Assembly selection and symbol references do not establish hardware AES
dispatch. Normal SDK calls do not initialize the internal CPU feature state,
so SDK AES operations retain the portable C path. SDK hardware AES dispatch
is not qualified by these build checks.

### Check SDK build flags

```sh
make test-sdk-build-flags
```

This target is required by `check` and `sdk-test`. Its 25 controls inspect GNU
make recipes for caller `CPPFLAGS`, assembly selection on/off across SDK object
rules, and isolation from external CLI provider flags and libraries. The target
uses dry runs with an x86_64 target model; it does not compile code, execute
assembly, or establish target CPU support.

Test the compiled SDK separately on supported x86_64 targets, cleaning before
each feature profile because make does not track compiler or flag changes as
object dependencies:

```sh
make clean
make IMPLEMENTATION=c CC=gcc WITH_SDK=0 WITH_PQBOX=0 WITH_JASMIN=0 \
  SDK_BUILD_DIR=build/sdk-gcc-c CFLAGS='-O2 -g -Werror' sdk-test sdk-verify-symbols
make clean
make IMPLEMENTATION=c CC=gcc WITH_SDK=0 WITH_PQBOX=0 WITH_JASMIN=1 \
  SDK_BUILD_DIR=build/sdk-gcc-jasmin CFLAGS='-O2 -g -Werror' sdk-test sdk-verify-symbols
```

Repeat with `CC=clang` in a clean checkout to check that compiler. These commands
run the SDK tests and export checks; AES-NI dispatch requires separate evidence.

### Audit the callback interface

Run `make sdk-test-stream-errors` for the focused callback tests. They cover
byte-exact compression/decompression, read errors after partial output,
short/negative callback returns, input lengths greater than the supplied
buffer, close failures, cleanup, and preservation of the first error. A read
callback must return at most `max_bytes`. Stream failures can leave a prefix
with the output callback; callers must discard that output when the operation
returns an error.

The stream interface currently uses temporary files; decompression also buffers
the archive and extracted data in memory. It is not an incremental decoder.
These tests require a libc with `fopencookie` and a linker with `--wrap` support.
They are separate from the optional external `libvuptsdk` integration.

Use a caller-owned private temporary directory (`0700` on POSIX) and trusted
parent directories for SDK operations. `TMPDIR` selects that directory on
POSIX. A process that can replace entries in the chosen temporary parent can
also interfere with later reopen/cleanup operations; exclusive file creation
alone does not protect against that directory owner.

`make sdk-test-temp-paths` checks temporary-name formatting failures and real
directory hierarchies that exceed the internal path buffer. All public callers
reject a failed/truncated name with `ZUPTSDK_ERR_IO` before using that name.
The 26 checks include fixture validation and final allocation cleanup; they
verify foreign-file bytes/identity, output pointers, callbacks and descriptors.
Nested failures also clean up staging files already owned by the operation.
Windows directory-query checks do not constitute native Windows qualification.

`make sdk-test-staging` checks all five public staging paths. It verifies
owner-only mode and close-on-exec under `umask 000`, preservation of existing
regular files/symlinks/hardlinks, descriptor cleanup, and errors from permission
setup, stdio conversion, writing and closing. The staging opener shares the
key-file writer's exclusive creation and Windows protected-DACL construction;
it retains the original handle through stdio conversion.

`make sdk-test-file-reads` checks file sizing, seek/read/close and allocation
failures through the real buffer/file and decompression-stream APIs. A failure
does not publish a buffer or invoke the decompression output callback. The
tests check cleanup, wiping incomplete buffers, first-error preservation when
closing also fails, and valid empty files with a zero-allocation-rejecting
allocator. Returned buffers must still be released with `zuptsdk_free()`.

`make sdk-test-key-ownership` checks generated-key cleanup after allocation
failure and repeated public-key export/destruction. Generated files are owned
by their SDK handles; destroying a loaded key handle never removes the
caller-owned file. Files saved with `zuptsdk_keypair_save_*()` also remain
caller-owned. These POSIX tests preserve bytes and inode identity of colliding
regular files, symlinks and hardlinks. They do not cover every core key-write
failure or native Windows behavior.

`make sdk-test-read-stop` covers 18 key-copy and archive-readback cases. Reads
stop after EOF or error even if `fread` returned a positive byte count. The
output callback receives that prefix once; a read failure remains the reported
cause if delivery or close also fails. A callback's nested failed SDK call must
not replace the outer read diagnostic. Tests check exact delivered bytes,
positive short returns, destination bytes/inode identity and temporary cleanup.
Discard partial callback output whenever the operation returns an error.

`make sdk-test-key-write-errors` runs 74 checks for SDK temporary key generation
and public-key export. Internal creation flags distinguish owned partial files
from failures before creation and from regular-file/symlink/hardlink collisions.
The SDK removes its own failed outputs and preserves the first error even when
close, unlink or a custom allocator changes `errno`. The existing CLI key
writer deliberately retains incomplete or synchronization-uncertain files for
the user to inspect; its signatures, output format and behavior stay unchanged.
These tests exercise POSIX cleanup, not native Windows deletion or DACLs.

Use separate build directories to compare compilers and sanitizers:

```sh
make IMPLEMENTATION=c CC=gcc SDK_BUILD_DIR=build/sdk-gcc CFLAGS='-O2 -g -Werror' sdk-test sdk-verify-symbols
make IMPLEMENTATION=c CC=clang SDK_BUILD_DIR=build/sdk-ubsan \
  CFLAGS='-O1 -g -Werror -fsanitize=undefined -fno-sanitize-recover=all' \
  sdk-test sdk-verify-symbols
```

See the [English audit guide](../docs/USER_GUIDE.md#sdk-callback-tests) and
[instruções em português](../docs/GUIA_USUARIO.pt-BR.md#testes-de-callbacks-do-sdk)
for scope and reproduction details.

The wrapper and application portions are AGPL-3.0-or-later. The library also
incorporates the bundled VaptVupt codec sources identified as
GPL-3.0-or-later, plus the BSD-2-Clause xxHash-derived routines and CC0-1.0
pq-crystals/kyber-derived ML-KEM portions, together with BSD-3-Clause
curve25519-donna-derived X25519 portions. Redistribution of the resulting
shared or static library must preserve all five scopes, `LICENSE-AGPL-3.0`,
`LICENSE-GPL-3.0`, `LICENSE-BSD-2-Clause`, `LICENSE-BSD-3-Clause`,
`LICENSE-CC0-1.0`, `NOTICE`, and `THIRD-PARTY-NOTICES.md`; see `sdk/LICENSE`
for the concise scope notice.

This installs:
- `/usr/local/include/zuptsdk.h`
- `/usr/local/lib/libzuptsdk.so.1.0.0` (with versioned `.so.1` and `.so` symlinks)
- `/usr/local/lib/libzuptsdk.a`
- `/usr/local/lib/pkgconfig/zuptsdk.pc`
- `/usr/local/share/licenses/libzuptsdk/` (all applicable texts and notices)

## Symbol visibility

The shared library exports **only** the 56 documented public symbols, all prefixed with `zuptsdk_`. Internal `zupt_*` and `vv_*` symbols are hidden via a linker version script.

Verify yourself:

```sh
make sdk-verify-symbols
# [sdk-verify] checking exported symbols in sdk/build/libzuptsdk.so.1.0.0
#   PASS: no symbol leakage, all declared symbols exported
```

## ABI stability policy

The 55 original ELF symbols retain the `ZUPTSDK_1.0` tag. The optional `zuptsdk_implementation()` entry carries the `ZUPTSDK_1.1` tag and returns a static string identifying the Rust or C implementation. Both implementations report runtime ABI version 1.0.0.

- **New symbols** in v1.x get added under new tags (`ZUPTSDK_1.1`, ...)
- **Existing symbols** never change signature within v1.x
- **Breaking changes** require a major bump (`libzuptsdk.so.2`)

Do not link against internal `zupt_*` symbols even if you find them in the static archive — they will disappear without notice.

## Thread safety

- Concurrent calls on **distinct contexts** are safe (MT-Safe).
- Concurrent calls on the **same context** are not safe.

Keep a context alive until every active call using it returns. A callback
invoked during that call may use a distinct context. It must leave the active
context alive and unchanged, and avoid starting another operation on it.

For parallel work, create one context per worker thread. Allocator hooks are
global: install them with `zuptsdk_set_allocator()` before any other
`zuptsdk_*` call, and do not change them after first use or concurrently with
SDK operations. Passing NULL to restore libc allocation is also valid only
before first use. Custom hooks must support the application's concurrent calls.
Error details use thread-local storage; internal CPU feature state is shared.

## Memory ownership

Every output pointer documents its destroyer. Always use the documented function (`zuptsdk_free`, `zuptsdk_*_destroy`) to release memory — never bare `free()` — because the library may have been built with a custom allocator.

Function parameter conventions:
- `[in]` — caller owns, library reads only
- `[out]` — caller owns, library writes
- `[in,out]` — caller owns, library reads and writes
- `[transfers]` — ownership moves caller ↔ library
- `[borrowed]` — pointer valid only for the duration of the call

## Error handling

Functions return `int` where 0 = success, negative = `zuptsdk_error_t` code.

```c
int rc = zuptsdk_compress_buffer(...);
if (rc != ZUPTSDK_OK) {
    fprintf(stderr, "%s\n", zuptsdk_strerror(rc));
    fprintf(stderr, "  detail: %s\n", zuptsdk_last_error_detail());
    return rc;
}
```

`zuptsdk_last_error_detail()` returns a thread-local string with file:line context.

## Components

```
sdk/
├── include/zuptsdk.h              # Public C99 header (56 functions, 7 opaque types)
├── src/zuptsdk.c                  # Implementation (wraps zupt internals)
├── zuptsdk.map                    # Linker version script (gates exports)
├── Makefile.sdk                   # Build integration
├── bindings/python/zuptsdk.py     # Python cffi reference bindings
├── tests/test_sdk_roundtrip.c     # C roundtrip suite
└── tests/test_python.py           # Python test suite
```

## License

The built libzuptsdk contains AGPL-3.0-or-later wrapper/application code and
GPL-3.0-or-later bundled codec code; its complete SPDX expression is
**AGPL-3.0-or-later AND GPL-3.0-or-later AND BSD-2-Clause AND BSD-3-Clause AND
CC0-1.0** (see `sdk/LICENSE`).

Redistributors must comply with the applicable terms and preserve all license
texts and notices. Consult the license texts rather than this summary for the
precise source-correspondence and network-use obligations.

## Contact

- Repository: https://github.com/cristiancmoises/zupt
- Project: https://github.com/cristiancmoises/zupt
- Email: sac@securityops.co
