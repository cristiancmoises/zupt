# Rust migration compatibility gates

These are acceptance contracts, not a record of successful runs. Record the
exact source revision, command, exit status and artifact digest for each run.
A skipped or unexecuted required consumer check leaves that consumer unqualified.
Historical signed C releases retain their original provenance.

## Archive engine and CLI

Downstream consumers: the in-tree C ABI SDK, Qt GUI, package builders and
`zupt-web` CLI adapter. Android's candidate native decoder uses selected Rust
codec modules. The independent `libvuptsdk` candidate links the Rust base profile;
its existing release and full SDK bindings remain separate consumers.

Dependency evidence: `rust/sdk/Cargo.toml`, `rust/gui/src/discovery.rs`, the
`app.py` subprocess calls in `zupt-web`, and the source/version records in each
consumer repository. Recheck those records whenever a source pin changes.

Regression acceptance commands:

```sh
make WITH_SDK=0 WITH_PQBOX=0 check
make test-rust-format
```

Changes to keys, envelopes or archives require both independent C-to-Rust
legacy restores and Rust-to-C restores for shared formats. New ML-KEM-1024
envelopes must be rejected by readers that do not support them, without partial
plaintext publication. Native suite IDs 7/8 and version-2 keys must not be
silently mapped to ML-KEM-768. Preserve explicit legacy format selection.

New encrypted archives use version 1.7 with private decoded checksums and
version-specific keys; plain archives remain version 1.6. Run
`python3 -B rust/format/tests/archive_privacy.py "$RUST_CLI" --reference "$LEGACY_CLI"`
against both a trusted C reader and the previous Rust 1.6 reader. Require exact
legacy restoration, rejection by old readers, mandatory AIT, rejection of mixed
record versions and mutation failures without plaintext publication. Rewriting
all framing to 1.6, even with a recomputed legacy AIT, must fail frame
authentication. The password writer test independently checks HKDF, AIT,
frame HMAC, AES-CTR and decoded checksums with Python/OpenSSL.

## Media vault acceptance

Run the CLI vault integration and unit tests with the locked, offline
`rust/format` manifest, then `make check-gui` with the matching CLI. Verify
that a wrong credential or a modified catalog yields no listing and that
a corrupt requested member yields no frame. Check flat, deduplicated and
solid layouts with password and recipient credentials.

Run `make check-vault` with Qt Multimedia and FFmpeg. Inspect the header, gallery,
GIF, animated WebP, MP4 and WebM captures in the printed workspace.
Require ten thumbnails, frame changes for both animations and advancing
video playback. Check pause and seeking on each target. Close the gallery during
a read, reopen a different archive, and verify lock on minimize, Esc and
window close. Check that the output directory stays empty. Capture only
synthetic material from the running desktop on the target platform.

Run `make bench-gui` for the [desktop performance and privacy checks](gui/README.md#benchmark-the-gui-and-check-vault-privacy).
Retain the measurement report, build identifiers and platform details.
Use approved p95 limits for comparable hosts. Fail on missing samples,
credentials or synthetic filenames in captured diagnostics, blank preview
frames, failed controls, unexpected output files or a changed archive.
A skipped platform or missing formal proof remains a release blocker.

## In-tree SDK and GUI

Downstream consumers: C ABI callers, Python CFFI users and packaged applications.
Dependency evidence: `sdk/include/zuptsdk.h`, `sdk/zuptsdk.map`,
`sdk/bindings/python/zuptsdk.py`, `rust/gui/src/discovery.rs` and `gui/install.sh`.

Regression acceptance commands:

```sh
make test-rust-sdk
cargo test --locked --offline --manifest-path rust/sdk/Cargo.toml --all-features --lib
make sdk-verify-symbols
python3 -m unittest discover -s sdk/tests -p test_python_loader.py -v
ZUPTSDK_LIBRARY="${RUST_SDK_LIBRARY:?select the built Rust SDK}" python3 -B sdk/tests/test_python.py
make check-gui
```

Run native Linux, macOS and Windows jobs for a changed ABI or platform adapter.
Check original symbol versions and Windows ordinals, allocator ownership,
error handling, actual Qt signals and installed CLI/GUI identity. A Rust GUI
with a selected C backend does not satisfy the migration contract.

**SDK-MEM-01** covers rejected sizes, the 1 and 65,536 byte boundaries,
embedded zero bytes and independent storage. Run the Rust memory tests in
the default, base, preview and combined configurations. The base profile
takes precedence when Cargo unifies both features. Only the standalone
preview preserves the caller's handle slot on a failed creation.
The isolated `tests/test_sdk_secure_storage.py` process installs an allocator
before the first SDK call. Deny the backing allocation and then the handle
allocation. Require balanced frees and zeroed backing storage, including
alignment padding, on rollback and normal destruction. Reject zero and
65,537 bytes before calling the allocator.

On Linux, run `make test-rust-sdk` without `CAP_IPC_LOCK`. Each isolated
storage test temporarily sets its own soft `RLIMIT_MEMLOCK` to zero.
Require a failed copy, no handle allocation, one wiped allocation returned
and the correct output slot for each ABI. Restore the limit and require
a successful retry. A privileged skip leaves this check outstanding.

**SDK-ABI-02** checks the detached and file APIs, error codes and untouched
outputs. A truncated header, short tag or modified tag must leave no output
or staging file. A valid retry must restore the original bytes. On Linux,
`make test-rust-sdk-fields` runs the native preview
through `tests/test_native_sdk_preview.py`. Run the same script against
the native macOS and Windows builds with Python assertions enabled.

## Independent libvuptsdk

The independently versioned `libvuptsdk-base` has SONAME 2 and extra extraction
policy setters. The in-tree `libzuptsdk` ABI 1 is not a replacement by renaming.
The frozen full SDK `easy_*` API is a separate compatibility surface used by its
Python, Node, Go and Rust bindings.

Dependency evidence: `libvuptsdk/UPSTREAM.json`, its public headers, export maps,
build rules and binding loaders. Preserve the 16 GiB default extraction limit,
configurable lower limits, explicit legacy-no-AIT permission and allocator
contracts when replacing its engine.

The optional `libvuptsdk-base` Cargo feature supplies the independent base
version and policy setters. It leaves the default in-tree SDK ABI unchanged.
The trusted legacy reader accepts missing integrity trailers only on historical
1.0–1.4 layouts. This deliberately rejects stripped modern archives even when
the old C base reader's legacy opt-in would accept them. Present invalid
trailers must fail; opting in does not authenticate historical metadata.

Core profile acceptance on Linux, macOS and Windows:

```sh
cargo test --locked --offline --manifest-path rust/sdk/Cargo.toml --features libvuptsdk-base --all-targets
cargo clippy --locked --offline --manifest-path rust/sdk/Cargo.toml --features libvuptsdk-base --all-targets -- -D warnings
```

These unit checks do not establish the downstream SONAME, 57 versioned exports,
allocator contract or compatibility of the full SDK's additional entry points.
On Linux, `make test-rust-sdk-base` builds the base profile separately, checks
the original ELF symbol map and SONAME, and runs shared and static C callers
with a counted allocator. It also runs as part of `make test-rust-sdk`.

The optional `full-sdk-fields` feature supplies an isolated Linux field preview,
`libvuptsdk-fields-preview.so.0`. The preview exports the two `easy_*_field`
functions, the two `easy_*_password` buffer functions, `zuptsdk_easy_derive_key`,
`zuptsdk_easy_random_salt`, `zuptsdk_easy_keygen`, `zuptsdk_easy_encrypt`,
`zuptsdk_easy_decrypt`, `zuptsdk_easy_encrypt_file`, `zuptsdk_easy_decrypt_file`,
`zuptsdk_free`, `zuptsdk_set_allocator`, the three `zuptsdk_pubkey_*`
serialization/fingerprint functions, `zuptsdk_pubkey_destroy`,
`zuptsdk_constant_time_compare` and eight functions for generating, saving,
loading, deriving and destroying recipient keys. The preview provides all
68 exports of the historical library with their original symbol versions,
including context creation, destruction and thread-local error details.
Writers that would produce ML-KEM-768 data (`zuptsdk_encrypt_pq`,
`zuptsdk_encrypt_pq_v2`, `zuptsdk_encrypt_pq_fs`, `zuptsdk_encrypt_file_pq`,
`zuptsdk_encrypt_stream_pq` and `zuptsdk_stream_pq_init_encrypt`) return -13;
chunk encryption therefore has no valid state and returns -1.
`zuptsdk_version_string` returns
`0.0.0-rust-preview`, `zuptsdk_strerror` returns the historical SDK error
descriptions, and `zuptsdk_secure_zero` wipes a caller-owned mutable buffer.
The existing Python binding can select this library using `ZUPTSDK_LIBRARY`.
Verify that a fresh thread starts with an empty error detail, a reported failure
sets its detail, and successful context creation preserves the previous error.
Exercise key generation with a live context and destroy both handles.

The field wire format is padded Base64 containing
a 24-byte nonce followed by XChaCha20-Poly1305 ciphertext and a 16-byte tag,
with empty associated data. This symmetric field format is separate from
the CLI's ML-KEM recipient envelopes.

The field key derivation uses raw Argon2id version 0x13 with 256 MiB, three
passes, one lane, a 16-byte salt and a 32-byte result. It does not apply the
archive key expansion. Require independent known-answer checks against the
historical SDK and a separate Argon2id implementation, unchanged archive KDF
vectors, null-argument rejection and unchanged output on failure. Salt generation
uses OS entropy and publishes all 16 bytes only after success. Entropy errors
return an error rather than reproducing the historical process termination.

Password buffers have a distinct format: a little-endian 108-byte header length,
the complete authenticated header, ciphertext and a 16-byte tag. The writer uses
Argon2id with 256 MiB, three passes and four lanes, a 32-byte salt, a 24-byte
nonce, and separate HMAC-SHA3-256 key expansion and key commitment. The reader
limits untrusted KDF parameters to 19,456–262,144 KiB, two or three passes and
one to sixteen lanes before allocating KDF memory. This intentionally refuses
the historical lower-level API's SENSITIVE preset and higher custom budgets;
it preserves the easy API writer's profile. Passwords contain 1–65,536 bytes
before the first NUL. Both output slots remain unchanged on error.

The `zuptsdk_easy_decrypt` compatibility path opens historical ZKEY v1 recipient keys
and ZSDK v2 XChaCha20-Poly1305 buffers. It does not create legacy recipient
keys or ciphertext, or change the CLI ML-KEM-1024 default. Historical v1
headers are read; the v2 suite 2 remains unsupported (-13). The preview limits plaintext
to 64 MiB, rejecting larger buffers with -15 before key I/O or cryptographic
work. Context and commitment failures return -8 and other authentication
failures -7, matching 2.0.3. Successful payloads
use the paired SDK allocator; both output slots stay unchanged on error.
The archive wrapper continues to require an exactly 32-byte wrapped key.

New `zuptsdk_easy_keygen` keys use the CLI's native ZKEY v2 hybrid
ML-KEM-1024/X25519 profile. `zuptsdk_easy_encrypt` accepts only the public
role of this profile. It writes ZSDK v3 buffers with an exact 1,681-byte
header and 1,701-byte total overhead. The native recipient envelope feeds
a separate SDK HKDF domain; XChaCha20-Poly1305 authenticates the length
prefix and entire header, including the independent nonce and mandatory
key commitment. No plaintext checksum is exposed. The reader dispatches
by version, limits plaintext to 64 MiB before key I/O and never falls back
to historical cryptography after a v3 authentication failure. New buffers
share key files with the CLI, not its archive payload format.

Key generation never replaces existing files and preflights both destinations.
For one pinned parent directory, case-equivalent names and ambiguous short
names are rejected. Non-ASCII pairs require distinct safe ASCII extensions
(such as `.pub` and `.key`), otherwise use distinct directories.
It publishes the public file first; any later failure may leave that new
public file behind. It must never publish private bytes through a public-path
alias or remove a file installed by another actor.

The recipient file wrappers share the buffer wire formats: new ZSDK v3 output
and historical v2/current v3 input. The preview's 64 MiB plaintext limit also
applies to files; it is not an unlimited or streaming implementation. The
historical C implementation reads the whole file despite its Python binding's
streaming description. File inputs, recipient selection and the output parent
are resolved before callbacks can change caller strings or the working directory.
Callbacks run synchronously without a cancellation return: start is
`(0, input_bytes)` and completion is `(plaintext_bytes, plaintext_bytes)`.
Completion precedes output publication; only a successful return confirms it.

Unlike the historical C overwrite behavior, preview file output uses private
atomic create-new publication. Existing entries and late collisions must remain
unchanged, including hard links and symlinks. Keep the existing trusted staging
directory policy. On Windows, a close failure after the atomic rename can report
an error with the complete new output already installed; preserve that output.
Do not promise a coherent input snapshot against concurrent same-size writers.

Native encrypted archives through version 1.6 expose plaintext block checksums.
Version 1.7 moves these checksums inside authenticated ciphertext, with separate
keys and strict version checks. Size, codec and deduplication structure remain
observable. Do not substitute an archive for the v3 buffer format or claim
whole-application confidentiality from these tests.

The historical public-key serialization accepts exactly 1,216 raw bytes and
preserves arbitrary values without asserting KEM validity. These opaque handles
are rejected by recipient cryptographic operations; native ML-KEM-1024 easy key
files retain their separate format. Import owns a copy allocated with the caller
hooks, and the paired destructor wipes the whole handle before freeing it.
The legacy fingerprint is SHA3-256 over the historical domain label and raw
bytes. It uses no scratch allocation, unlike the historical C implementation.
Buffer comparison uses the existing constant-time primitive; functional tests
do not constitute a timing proof.

Field preview acceptance commands:

```sh
make test-rust-sdk-fields
cargo test --locked --offline --manifest-path rust/format/Cargo.toml --features full-sdk-fields --lib field
cargo test --locked --offline --manifest-path rust/format/Cargo.toml --features full-sdk-fields --lib pq::sdk::
cargo test --locked --offline --manifest-path rust/sdk/Cargo.toml --features full-sdk-fields --all-targets
```

Also run `tests/full_sdk_field_contract.py` and `tests/full_sdk_kdf_contract.py`
in the independent SDK repository with
`--candidate "$RUST_FIELD_LIBRARY" --sodium "$SODIUM_LIBRARY"`. They check the
pinned historical SDK and the candidate against independent AEAD and Argon2id
implementations. Also run `tests/full_sdk_password_contract.py` with the same
candidate and sodium arguments plus `--argon2 "$ARGON2_LIBRARY"`. Require
bidirectional password blobs, independent KDF/key-schedule/AEAD results, exact
writer parameters, authenticated empty and binary plaintext, cost limits and
password-length boundaries. The header, commitment and ciphertext mutation
cases must never publish unauthenticated plaintext.
Run `tests/full_sdk_pq_read_contract.py --candidate "$RUST_FIELD_LIBRARY"`
in the independent SDK repository. It creates temporary recipient keys and
blobs with the digest-pinned historical C runtime and compares arbitrary
plaintext sizes, malformed keys and authenticated-field mutations. Require
unchanged input and output slots on failure and preserve the archive-length
checks. Generated private keys must remain outside published artifacts.
Run `tests/full_sdk_mlkem1024_contract.py` in the independent SDK repository
with `--candidate "$RUST_FIELD_LIBRARY" --cli "$RUST_ZUPT" --openssl "$OPENSSL"`
and `--sodium "$SODIUM_LIBRARY"`. Require OpenSSL ML-KEM-1024, libsodium
X25519/XChaCha20-Poly1305 and independent Python HKDF results in both directions,
CLI key-file interoperability, native-version/role enforcement, unchanged
failed outputs, no-overwrite key publication and pre-I/O resource limits.
Run `tests/full_sdk_file_contract.py` in the independent SDK repository with
`--candidate "$RUST_FIELD_LIBRARY" --openssl "$OPENSSL" --sodium "$SODIUM_LIBRARY"`
and `--legacy-fixtures "$C_FILE_FIXTURES" --work-dir "$NEW_PRIVATE_TEST_DIRECTORY"`.
Generate the legacy fixtures separately with that script's `--emit-legacy`
mode and the digest-pinned C runtime. Require independent v3 crypto, real C v2
file restoration, exact callback counts/units on success and failure, caller
userdata preservation, callback reentrancy, mutable caller strings, changed cwd,
renamed output parents, late destination collisions and size-limit enforcement.
Require known-answer vectors, malformed and tampered input rejection, entropy
failure handling, paired custom allocation, allocation failures and unchanged
output slots on failure. The preview requires canonical Base64 and preserves
output slots even on allocation failure; these are deliberate differences
from historical decoder permissiveness and late allocation-failure behavior.
Run `tests/full_sdk_pubkey_contract.py` in the independent SDK repository,
first without arguments against the pinned historical C runtime and then with
`--candidate "$RUST_FIELD_LIBRARY"` in a separate process. Require independent
Python/hashlib fingerprints, owned input copies, exact capacity reporting,
canaries, null/error output preservation and comparator results. Reject native
1,600/1,616-byte encodings in this legacy-only interface. The linked C allocator
caller separately verifies paired allocation, denied allocation and complete
handle wiping.
On macOS and Windows run `python3 -B tests/test_native_sdk_preview.py` with
the native linker available. It links a shared library, checks its exports,
and exercises key generation, private save/load, public derivation and a
legacy fingerprint through the loaded library. On x86-64 Linux,
`make test-rust-sdk-fields` compares the exported Rust comparator with the
generated Jasmin routine for equal 32-byte MACs and all single-byte changes
to a fixed MAC.

The lower-level readers, `zuptsdk_inspect_header`, the detached password
envelope, the file variants and both stream forms must match the
digest-pinned 2.0.3 runtime. Require bidirectional detached password
envelopes with associated data; v1 and v2 recipient reads with associated
data and both forward-secrecy flags, including v1 headers whose reserved
bytes hold the historical writer's uninitialized memory; identical error
codes across header, commitment, context and payload mutations; the measured
`inspect_header` boundaries; historical file restoration with private
create-new output; and chunk streams with explicit rekeys, length-field
boundaries, unchanged state after failure and FINAL closure. Pin the stream
key schedule with independent HMAC-SHA3-256 vectors. Run
`tests/full_sdk_lowlevel_contract.py --candidate "$RUST_FIELD_LIBRARY"` in the
independent SDK repository, optionally with `--work-dir` naming a new private
directory. It compares each result with the pinned runtime and asserts the
deliberate differences it lists. `tests/full_sdk_pq_read_contract.py` expects
the same -8 and -7 classes as the pinned runtime.

Acceptance commands in that repository:

```sh
make test
make test-asan
make test-proof
make test-package
ZUPT="$RUST_ZUPT" make dist
```

Also require bidirectional archive fixtures between the new backend and the
independent old implementation. A self-roundtrip alone is insufficient.
Proof results apply only to the definitions and assumptions actually checked.

## Web consumer

Dependency evidence: `zupt-web/app.py`, `build-zupt.sh`, `Dockerfile` and its
vendored-source manifest. Preserve HTTP behavior, CLI exit codes, password
file-descriptor transport and the non-root, read-only container runtime.

Acceptance commands in that repository:

```sh
python3 -m unittest discover -s tests -v
shellcheck setup.sh build-zupt.sh
./build-zupt.sh --verify-only
docker compose config --quiet
python3 tests/container_http_smoke.py --base-url http://127.0.0.1:8181 --expected-cli-version "$RUST_CLI_VERSION"
python3 tests/live_smoke.py --base-url http://127.0.0.1:8181 --expected-cli-version "$RUST_CLI_VERSION"
```

Qualify the image built from the exact reviewed Rust source. Test new keys and
legacy ML-KEM-768 archives; update advertised PQ capabilities to match the CLI.

## Android consumer

Dependency evidence: `zupt-android/SPEC.md`, `app/src/main/jni/Android.mk` and
`app/src/main/java/co/securityops/zupt/core/archive/ArchiveInput.kt`.
The Kotlin Android format, desktop-format reader and native VaptVupt decoder
are distinct compatibility surfaces. Android's existing ZUP3 key suites must
not be reinterpreted as desktop ML-KEM-1024 keys.

Acceptance commands in that repository:

```sh
python3 -m unittest discover -s ci -v
./gradlew --no-daemon --max-workers=2 --no-build-cache --rerun-tasks -Pandroid.builder.sdkDownload=false :app:testDebugUnitTest :app:testReleaseUnitTest :app:lintDebug :app:lintRelease :app:assembleDebug :app:assembleRelease :app:bundleRelease :app:assembleDebugAndroidTest
python3 ci/android_device_tests.py --api 26
python3 ci/android_device_tests.py --api 36
```

Require Rust-produced fixtures for every supported desktop codec, malformed and
truncated inputs, and explicit rejection of unsupported encryption/layouts.
Actual device tests must exercise native decoding for all supported ABIs and
retain 16 KiB page alignment checks. JVM bounds tests do not qualify JNI decoding.

## Propagation and release

Run `make audit-vendor` on a complete checkout before building release
artifacts. CI and `make release-check` require an exact inventory of the
regular files under `rust/vendor` and `rust/gui/vendor`. Each tree has its
own `SOURCE-SHA256SUMS` covering all other files, including patch notes
and `UPSTREAM-SHA256SUMS`. The upstream hashes identify the original
packages. Review each local change against its source before updating the
corresponding file hashes. A passing inventory check alone cannot establish
the origin or safety of a dependency.

An externally visible engine, format, ABI or CLI change requires the affected
consumer commands above. An internal change may omit a consumer only with
documented dependency evidence showing that its contract is unaffected.
Changing a dependency or source pin invalidates earlier artifact qualification.
Unverified dependency edges require the related consumer checks before an
all-green verdict. Build recipes, interface stubs and source scans alone do not
establish a complete Rust migration or authorize a release.
