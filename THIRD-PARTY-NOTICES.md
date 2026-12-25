# Third-party and bundled-component notices

This file records bundled source, generated textual source and optional system
dependencies. Preserve it with LICENSE, NOTICE, and the applicable license
texts.

Since 5.2.11 ZUPT is implemented in Rust. The VaptVupt codec is ported to
`rust/format/src/vv*.rs` (GPL-3.0-or-later), the XXH64 routines to
`rust/format/src/checksum.rs` (BSD-2-Clause in addition) and the inverse x86
BCJ filter to `rust/format/src/vv.rs`. Sections below that name `src/` or
`include/` files record the C sources of releases up to 5.2.10, from which
those ports derive. The 5.2.12 decoder port follows VaptVupt codec 2.65.14,
tag `v2.65.14` at commit `10a0e30bb9e29dde6d5fe2e83025ee02cb08cc2e`; the
v1 frame format is unchanged. Since 5.2.12 frames are written by the bundled
VaptVupt Codec 3.0.0 Rust encoder described below. The Jasmin section describes the current
`jasmin/` sources.

Rust CLI and SDK installations include the bundled crates' original license,
copyright, notice and local-patch files in a per-crate `rust/` directory under
their respective installed license directories. The RPM metadata elects MIT
for crates offering MIT or Apache-2.0; the additional Unicode-3.0 terms for
`unicode-ident` and BSD terms for the applicable crates remain included.
Both original alternative license texts are retained in the installation.

## Rust zeroize

The Rust archive writer uses RustCrypto's `zeroize` 1.9.0 to wipe its
deduplication table. The bundled sources, manifest and license texts are in
`rust/vendor/zeroize-1.9.0`. The crate is licensed under Apache-2.0 OR MIT.
The SHA-256 of the upstream crate archive is
`e13c156562582aa81c60cb29407084cdb54c4164760106ab78e6c5b0858cf64e`.

## Bundled VaptVupt codec

The compression codec in src/vv_*.c, src/vaptvupt_api.c,
include/vaptvupt*.h, and include/vv_*.h is bundled as source and licensed
GPL-3.0-or-later.

- Recorded codec release: 2.65.13
- Recorded upstream source commit:
  e30dc9329be7cf9f233b1ac0b1fc9ed31f530391
- Upstream tag: v2.65.13, published at commit
  455ab7b63e668348d184e8a96e2b0c2c734b0562 with a tree identical to the
  recorded source commit
- Standalone upstream: https://git.securityops.co/cristiancmoises/vaptvupt-codec

The previous 2.65.3 integration commit
`59f9ebc59ea13c6edf1d199ca795cdbf00e62226` records the in-tree ANS safe-zone
reserve; earlier commit `a2350dd` records the wrapper defaults. The 2.65.13
refresh preserves those downstream changes, the Darwin/NetBSD secure-wipe
fallback, the BCJ attribution below, and Zupt's XXH64 BSD-2-Clause notice.
The exact standalone source commit above is the provenance anchor for the
prepared source. These are adapted consumer files rather than byte-identical
copies of the canonical release. Zupt retains GPL-3.0-or-later codec notices,
the Darwin/NetBSD secure-wipe fallback, and signed optimal-parser bounds while
integrating the 2.65.13 matcher changes, Huffman root initialization, and
allocation-failure hardening in the ANS4 and Huffman encoders.

The 5.2.10 reader changes share bit consumption in `src/vv_ans.c`
and saturate its buffered-bit count after exhaustion. They retain implicit
zero extension, source-consumption rules and the existing wire grammar.
The refill guard also compares the remaining length by subtraction under
the reader's `p <= l` invariant, avoiding addition overflow at exhausted
positions. A regression uses synthetic counters, not giant source objects.
Initializer and extraction contracts, plus a local table-loop analysis
annotation, are non-executable; count saturation and the refill guard are
executable downstream reader changes. The helper contracts and regressions
record conditional validation of these reader changes, not a proof of the
complete decoder.

The consumer adaptation also changes five sequence-copy guards in
`src/vv_ans.c` to compare the remaining destination length before forming
wide-copy pointers. It preserves the public API, frame grammar and copy-path
selection for valid buffers. These are downstream modifications of the
recorded 2.65.13 source, not a new canonical codec release. The upstream
version, attribution and licensing notices remain unchanged.

The ANS logarithm range fixture includes this adapted C source directly.
It adds no replacement implementation, generated table or runtime dependency;
the helper and codec provenance above remain unchanged. Its formal result
covers selected helper ranges, not caller bounds or complete decoder safety.

The openSUSE and RPM packages declare the current codec as
`bundled(vaptvupt-codec) = 3.0.0`. No compiled codec object or library is
distributed in the source tree or source archive.

## VaptVupt Codec 3.0.0 Rust encoder

ZUPT writes VaptVupt frames with the encoder crates of VaptVupt Codec 3.0.0,
signed tag `v3.0.0` (tag object `8584a8729901ed22f4654215d9219dfd263fe2be`,
commit `82373958ca1729990f249b4f4147110b66168cb3`), from
https://github.com/cristiancmoises/vaptvupt-codec. They are bundled with their
license and notice files under `rust/vendor`:

| Crate | Version | Upstream directory | License |
| --- | --- | --- | --- |
| vaptvupt-encoder | 0.1.0 | `rust/encoder` | Apache-2.0 |
| vaptvupt-decoder | 0.1.0 | `rust/decoder` | Apache-2.0 |
| vaptvupt-xxh64 | 0.1.0 | `rust/xxh64` | BSD-2-Clause (derived from xxHash, Copyright (c) 2012-2021 Yann Collet) |

The sources are byte-identical to the tag. Only the encoder and decoder
manifests change their sibling path dependencies; each `ZUPT-PATCH.md`
records that change. The crates forbid unsafe code.

## Jasmin and textual assembly

Files under `jasmin/` include AGPL-licensed `.jazz` source and textual GNU
assembly `.s`. The assembly is source, not an object file. The five current
production units are generated with Jasmin Compiler 2026.09.0:
`zupt_aes_ctr`, `zupt_aes_ctr4`, `zupt_mac_verify`, `zupt_mlkem_select` and
`zupt_x25519_fe`. Each `.s` header records its corresponding `.jazz` source
path, SHA-256, compiler version, copyright and SPDX identifier.

Earlier snapshots used compiler output with older or incomplete version
records and a hand-written `zupt_aes_ctr4.s`. The 5.2.10 development source
replaces that four-block assembly with generated output from the executable
`zupt_aes_ctr4.jazz`, preserving its license and copyright notices. Those
historical implementations are not retroactively described as generated or
formally verified.

Regeneration uses the external `jasminc` compiler:

- Upstream: https://github.com/jasmin-lang/jasmin
- Compiler license: MIT

The compiler itself is not bundled or redistributed, and neither is EasyCrypt,
which checks the proofs in `jasmin/proofs`. `test-jasmin-source` checks the
exported symbols and relocation-free instruction sections against fresh
generation. Its safety, constant-time and functional-correctness results are
conditional on the documented caller contracts and on the Jasmin library's x86
model; they do not prove the Rust callers or the rest of the application.

## Optional system libraries

The default WITH_SDK=0 WITH_PQBOX=0 build uses the operating system's C runtime,
math and threading libraries and does not bundle a shared library.

WITH_SDK=1 and WITH_PQBOX=1 are opt-in integrations. They use only headers and
libraries supplied by the system/toolchain configuration and fail explicitly
when those dependencies are unavailable:

- libvuptsdk: enables --pq-sdk and the Argon2id-backed SDK path;
- libpqvaptvupt: enables --pq-box.

The former vendor/vuptsdk and vendor/pqvaptvupt header snapshots and all
fallbacks to local precompiled libraries were removed. No download occurs in
make, packaging build, or package checks.

## xxHash-derived source

`src/zupt_xxh.c` and `src/vv_xxh64.c` contain adapted XXH64 routines based on
xxHash by Yann Collet. xxHash is BSD-2-Clause, not public domain. The upstream
copyright, conditions, and disclaimer are preserved in
`LICENSE-BSD-2-Clause`; those obligations apply in addition to the AGPL or GPL
scope identified by each source file.

- Upstream: https://github.com/Cyan4973/xxHash
- Upstream license: https://github.com/Cyan4973/xxHash/blob/dev/LICENSE

## pq-crystals/kyber-derived ML-KEM source

`src/zupt_mlkem.c` contains portions adapted from the pq-crystals/kyber
reference implementation, including its NTT, base multiplication, Montgomery
conversion, and related representation conventions. The upstream project
offers that reference code under either CC0-1.0 or Apache-2.0; ZUPT elects
the CC0-1.0 option for those portions. Local integration and modifications
remain under AGPL-3.0-or-later, as recorded by the compound per-file SPDX
identifier.

- Upstream: https://github.com/pq-crystals/kyber
- Upstream license record: https://github.com/pq-crystals/kyber/blob/main/LICENSE
- Local introduction commit: c80332778fb10364a606bf0380f440dc7be66ced
- Local FIPS 203 correction commit: 862f4a2df6c756ebd0369e176ea68b5ac506f422

The repository did not retain an immutable upstream Kyber revision for the
original adaptation. No unverified upstream commit is asserted. The complete
CC0-1.0 legal text is in `LICENSE-CC0-1.0`.

## curve25519-donna-derived X25519 source

`src/zupt_x25519.c` contains portions adapted from the 5x51-bit
curve25519-donna implementation, including its field representation, packing,
constant-time swap, and inversion-chain approach. The upstream source file
describes the code as public domain, while the repository preserves a
BSD-3-Clause notice. This distribution conservatively retains that complete
BSD-3-Clause notice in `LICENSE-BSD-3-Clause`; local integration and
modifications remain AGPL-3.0-or-later under the compound per-file SPDX
identifier.

- Upstream: https://github.com/agl/curve25519-donna
- Upstream license record: https://github.com/agl/curve25519-donna/blob/master/LICENSE.md
- Upstream copyright: Copyright 2008, Google Inc.
- Upstream author record: Adam Langley
- Local introduction commit: c80332778fb10364a606bf0380f440dc7be66ced

The repository did not retain an immutable upstream revision for the original
adaptation. No unverified upstream commit is asserted, and the historical
reference to libsodium is treated as an implementation comparison rather than
an unsupported claim that libsodium was the copied source.

## LZMA SDK x86 BCJ source

The x86 state machine in `src/vv_bcj.c` is adapted from Igor Pavlov's
`C/Bra86.c` in the LZMA SDK. The official LZMA SDK is placed in the public
domain. The AArch64 filter in the same file is separately documented local
code and is not represented as LZMA SDK source.

- Upstream: https://www.7-zip.org/sdk.html
- Upstream author: Igor Pavlov
- Upstream status: public domain

The exact SDK version or revision used by the original integration was not
retained, so none is asserted. The former `clean-room` description was removed
because repository evidence cannot establish that development process.

## SHA-Intrinsics SHA-NI source

The SHA-NI compression path in `src/zupt_sha256_shani.c` is adapted from
Jeffrey Walton's public-domain `SHA-Intrinsics/sha256-x86.c` reference, which
records that it is based on Intel and Sean Gulley's miTLS material. The
immutable upstream reference below explicitly places the code in the public
domain; it therefore adds no separate package-license term. Local integration
and modifications remain AGPL-3.0-or-later.

- Upstream: https://github.com/noloader/SHA-Intrinsics
- Audited source revision: d03795497f3e4576083fc2cd8fe0b924f24d0bb2
- Upstream source: https://github.com/noloader/SHA-Intrinsics/blob/d03795497f3e4576083fc2cd8fe0b924f24d0bb2/sha256-x86.c
- Upstream author: Jeffrey Walton
- Upstream status: public domain
- Local introduction commit: 544a2cd64758478690e33a923b2ab75347122f51

## GUI image data

The PNG and ICO files under gui/assets/ are non-executable first-party GUI data.
Their purpose, Git provenance and license scope, including the historical MIT
grant attached to their unchanged Git blobs, are recorded in
`gui/assets/README.md`.

## AppImage type-2 runtime

No AppImage is a promised or promoted 5.2.10 release asset. The upstream
type-2 runtime inspected during the 5.2.2 review statically linked musl, libfuse,
squashfuse, zstd, zlib, and mimalloc, but its own license notice did not list
mimalloc and the available release inputs did not provide a complete
LGPL-compatible source/relink handoff. ZUPT therefore does not
redistribute that runtime.

`packaging/build-appimage.sh` remains an offline downstream helper. It accepts
no network input and requires the operator to supply both a locally verified
runtime and `APPIMAGE_RUNTIME_COMPLIANCE_FILE`, containing the license notices,
source correspondence or offer, and relink information applicable to those
exact runtime bytes. An artifact produced independently with that helper is
not covered by the 5.2.10 upstream release gates.

## Reporting attribution issues

Report incomplete or incorrect attribution to sac@securityops.co with the
subject [third-party].

## Rust password metadata authentication

PBKDF2-HMAC-SHA256 and HMAC verification use RustCrypto crates, bundled with
their transitive dependencies in rust/vendor. Original crate manifests,
license files and Cargo vendor checksum records accompany each package.
Zeroization features are enabled for SHA-256 and HMAC state. These crates
implement the existing ZUPT password format.

| Crate | Version | Upstream crate SHA-256 |
| --- | --- | --- |
| block-buffer | 0.12.1 | d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa |
| cfg-if | 1.0.5 | 4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600 |
| cmov | 0.5.4 | 0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a |
| cpufeatures | 0.3.1 | 5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566 |
| crypto-common | 0.2.2 | ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453 |
| ctutils | 0.4.8 | 261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f |
| digest | 0.11.3 | f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2 |
| hmac | 0.13.0 | 6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f |
| hybrid-array | 0.4.15 | 27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17 |
| libc | 0.2.191 | 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a |
| pbkdf2 | 0.13.0 | 112d82ceb8c5bf524d9af484d4e4970c9fd5a0cc15ba14ad93dccd28873b0629 |
| sha2 | 0.11.3 | 820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c |
| typenum | 1.20.1 | b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20 |
| zeroize | 1.9.0 | e13c156562582aa81c60cb29407084cdb54c4164760106ab78e6c5b0858cf64e |

## Rust AES-CTR block decoding

RustCrypto AES and CTR sources and dependencies retain their original manifests,
license files and Cargo vendor checksums under rust/vendor. Zeroization is enabled.

| Crate | Version | Upstream crate SHA-256 |
| --- | --- | --- |
| aes | 0.9.4 | fc0fc36d7440d015b45468ba08a21e80e056ebbd014c611c6298bb7503e04bd1 |
| cipher | 0.5.2 | e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c |
| cpubits | 0.1.1 | 15b85f9c39137c3a891689859392b1bd49812121d0d61c9caf00d46ed5ce06ae |
| ctr | 0.10.1 | baaca1c4b237092596f64d571e9db6ce4109c4ef9742e27590f1709594461f21 |
| inout | 0.2.6 | 3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9 |

## Rust Argon2id password reading

RustCrypto Argon2, BLAKE2 and SHA-3 and their added dependencies retain their
MIT/Apache-2.0 licenses, manifests and checksum records in rust/vendor.
Argon2 uses caller-owned memory that is wiped on drop; BLAKE2 and SHA-3
zeroization features are enabled. A local Argon2 scratch-buffer hardening
patch is documented in rust/vendor/argon2-0.6.0/ZUPT-PATCH.md. No SDK native library is linked by Rust.

| Crate | Version | Upstream crate SHA-256 |
| --- | --- | --- |
| argon2 | 0.6.0 | 134c52ddac6d63c576bef8168db10c83c49c26444ecbc68060fef078925a901c |
| base64ct | 1.8.3 | 2af50177e190e07a26ab74f8b1efbfe2ef87da2116221318cb1c2e82baf7de06 |
| blake2 | 0.11.0 | 5b5d4d889834ee8ecfc0f8426ad30faf7cdcb10f741a8e6d7224d95325479f6f |
| keccak | 0.2.2 | d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598 |
| sha3 | 0.12.0 | bc9bad02c26382724b2d2692c6f179285e4b54eeecd7968f52a50059c3c11759 |
| sponge-cursor | 0.1.0 | 3a0219bd7d979d58245a4f41f695e1ac9f8befdffadd7f61f1bae9e39abc6620 |

## Rust native recipient encryption

RustCrypto ML-KEM-768 and x25519-dalek implement the native ZKEY and ZPQK
key formats. The crates and their license files are bundled in rust/vendor.
The table records upstream crate archive SHA-256 hashes. The vendored
curve25519-dalek package omits its upstream agent instructions. The
x25519-dalek package omits its optional third-party zine cover image.
A local patch to clear ML-KEM scratch arrays is documented in
rust/vendor/ml-kem-0.3.4/ZUPT-PATCH.md.

| Crate | Version | License | Upstream crate SHA-256 |
| --- | --- | --- | --- |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | f2032f911046de80f0a198e0901378627c33f59ea0ac00e363d481118bd70a53 |
| curve25519-dalek | 5.1.0 | BSD-3-Clause | 94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 | f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3 |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | 64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24 |
| kem | 0.3.0 | Apache-2.0 OR MIT | 01737161ba802849cfd486b5bd209d38ba4943494c249a8126005170c7621edd |
| ml-kem | 0.3.4 | Apache-2.0 OR MIT | 84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1 |
| module-lattice | 0.2.4 | Apache-2.0 OR MIT | c4a1e412c8ee83a1c678f427806219c49c96b2511b9f07497514f0e43fb26155 |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | 071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841 |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | 985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9 |
| quote | 1.0.47 | MIT OR Apache-2.0 | 1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001 |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | 63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69 |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92 |
| semver | 1.0.28 | MIT OR Apache-2.0 | 8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd |
| shake | 0.1.0 | MIT OR Apache-2.0 | 09057cb2149ad4cbd2da1e26b351f9a4c354219421229c69c3063e6f61947c4a |
| subtle | 2.6.1 | BSD-3-Clause | 13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292 |
| syn | 2.0.119 | MIT OR Apache-2.0 | 872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563 |
| x25519-dalek | 3.0.0 | BSD-3-Clause | e7e8131a03190127fb2263afc72b322ecadae46b6ff8c6f399ff5d02f5559af6 |

## Rust SDK recipient interoperability

The type-3 archive envelope supports the XChaCha20-Poly1305 easy-encrypt
profile emitted by the frozen libvuptsdk runtime 2.1.5. Its KEM predates
the FIPS 203 corrections. The format reference for this adaptation
was libvuptsdk.so.2.0.3, SHA-256
`0c40f811cb088bca42116e7c13c63dc73fa6e02f3b22bfc2fefc69213ca5b600`.
The variant is documented in rust/vendor/ml-kem-0.3.4/ZUPT-PATCH.md.
The locally enabled HMAC pad and intermediate clearing is documented in
rust/vendor/hmac-0.13.0/ZUPT-PATCH.md.
The following vendored RustCrypto crates retain their MIT and Apache-2.0
license texts and Cargo checksum inventories.

| Crate | Version | Upstream crate SHA-256 |
| --- | --- | --- |
| aead | 0.6.1 | 1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99 |
| chacha20 | 0.10.2 | 65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06 |
| chacha20poly1305 | 0.11.0 | 9b89e1c441e926b9c82a8d023f6e1b7ae0adcfaa7d621814e4d60789bac751cb |
| hkdf | 0.13.0 | 4aaa26c720c68b866f2c96ef5c1264b3e6f473fe5d4ce61cd44bbe913e553018 |
| poly1305 | 0.9.1 | 6e2d0073b297041425c7c3df6eb4792d598a15323fe63346852b092eca02904c |
| universal-hash | 0.6.1 | f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96 |

## Rust PQ-box recipient interoperability

The Rust type-5 envelope implements the libpqvaptvupt 0.6.0 sealed-box
format using the existing vendored Rust cryptographic crates, without linking
the C library. The format reference was the AGPL-3.0-or-later source archive
`libpqvaptvupt-0.6.0-src.tar.gz`, SHA-256
`06402655bb7b0849d682572fe5e5e44d37abdb9bddb4e05e9883bb9d2ddb1c69`,
copyright 2026 Cristian Cezar Moisés. The referenced key and envelope formats
retain their original bytes and domain-separation strings.

The shared library exports crypto symbols also defined by the C CLI. On the
verified Linux build, normal ELF binding selects the current CLI's FIPS 203
ML-KEM implementation. The standalone 0.6.0 library instead uses the legacy
KEM variant described in the SDK section above. These profiles share an
unversioned public-key format and cannot be distinguished from public bytes.
Rust generates keys and encrypts for the current CLI's FIPS profile. It also
reads legacy archives by validating the private key's pairwise KEM consistency
and selecting the matching profile before authenticating the envelope.
Exporting a legacy public key preserves its bytes; it does not convert that
key to FIPS. Encrypting to a legacy public key requires a legacy producer.
The interoperability tests distinguish normal linking from a reference that
binds the standalone library's own crypto symbols.
Legacy restoration was also checked against the historical
`libpqvaptvupt.so.0.6.0` from ZUPT commit `544a2cd`, SHA-256
`db0741ee6c41fbf0fb2d70901f32d4c2019faa4f705f30856b1ccbf09c6c1d5a`.
The binary is a private test reference and is not added to the Rust package.
