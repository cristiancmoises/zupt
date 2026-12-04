# Local zeroization patch

The upstream package is RustCrypto `argon2` 0.6.0, whose original crate SHA-256
is recorded in `THIRD-PARTY-NOTICES.md`. Its MIT and Apache-2.0 license files
are unchanged.

With the existing `zeroize` feature enabled, `src/blake2b_long.rs` now guards
the short-output digest (which contains the derived key), the long-output
digest and every replaced intermediate digest with `Zeroizing`.
`src/lib.rs` similarly guards the initial hash and initial-block scratch bytes.
This closes cleanup gaps on normal return and unwinding; it does not claim
to erase compiler-generated copies, registers, swap, or crash dumps.

The algorithm, parameters and wire format are unchanged. The checksum manifest
contains hashes of the locally patched files and the original package hash.
ZUPT uses a separately owned, fallibly allocated, zeroizing Argon2 workspace.

Verification: the ZUPT Argon2 interoperability test compares list, verification
and extraction against SDK-enabled C archives, covering all supported codecs
and layouts. The fixed legacy/current fixtures also run without the SDK.
