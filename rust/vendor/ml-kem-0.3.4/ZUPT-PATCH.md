# ML-KEM scratch clearing

The base package is RustCrypto ml-kem 0.3.4 from crates.io. When its
zeroize feature is enabled, the local patch clears the 64-byte output
of G after splitting it, the key generation noise seed after sampling,
encapsulation randomness after encryption, and the decrypted message,
candidate secrets and coins after decapsulation's constant-time selection.
The expanded key serializer copies fields directly to its result and clears
the temporary serialized PKE decryption key. The returned shared secret
and expanded key retain their original encoding.
The upstream package SHA-256 is retained in .cargo-checksum.json and
THIRD-PARTY-NOTICES.md. File digests describe this vendored source.
Compiler temporaries and polynomial arithmetic scratch are outside the
scope of these explicit wipes.

## ZUPT SDK legacy ML-KEM-768 compatibility

The `zupt_sdk_legacy` module exposes a separate ML-KEM-768 parameter marker
for the historical SDK wire format. It preserves the pre-FIPS matrix
orientation and derives the shared secret as SHAKE256-256 of
`K || H(ciphertext)`. Decapsulation constant-time selects `K'` or `z` before
applying that derivation. The standard `MlKem768` type keeps its FIPS 203
matrix orientation and shared-secret behavior. The compatibility type is
intentionally non-FIPS and must only be used for SDK wire compatibility.

## Jasmin implicit-rejection selection

Decapsulation selects between `K'` and the implicit-rejection value with
`zupt_jasmin::select_32` instead of `CtSelect`. On x86-64 Linux that is the
Jasmin routine `zupt_ct_select_32` from `jasmin/zupt_mlkem_select.jazz`,
whose safety and constant-time properties the ZUPT Jasmin gate checks;
other targets use its portable mask-based equivalent.
