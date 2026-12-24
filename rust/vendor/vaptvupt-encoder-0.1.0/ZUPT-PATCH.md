# Local path patch

The upstream package is `vaptvupt-encoder` 0.1.0 from VaptVupt Codec 3.0.0,
signed tag `v3.0.0` (tag object 8584a8729901ed22f4654215d9219dfd263fe2be,
commit 82373958ca1729990f249b4f4147110b66168cb3), directory `rust/encoder`.
Its Apache-2.0 license and NOTICE files are unchanged.

Only `Cargo.toml` changes: the sibling path dependencies `../decoder` and
`../xxh64` now name the bundled directories `../vaptvupt-decoder-0.1.0` and
`../vaptvupt-xxh64-0.1.0`. Every source file is byte-identical to the tag.
