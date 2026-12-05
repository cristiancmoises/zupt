<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Encrypted archive version 1.7

New Rust encrypted writers use major 1, minor 7 and global feature bit 4096.
Encryption and modern preface/sequence authentication bits are mandatory. Every
record, including ENC_HEADER, begins with `BB 02`. Plain archives retain 1.6.
The footer layout and `ZEND 01 00 00 00` marker are unchanged; its field named
`archive_checksum` remains a physical footer offset, not a plaintext digest.

## Keys

First derive the existing 64-byte archive key material for the selected password
or recipient mode. Apply RFC 5869 HKDF-SHA512 with:

- salt: ASCII `ZUPT-v1.7/encrypted-frame-keys`, without NUL;
- input key material: all 64 original bytes, in their original order;
- info: the exact complete ENC_HEADER payload, including its type byte;
- output length: 64 bytes, split into AES key first, MAC key second.

Both frame HMAC and the archive integrity trailer use the new MAC key. This
binds all envelope bytes, including nonces ignored by historical key schedules.
Historical archives keep their original derivation; readers never try both
schedules after a failure. ZKEY files and ZSDK v3 buffer derivation are unchanged.

## Protected records

ENC_HEADER stays public with frame flags zero and its actual XXH64 checksum.
DATA, REF, COMMENT and INDEX use encrypted frame flags 1 and an outer checksum
of zero. Encrypt `LE64(decoded XXH64) || encoded payload` in one AES-256-CTR
stream. The stored package is `IV16 || ciphertext || HMAC32`, adding 56 bytes
to the original encoded payload. Authenticate the existing canonical frame
preface with its zero checksum, IV, ciphertext and logical sequence number.
Verify the tag before decrypting or consuming the inner checksum.

REF retains its 16-byte offset/sequence payload. Its inner checksum identifies
the decoded referenced DATA, not those reference bytes; the stored package is
72 bytes. Raw lengths and decoded quotas exclude the inner checksum, while
stored lengths, compressed-size accounting and physical offsets include it.
Keep every decoded checksum, index, whole-file and reference consistency check.

## Compatibility and validation

Reject missing feature/authentication flags, inconsistent versions, mixed
record markers, unknown encrypted profiles and absent integrity trailers.
The authenticated footer offset must match its physical position, and the
INDEX record must end exactly there; unreferenced bytes between them are invalid.
`--allow-legacy-no-ait` does not relax 1.7. Old readers must reject new archives.
Changing all markers and header fields to 1.6 cannot restore compatibility:
the key schedules differ, including the keys authenticating frames and AIT.

Required tests include independent key/MAC/ciphertext checks, exact restores,
legacy C/Rust reads, malformed profiles, authenticated reference checks and
native platform suites. These are acceptance criteria, not claims that all
platforms passed. Checksums no longer reveal deterministic plaintext hashes,
but lengths, codecs and deduplication structure remain public. These tests
do not establish a mathematical proof of the entire application.
