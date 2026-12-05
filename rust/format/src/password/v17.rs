// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encrypted archive v1.7 separates its AES and MAC keys from older records.
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MINOR: u8 = 7;
pub(crate) const FLAG: u32 = 1 << 12;
pub(crate) const FRAME: u8 = 2;
// IV16 + encrypted decoded checksum8 + HMAC32.
pub(crate) const OVERHEAD: usize = 56;

pub(crate) fn valid_flags(flags: u32) -> bool {
    let required = FLAG | 1 | 256 | 512;
    let known = required | 2 | 4 | 8 | 16 | 64 | 128 | 1024 | 2048;
    flags & required == required
        && flags & !known == 0
        && (flags & 128 != 0) == (flags & 1024 != 0)
        && (flags & 64 != 0) == (flags & 2048 != 0)
        && (flags & 2 == 0 || flags & (64 | 128) == 0)
}

pub(super) fn frame_keys(mut base: Zeroizing<[u8; 64]>, envelope: &[u8]) -> Zeroizing<[u8; 64]> {
    // RFC 5869, one SHA-512 expansion block. Bind every byte of the bounded
    // public envelope, including KDF fields unused by historical readers.
    let mut extract = hkdf::HkdfExtract::<Sha512>::new(Some(b"ZUPT-v1.7/encrypted-frame-keys"));
    extract.input_ikm(base.as_slice());
    let (mut prk, _) = extract.finalize();
    let mut expand = Hmac::<Sha512>::new_from_slice(&prk).expect("64-byte HKDF pseudorandom key");
    prk.as_mut_slice().zeroize();
    Mac::update(&mut expand, envelope);
    Mac::update(&mut expand, &[1]);
    sha2::digest::FixedOutput::finalize_into(expand, (&mut *base).into());
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_binds_the_complete_envelope() {
        // Independent Python HMAC-SHA512 extract/expand, one RFC 5869 block.
        let base = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let keys = frame_keys(base.clone(), b"\x01public test envelope");
        assert_eq!(
            *keys,
            [
                0x2a, 0x24, 0xde, 0xdd, 0x7a, 0xb6, 0x2, 0x68, 0xbe, 0x8e, 0xde, 0x71, 0x60, 0x8a,
                0xac, 0x49, 0x83, 0x66, 0x42, 0xdf, 0x58, 0x5, 0x1, 0xe5, 0x57, 0xf0, 0x70, 0xec,
                0x6f, 0xea, 0x52, 0x5b, 0x42, 0x19, 0xf0, 0x47, 0x2d, 0x24, 0x6, 0x9f, 0x17, 0x45,
                0x6a, 0x18, 0x0, 0xe8, 0xed, 0x51, 0x6d, 0x8d, 0xc8, 0xd8, 0xac, 0x91, 0x26, 0xb9,
                0x17, 0x53, 0x16, 0x83, 0xc7, 0x4a, 0xaf, 0x3d
            ]
        );
        assert_ne!(*keys, *frame_keys(base, b"\x02public test envelope"));
    }

    #[test]
    fn requires_encryption_modern_authentication_and_consistent_layout() {
        let normal = FLAG | 1 | 256 | 512;
        assert!(valid_flags(normal));
        assert!(valid_flags(normal | 64 | 2048 | 128 | 1024 | 8));
        for missing in [FLAG, 1, 256, 512] {
            assert!(!valid_flags(normal ^ missing));
        }
        for extra in [32, 64, 128, 1024, 2048, 8192, 2 | 128 | 1024] {
            assert!(!valid_flags(normal | extra));
        }
    }
}
