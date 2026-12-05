// SPDX-License-Identifier: AGPL-3.0-or-later
// Modern password envelope and authentication transcripts from src/zupt_format.c.
use super::{argon2, derive, BlockHeader, KdfLimits};
use crate::{entropy, invalid};
use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::io::{self, Read};
use zeroize::Zeroizing;

/// Password derivation profiles supported for new archives.
#[derive(Clone, Copy)]
pub enum PasswordKdf {
    Pbkdf2,
    Argon2id,
}

pub(crate) struct Encryption<R = entropy::OsEntropy> {
    keys: Zeroizing<[u8; 64]>,
    envelope: Vec<u8>,
    entropy: R,
}

impl Encryption {
    pub(crate) fn new(password: &[u8], kdf: PasswordKdf) -> io::Result<Self> {
        if password.is_empty() || password.len() > 255 || password.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "password must contain 1 to 255 non-NUL bytes",
            ));
        }
        let mut entropy = entropy::open()?;
        let limits = KdfLimits::STANDARD;
        let (keys, envelope) = match kdf {
            PasswordKdf::Pbkdf2 => {
                let mut envelope = vec![0; 53];
                envelope[0] = 1;
                entropy.read_exact(&mut envelope[1..49])?; // 32-byte salt, 16-byte nonce
                let rounds = 600_000u32;
                envelope[49..53].copy_from_slice(&rounds.to_le_bytes());
                let keys = derive(
                    password,
                    envelope[1..33].try_into().unwrap(),
                    rounds,
                    limits.pbkdf2_iterations,
                )?;
                (keys, envelope)
            }
            PasswordKdf::Argon2id => {
                let mut envelope = vec![0; 34];
                envelope[0] = 4;
                entropy.read_exact(&mut envelope[1..33])?; // 16-byte salt, 16-byte nonce
                envelope[33] = 1;
                let keys = argon2::derive(password, &envelope[1..17], limits)?;
                (keys, envelope)
            }
        };
        Ok(Self {
            keys: super::v17::frame_keys(keys, &envelope),
            envelope,
            entropy,
        })
    }

    pub(crate) fn recipient(recipient: &crate::pq::RecipientKey) -> io::Result<Self> {
        let (keys, envelope) = recipient.encapsulate()?;
        Ok(Self {
            keys: super::v17::frame_keys(keys, &envelope),
            envelope,
            entropy: entropy::open()?,
        })
    }
}

impl<R: Read> Encryption<R> {
    pub(crate) fn is_recipient(&self) -> bool {
        matches!(self.envelope[0], 2 | 3 | 5..=8)
    }

    pub(crate) fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    pub(crate) fn seal(
        &mut self,
        header: &BlockHeader,
        sequence: u64,
        checksum: u64,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        let size = plaintext
            .len()
            .checked_add(super::v17::OVERHEAD)
            .ok_or_else(|| invalid("encrypted block is too large"))?;
        if header.flags != 1 || header.checksum != 0 || header.stored_size != size as u64 {
            return Err(invalid("invalid encrypted block envelope"));
        }
        let mut package = Vec::new();
        package.try_reserve_exact(size)?;
        package.resize(size - 32, 0);
        let (nonce, encrypted) = package.split_at_mut(16);
        let (inner_checksum, ciphertext) = encrypted.split_at_mut(8);
        self.entropy.read_exact(nonce)?;
        let mut cipher = ctr::Ctr64BE::<aes::Aes256>::new_from_slices(&self.keys[..32], nonce)
            .map_err(|_| invalid("invalid cipher key or nonce"))?;
        cipher
            .try_apply_keystream_b2b(&checksum.to_le_bytes(), inner_checksum)
            .map_err(|_| invalid("cipher counter exhausted"))?;
        cipher
            .try_apply_keystream_b2b(plaintext, ciphertext)
            .map_err(|_| invalid("cipher counter exhausted"))?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.keys[32..])
            .map_err(|_| invalid("invalid MAC key"))?;
        mac.update(&header.preface());
        mac.update(&package);
        mac.update(&sequence.to_le_bytes());
        package.extend_from_slice(&mac.finalize().into_bytes());
        Ok(package)
    }

    pub(crate) fn metadata_tag(
        &self,
        header: &[u8; 64],
        fields: &[u8; 24],
    ) -> io::Result<[u8; 32]> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.keys[32..])
            .map_err(|_| invalid("invalid MAC key"))?;
        mac.update(header);
        mac.update(fields);
        Ok(mac.finalize().into_bytes().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal metadata and one STORE frame. A one-round fixture KDF keeps the
    // authenticated-metadata and decoded-checksum tests inexpensive.
    fn sample(checksum: u64, reference_checksum: Option<u64>) -> (Vec<u8>, usize, BlockHeader) {
        let mut envelope = vec![0; 53];
        envelope[0] = 1;
        envelope[49..].copy_from_slice(&1u32.to_le_bytes());
        let base = super::super::derive(b"fixture", &[0; 32], 1, 1).unwrap();
        let ivs = [[0x19; 16], [0x1a; 16]].concat();
        let mut encryption = Encryption {
            keys: super::super::v17::frame_keys(base, &envelope),
            envelope,
            entropy: ivs.as_slice(),
        };
        let mut header = [0; 64];
        header[..8].copy_from_slice(b"ZUPT\x1a\0\x01\x07");
        let mut flags = super::super::v17::FLAG | 1 | 256 | 512;
        if reference_checksum.is_some() {
            flags |= 128 | 1024;
        }
        header[8..12].copy_from_slice(&flags.to_le_bytes());
        header[36..44].copy_from_slice(&64u64.to_le_bytes());
        let mut archive = header.to_vec();
        archive.extend([0xbb, 2, 3, 0, 0, 0, 0, 53, 53]);
        archive.extend(crate::checksum::xxh64(&encryption.envelope).to_le_bytes());
        archive.extend(&encryption.envelope);
        let start = archive.len();
        let block = BlockHeader {
            kind: 0,
            codec: 0,
            flags: 1,
            raw_size: 3,
            stored_size: 59,
            checksum: 0,
        };
        archive.extend([0xbb, 2, 0, 0, 0, 1, 0, 3, 59]);
        archive.extend([0; 8]);
        archive.extend(encryption.seal(&block, 1, checksum, b"abc").unwrap());
        if let Some(reference_checksum) = reference_checksum {
            let reference = BlockHeader {
                kind: 4,
                stored_size: 72,
                ..block
            };
            let target = [(start as u64).to_le_bytes(), 1u64.to_le_bytes()].concat();
            archive.extend([0xbb, 2, 4, 0, 0, 1, 0, 3, 72]);
            archive.extend([0; 8]);
            archive.extend(
                encryption
                    .seal(&reference, 2, reference_checksum, &target)
                    .unwrap(),
            );
        }
        let mut fields = [0; 24];
        fields[..8].copy_from_slice(&(start as u64).to_le_bytes());
        fields[8..16].copy_from_slice(&(1 + u64::from(reference_checksum.is_some())).to_le_bytes());
        fields[16..].copy_from_slice(&(archive.len() as u64).to_le_bytes());
        archive.extend(fields);
        archive.extend(*b"ZEND\x01\0\0\0");
        archive.extend(encryption.metadata_tag(&header, &fields).unwrap());
        (archive, start, block)
    }

    #[test]
    fn private_checksum_is_still_checked_after_frame_authentication() {
        use std::io::Cursor;
        let expected = crate::checksum::xxh64(b"abc");
        for checksum in [expected, expected ^ 1] {
            let (archive, start, header) = sample(checksum, None);
            let mut input = Cursor::new(archive.as_slice());
            let keys = super::super::authenticate(&mut input, b"fixture", 1).unwrap();
            let end = archive.len() - 64;
            let package = &archive[start + 17..end];
            assert_eq!(
                keys.decrypt_block(&header, 1, package, 3)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
            assert!(keys
                .decrypt_block_with_checksum(&header, 1, package, 2)
                .is_err());
            let (recovered, encoded) = keys
                .decrypt_block_with_checksum(&header, 1, package, 3)
                .unwrap();
            assert_eq!(recovered, checksum);
            assert_eq!(encoded.as_slice(), b"abc");
            let result = keys
                .read_block(
                    &mut input,
                    start as u64,
                    end as u64,
                    crate::index::Frame::Data {
                        allow_compression: true,
                    },
                    (3, 59),
                    1,
                )
                .unwrap()
                .decode();
            if checksum == expected {
                assert_eq!(result.unwrap(), b"abc");
            } else {
                assert_eq!(result.unwrap_err().to_string(), "DATA checksum mismatch");
            }
        }
    }

    #[test]
    fn authenticated_ref_requires_the_checksum_of_referenced_data() {
        use std::io::Cursor;
        let expected = crate::checksum::xxh64(b"abc");
        for reference in [expected, expected ^ 1] {
            let (archive, start, data_header) = sample(expected, Some(reference));
            let mut input = Cursor::new(archive.as_slice());
            let keys = super::super::authenticate(&mut input, b"fixture", 1).unwrap();
            let ref_start = start as u64 + 17 + data_header.stored_size;
            let result = keys
                .read_block(
                    &mut input,
                    ref_start,
                    archive.len() as u64 - 64,
                    crate::index::Frame::DedupData,
                    (3, 72),
                    2,
                )
                .and_then(|b| b.decode());
            if reference == expected {
                assert_eq!(result.unwrap(), b"abc");
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "dedup reference does not match DATA"
                );
            }
        }
    }

    #[test]
    fn envelope_nonce_requires_authentication_even_with_matching_public_checksum() {
        use std::io::Cursor;
        let (mut archive, _, _) = sample(0, None);
        assert!(super::super::authenticate(&mut Cursor::new(&archive), b"fixture", 1).is_ok());
        archive[81 + 33] ^= 1;
        let checksum = crate::checksum::xxh64(&archive[81..134]);
        archive[73..81].copy_from_slice(&checksum.to_le_bytes());
        assert_eq!(
            super::super::authenticate(&mut Cursor::new(&archive), b"fixture", 1)
                .err()
                .unwrap()
                .to_string(),
            "metadata authentication failed"
        );
        archive.truncate(archive.len() - 32);
        assert!(crate::read_metadata(&mut Cursor::new(archive)).is_err());
    }

    #[test]
    fn matches_cipher_and_tag_vectors_and_propagates_short_entropy_reads() {
        // OpenSSL AES-256-CTR over LE64(checksum) || payload, and Python HMAC
        // over the canonical zero-checksum preface, IV, ciphertext and sequence.
        let mut keys = Zeroizing::new([0; 64]);
        keys[..32].copy_from_slice(&[
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ]);
        let mac_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        keys[32..].copy_from_slice(&mac_key);
        let nonce: [u8; 16] = std::array::from_fn(|i| 0xf0 + i as u8);
        let entropy = [nonce.as_slice(), &[0x22; 16], &[0x33; 15]].concat();
        let mut encryption = Encryption {
            keys,
            envelope: Vec::new(),
            entropy: entropy.as_slice(),
        };
        let mut header = BlockHeader {
            kind: 0,
            codec: 3,
            flags: 1,
            raw_size: 123,
            stored_size: 87,
            checksum: 0,
        };
        let plaintext = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        assert!(encryption
            .seal(&header, 11, 0x0123456789abcdef, &plaintext)
            .is_err());
        header.stored_size = 88;
        header.flags = 0;
        assert!(encryption
            .seal(&header, 11, 0x0123456789abcdef, &plaintext)
            .is_err());
        header.flags = 1;
        let package = encryption
            .seal(&header, 11, 0x0123456789abcdef, &plaintext)
            .unwrap();
        assert_eq!(&package[..16], &nonce);
        assert_eq!(
            &package[16..56],
            &[
                0xe4, 0x12, 0xd6, 0x78, 0x3e, 0x52, 0x35, 0x32, 0x35, 0x5b, 0x35, 0xf7, 0xe6, 0x20,
                0x5a, 0x94, 0xb3, 0x53, 0x17, 0x8c, 0x20, 0xf2, 0xe, 0x2c, 0xfa, 0x1e, 0xc, 0x6b,
                0x91, 0x66, 0xd7, 0x8, 0x85, 0x76, 0x43, 0x30, 0x44, 0xce, 0x83, 0xc
            ]
        );
        assert_eq!(
            &package[56..],
            &[
                0x82, 0x8b, 0x5f, 0xbb, 0xb9, 0x72, 0xf0, 0x77, 0xf2, 0xa3, 0x9f, 0x49, 0xe1, 0x2,
                0x4d, 0xe7, 0x55, 0x8f, 0xd9, 0xcb, 0x28, 0x3f, 0x44, 0xba, 0x35, 0x9b, 0xe3, 0x3f,
                0xc8, 0xce, 0xad, 0x3
            ]
        );
        let next = encryption
            .seal(&header, 12, 0x0123456789abcdef, &plaintext)
            .unwrap();
        assert_eq!(&next[..16], &[0x22; 16]);
        assert_ne!(&next[16..48], &package[16..48]);
        assert_eq!(
            encryption
                .seal(&header, 13, 0x0123456789abcdef, &plaintext)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        assert_eq!(
            encryption
                .metadata_tag(
                    &std::array::from_fn(|i| i as u8),
                    &std::array::from_fn(|i| 0xa0 + i as u8),
                )
                .unwrap(),
            [
                0x26, 0x4b, 0x93, 0xd6, 0x79, 0x7a, 0x85, 0xed, 0xc4, 0x50, 0x4b, 0x13, 0x25, 0x75,
                0x45, 0x63, 0x20, 0x11, 0x9d, 0x5c, 0x30, 0x14, 0xb0, 0x52, 0x67, 0x4c, 0x27, 0xe2,
                0x3c, 0x29, 0x90, 0x0b,
            ],
        );
    }
}
