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
            keys,
            envelope,
            entropy,
        })
    }

    pub(crate) fn recipient(recipient: &crate::pq::RecipientKey) -> io::Result<Self> {
        let (keys, envelope) = recipient.encapsulate()?;
        Ok(Self {
            keys,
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
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        let size = plaintext
            .len()
            .checked_add(48)
            .ok_or_else(|| invalid("encrypted block is too large"))?;
        if header.flags != 1 || header.stored_size != size as u64 {
            return Err(invalid("invalid encrypted block envelope"));
        }
        let mut package = Vec::new();
        package.try_reserve_exact(size)?;
        package.resize(size - 32, 0);
        let (nonce, ciphertext) = package.split_at_mut(16);
        self.entropy.read_exact(nonce)?;
        let mut cipher = ctr::Ctr64BE::<aes::Aes256>::new_from_slices(&self.keys[..32], nonce)
            .map_err(|_| invalid("invalid cipher key or nonce"))?;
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

    #[test]
    fn matches_cipher_and_tag_vectors_and_propagates_short_entropy_reads() {
        // AES-256-CTR from NIST SP 800-38A F.5.5. Both transcript tags were
        // computed independently with Python hmac and little-endian struct.pack.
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
            stored_size: 79,
            checksum: 0x0123456789abcdef,
        };
        let plaintext = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        assert!(encryption.seal(&header, 11, &plaintext).is_err());
        header.stored_size = 80;
        header.flags = 0;
        assert!(encryption.seal(&header, 11, &plaintext).is_err());
        header.flags = 1;
        let package = encryption.seal(&header, 11, &plaintext).unwrap();
        assert_eq!(&package[..16], &nonce);
        assert_eq!(
            &package[16..48],
            &[
                0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
                0xd2, 0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90,
                0xca, 0xca, 0xf5, 0xc5,
            ]
        );
        assert_eq!(
            &package[48..],
            &[
                0x82, 0x1c, 0x5b, 0xfe, 0x24, 0xb7, 0x03, 0x47, 0x86, 0xcc, 0x67, 0x84, 0x6e, 0x3b,
                0xdb, 0x99, 0x3f, 0x21, 0xcc, 0xdd, 0xc3, 0x78, 0x94, 0x44, 0x42, 0x83, 0xcf, 0x78,
                0x0a, 0x8f, 0xfb, 0xf1,
            ]
        );
        let next = encryption.seal(&header, 12, &plaintext).unwrap();
        assert_eq!(&next[..16], &[0x22; 16]);
        assert_ne!(&next[16..48], &package[16..48]);
        assert_eq!(
            encryption.seal(&header, 13, &plaintext).unwrap_err().kind(),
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
