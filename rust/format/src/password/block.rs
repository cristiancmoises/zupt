// SPDX-License-Identifier: AGPL-3.0-or-later
// MAC transcript and counter layout from src/zupt_crypto.c and src/zupt_format.c.
use super::EncryptedBlocks;
use crate::invalid;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::io;
use zeroize::Zeroizing;

/// Wire frame fields included in modern archive block authentication.
pub struct BlockHeader {
    pub kind: u8,
    pub codec: u16,
    pub flags: u16,
    pub raw_size: u64,
    pub stored_size: u64,
    /// Public wire field. In v1.7 this must be zero; the actual XXH64 is encrypted.
    pub checksum: u64,
}

impl BlockHeader {
    pub(super) fn preface(&self) -> [u8; 29] {
        let mut bytes = [0; 29];
        bytes[0] = self.kind;
        bytes[1..3].copy_from_slice(&self.codec.to_le_bytes());
        bytes[3..5].copy_from_slice(&self.flags.to_le_bytes());
        bytes[5..13].copy_from_slice(&self.raw_size.to_le_bytes());
        bytes[13..21].copy_from_slice(&self.stored_size.to_le_bytes());
        bytes[21..29].copy_from_slice(&self.checksum.to_le_bytes());
        bytes
    }
}

impl super::PasswordKeyring {
    /// Authenticate and decrypt an encoded v1.0–1.6 package within the caller's budget.
    /// For v1.7 use [`EncryptedBlocks::decrypt_block_with_checksum`] to recover its decoded checksum.
    pub fn decrypt_block(
        &self,
        header: &BlockHeader,
        sequence: u64,
        package: &[u8],
        max_plaintext: usize,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        self.0
            .decrypt_block(header, sequence, package, max_plaintext)
    }
}

impl EncryptedBlocks {
    pub(crate) fn package_overhead(&self) -> usize {
        if self.flags & super::v17::FLAG != 0 {
            super::v17::OVERHEAD
        } else {
            48
        }
    }

    /// Decrypt a historical block whose decoded checksum is available in its
    /// public header. V1.7 callers use `decrypt_block_with_checksum`.
    pub fn decrypt_block(
        &self,
        header: &BlockHeader,
        sequence: u64,
        package: &[u8],
        max_plaintext: usize,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        if self.flags & super::v17::FLAG != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "v1.7 requires decrypt_block_with_checksum",
            ));
        }
        self.decrypt_block_with_checksum(header, sequence, package, max_plaintext)
            .map(|(_, encoded)| encoded)
    }

    /// Authenticate before decryption. Returns the decoded-data XXH64 and the
    /// codec-encoded bytes. The caller checks the decoded size and checksum and
    /// supplies the expected sequence from the archive layout.
    /// Historical archives without preface binding support both old C transcripts.
    /// Their metadata is authenticated only when opened by the strict reader.
    pub fn decrypt_block_with_checksum(
        &self,
        header: &BlockHeader,
        sequence: u64,
        package: &[u8],
        max_plaintext: usize,
    ) -> io::Result<(u64, Zeroizing<Vec<u8>>)> {
        let hidden = self.flags & super::v17::FLAG != 0;
        let overhead = self.package_overhead();
        if header.flags != 1
            || header.stored_size != package.len() as u64
            || package.len() < overhead
            || (hidden && header.checksum != 0)
        {
            return Err(invalid("invalid encrypted block envelope"));
        }
        let length = package.len() - overhead;
        if length > max_plaintext {
            return Err(invalid("decrypted block exceeds caller limit"));
        }
        let (message, tag) = package.split_at(package.len() - 32);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.keys[32..])
            .map_err(|_| invalid("invalid MAC key"))?;
        if self.flags & 512 != 0 {
            mac.update(&header.preface());
        }
        mac.update(message);
        let legacy = mac.clone();
        mac.update(&sequence.to_le_bytes());
        let tag: &[u8; 32] = tag.try_into().expect("32-byte block tag");
        let current: [u8; 32] = mac.finalize().into_bytes().into();
        let valid = zupt_jasmin::mac_equal(&current, tag);
        let valid = if self.flags & 512 == 0 {
            let legacy: [u8; 32] = legacy.finalize().into_bytes().into();
            valid | zupt_jasmin::mac_equal(&legacy, tag)
        } else {
            valid
        };
        if !valid {
            return Err(crate::ArchiveError::BlockAuthentication.into());
        }
        let mut cipher = crate::aes_ctr::AesCtr::new(&self.keys[..32], &message[..16])
            .ok_or_else(|| invalid("invalid cipher key or nonce"))?;
        let (checksum, ciphertext) = if hidden {
            let mut inner =
                Zeroizing::new(<[u8; 8]>::try_from(&message[16..24]).expect("fixed checksum"));
            cipher
                .try_apply_keystream(inner.as_mut_slice())
                .map_err(|_| invalid("cipher counter exhausted"))?;
            (u64::from_le_bytes(*inner), &message[24..])
        } else {
            (header.checksum, &message[16..])
        };
        let mut plain = Zeroizing::new(Vec::new());
        plain.try_reserve_exact(length)?;
        plain.extend_from_slice(ciphertext);
        cipher
            .try_apply_keystream(&mut plain)
            .map_err(|_| invalid("cipher counter exhausted"))?;
        Ok((checksum, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_wraps_only_the_low_64_bits_and_handles_a_partial_block() {
        // AES-ECB keystream computed independently with OpenSSL for four
        // explicit counter blocks, including low-64-bit rollover.
        let keyring = EncryptedBlocks {
            keys: Zeroizing::new([0; 64]),
            flags: 512,
            body_start: 134,
            metadata: crate::UnverifiedMetadata {
                minor_version: 6,
                flags: 513,
                creation_time: 0,
                archive_id: [0; 16],
                encryption_header_offset: 64,
                comment_offset: 0,
                index_offset: 134,
                total_blocks: 0,
                archive_checksum: 134,
                integrity_trailer: Some([0; 32]),
            },
        };
        let header = BlockHeader {
            kind: 0,
            codec: 0,
            flags: 1,
            raw_size: 49,
            stored_size: 97,
            checksum: 0,
        };
        let mut package = [
            1, 2, 3, 4, 5, 6, 7, 8, 255, 255, 255, 255, 255, 255, 255, 255, 216, 62, 39, 56, 100,
            26, 21, 203, 61, 92, 77, 134, 226, 224, 174, 144, 39, 29, 165, 241, 20, 168, 93, 125,
            55, 185, 129, 140, 145, 145, 53, 119, 67, 186, 173, 165, 211, 193, 27, 173, 43, 177,
            125, 228, 156, 229, 6, 123, 217, 69, 42, 67, 120, 194, 219, 43, 251, 150, 168, 97, 197,
            200, 129, 168, 145, 84, 157, 103, 10, 204, 234, 45, 81, 33, 36, 123, 242, 73, 135, 93,
            88,
        ];
        let output = keyring.decrypt_block(&header, 7, &package, 49).unwrap();
        assert_eq!(output.as_slice(), (0..49).collect::<Vec<u8>>());
        assert!(keyring.decrypt_block(&header, 7, &package, 48).is_err());
        package[16] ^= 1;
        assert_eq!(
            keyring
                .decrypt_block(&header, 7, &package, 49)
                .unwrap_err()
                .to_string(),
            "block authentication failed"
        );
    }
}
