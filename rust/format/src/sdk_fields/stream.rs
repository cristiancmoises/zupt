// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read side of the historical full SDK 2.0.3 chunked stream.
//!
//! The construction was recovered from the 2.0.3 machine code and checked
//! against that runtime. A 1,456-byte header is a version 2 recipient
//! envelope (1,408 bytes) around a 32-byte seed, opened with associated data
//! `"ZUPTSDK-v2/stream-init|" || caller data`. HKDF-SHA3-256 with salt
//! `"ZUPTSDK-v2/stream-init-key"` expands the seed into a 32-byte key and a
//! 24-byte base nonce. Each chunk is `u32_le(len) || tag || ciphertext || mac`
//! where `len` covers the ciphertext and MAC. Its nonce XORs the little-endian
//! counter into the last eight base-nonce bytes; its associated data is the
//! caller's data, the tag byte and the little-endian counter. After every
//! chunk the counter advances and the key is replaced by HKDF with salt
//! `"ZUPTSDK-v2/stream-rekey"` and info `counter_le || "rky"` padded to 16.
use crate::pq::{LegacySdkBlob, LegacySdkReadError, RecipientKey};
use crate::sdk_crypto::{hkdf, hkdf_two_blocks};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use zeroize::{Zeroize, Zeroizing};

const RECIPIENT_HEADER: usize = 1408;
/// Recipient header followed by the sealed 32-byte seed.
pub const STREAM_HEADER_LEN: usize = RECIPIENT_HEADER + 32 + TAG;
const TAG: usize = 16;
const PREFIX: usize = 5;
/// Length prefix, tag byte and MAC added to each chunk.
pub const CHUNK_OVERHEAD: usize = PREFIX + TAG;
const FINAL: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum StreamError {
    State = -1,
    Allocation = -2,
    Malformed = -4,
    Authentication = -7,
    BufferTooSmall = -10,
    /// 2.0.3 returned this value, outside its own error table, for chunks
    /// shorter than the fixed overhead.
    Truncated = -21,
}

pub struct LegacyStream {
    key: Zeroizing<[u8; 32]>,
    base: [u8; 24],
    counter: u64,
    finished: bool,
}

impl LegacyStream {
    pub fn open(
        private: &RecipientKey,
        header: &[u8],
        aad: &[u8],
    ) -> Result<Self, LegacySdkReadError> {
        if header.len() != STREAM_HEADER_LEN {
            return Err(LegacySdkReadError::Malformed);
        }
        let mut bound = Vec::new();
        bound
            .try_reserve_exact(23 + aad.len())
            .map_err(|_| LegacySdkReadError::Allocation)?;
        bound.extend_from_slice(b"ZUPTSDK-v2/stream-init|");
        bound.extend_from_slice(aad);
        let (envelope, sealed) = header.split_at(RECIPIENT_HEADER);
        let seed = LegacySdkBlob::detached(envelope, sealed)?.decrypt_with_aad(private, &bound)?;
        let seed: &[u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| LegacySdkReadError::Malformed)?;
        Ok(Self::from_seed(seed))
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let expanded = hkdf_two_blocks(b"ZUPTSDK-v2/stream-init-key", seed);
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&expanded[..32]);
        let base = expanded[32..56].try_into().expect("24-byte base nonce");
        Self {
            key,
            base,
            counter: 0,
            finished: false,
        }
    }

    /// Replaces the key without advancing the counter, as `zuptsdk_stream_rekey`.
    pub fn rekey(&mut self) {
        let mut info = [0; 16];
        info[..8].copy_from_slice(&self.counter.to_le_bytes());
        info[8..11].copy_from_slice(b"rky");
        self.key = hkdf(b"ZUPTSDK-v2/stream-rekey", &[&*self.key], &[&info]);
    }

    /// Decrypts one chunk; a failure leaves the stream unchanged. Bytes after
    /// the length-prefixed chunk are ignored, as 2.0.3 ignored them.
    pub fn decrypt_chunk(
        &mut self,
        input: &[u8],
        ad: &[u8],
        capacity: usize,
    ) -> Result<(Zeroizing<Vec<u8>>, u8), StreamError> {
        if self.finished {
            return Err(StreamError::State);
        }
        if input.len() < CHUNK_OVERHEAD {
            return Err(StreamError::Truncated);
        }
        let sealed_len = u32::from_le_bytes(input[..4].try_into().expect("four bytes")) as usize;
        if sealed_len < TAG || sealed_len > input.len() - PREFIX {
            return Err(StreamError::Malformed);
        }
        let plain_len = sealed_len - TAG;
        if capacity < plain_len {
            return Err(StreamError::BufferTooSmall);
        }
        let tag = input[4];
        let (ciphertext, mac) = input[PREFIX..PREFIX + sealed_len].split_at(plain_len);
        let mut associated = Vec::new();
        associated
            .try_reserve_exact(ad.len() + 9)
            .map_err(|_| StreamError::Allocation)?;
        associated.extend_from_slice(ad);
        associated.push(tag);
        associated.extend_from_slice(&self.counter.to_le_bytes());
        let mut nonce = self.base;
        for (byte, counter) in nonce[16..].iter_mut().zip(self.counter.to_le_bytes()) {
            *byte ^= counter;
        }
        let mut plain = Zeroizing::new(Vec::new());
        plain
            .try_reserve_exact(plain_len)
            .map_err(|_| StreamError::Allocation)?;
        plain.extend_from_slice(ciphertext);
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt_inout_detached(
                (&nonce).into(),
                &associated,
                plain.as_mut_slice().into(),
                mac.try_into().expect("16-byte tag"),
            )
            .map_err(|_| StreamError::Authentication)?;
        self.counter = self.counter.wrapping_add(1);
        self.rekey();
        if tag == FINAL {
            self.finished = true;
            self.key.zeroize();
        }
        Ok((plain, tag))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // Test-only writer following the 2.0.3 chunk layout.
    fn seal(stream: &mut LegacyStream, tag: u8, plain: &[u8], ad: &[u8]) -> Vec<u8> {
        let mut nonce = stream.base;
        for (byte, counter) in nonce[16..].iter_mut().zip(stream.counter.to_le_bytes()) {
            *byte ^= counter;
        }
        let associated = [ad, &[tag], &stream.counter.to_le_bytes()].concat();
        let mut body = plain.to_vec();
        let mac = XChaCha20Poly1305::new((&*stream.key).into())
            .encrypt_inout_detached((&nonce).into(), &associated, body.as_mut_slice().into())
            .unwrap();
        stream.counter += 1;
        stream.rekey();
        let mut chunk = ((plain.len() + TAG) as u32).to_le_bytes().to_vec();
        chunk.push(tag);
        chunk.extend_from_slice(&body);
        chunk.extend_from_slice(&mac);
        chunk
    }

    #[test]
    fn key_schedule_matches_independent_hmac_sha3_vectors() {
        // Python hmac/hashlib HKDF-SHA3-256 over seed 00..1f.
        let seed = std::array::from_fn(|i| i as u8);
        let mut stream = LegacyStream::from_seed(&seed);
        assert_eq!(
            &stream.key[..],
            hex("27c2d1c6becb4ee66796e46ad1a50fe3e0e50753f3ec7392d8a5f8f2c6e99f41")
        );
        assert_eq!(
            &stream.base[..],
            hex("e21df46e5aacf08def1f17ac6f93031323b70d80a9bf8a11")
        );
        stream.counter = 1;
        stream.rekey();
        assert_eq!(
            &stream.key[..],
            hex("e450a087347feed1683f78474f05876bba378a1db6a3ec34ffbe15ed210adb3b")
        );
    }

    #[test]
    fn chunks_fail_without_advancing_and_final_closes() {
        let seed = [7; 32];
        let mut writer = LegacyStream::from_seed(&seed);
        let first = seal(&mut writer, 0, b"first", b"ad");
        let last = seal(&mut writer, FINAL, b"", b"");
        let mut reader = LegacyStream::from_seed(&seed);
        assert_eq!(
            reader.decrypt_chunk(&first[..20], b"ad", 64).unwrap_err(),
            StreamError::Truncated
        );
        let mut longer = first.clone();
        longer[0] += 1;
        assert_eq!(
            reader.decrypt_chunk(&longer, b"ad", 64).unwrap_err(),
            StreamError::Malformed
        );
        assert_eq!(
            reader.decrypt_chunk(&first, b"ad", 4).unwrap_err(),
            StreamError::BufferTooSmall
        );
        assert_eq!(
            reader.decrypt_chunk(&first, b"xx", 64).unwrap_err(),
            StreamError::Authentication
        );
        assert_eq!(
            reader.decrypt_chunk(&last, b"", 64).unwrap_err(),
            StreamError::Authentication
        );
        let (plain, tag) = reader
            .decrypt_chunk(&[&first[..], b"trailing"].concat(), b"ad", 5)
            .unwrap();
        assert_eq!((&plain[..], tag), (&b"first"[..], 0));
        let (plain, tag) = reader.decrypt_chunk(&last, b"", 0).unwrap();
        assert_eq!((plain.len(), tag), (0, FINAL));
        assert_eq!(
            reader.decrypt_chunk(&first, b"ad", 64).unwrap_err(),
            StreamError::State
        );
    }
}
