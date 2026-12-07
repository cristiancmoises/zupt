// SPDX-License-Identifier: AGPL-3.0-or-later
//! AES-256-CTR with a 64-bit big-endian counter (`ctr::Ctr64BE`).
//!
//! On x86-64 Linux with AES-NI and AVX the keystream comes from the Jasmin
//! routines in `zupt-jasmin`. Otherwise, and when the counter is within 2^36
//! blocks of wrapping (so the crate's exhaustion errors stay identical), the
//! RustCrypto `ctr` implementation is used.
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherError};
use zeroize::Zeroizing;

pub enum AesCtr {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    Jasmin(Box<JasminCtr>),
    Rust(Box<ctr::Ctr64BE<aes::Aes256>>),
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub struct JasminCtr {
    supported: zupt_jasmin::aes::Supported,
    key: Zeroizing<[u8; 32]>,
    counter: Zeroizing<[u8; 16]>,
    pending: Zeroizing<[u8; 16]>,
    used: usize,
}

impl AesCtr {
    /// Returns `None` for key or nonce lengths other than 32 and 16 bytes.
    pub fn new(key: &[u8], nonce: &[u8]) -> Option<Self> {
        let key: &[u8; 32] = key.try_into().ok()?;
        let nonce: &[u8; 16] = nonce.try_into().ok()?;
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        {
            let low = u64::from_be_bytes(nonce[8..].try_into().expect("eight bytes"));
            if let Some(supported) =
                zupt_jasmin::aes::detect().filter(|_| low <= u64::MAX - (1 << 36))
            {
                return Some(Self::Jasmin(Box::new(JasminCtr {
                    supported,
                    key: Zeroizing::new(*key),
                    counter: Zeroizing::new(*nonce),
                    pending: Zeroizing::new([0; 16]),
                    used: 16,
                })));
            }
        }
        Some(Self::Rust(Box::new(ctr::Ctr64BE::new(
            key.into(),
            nonce.into(),
        ))))
    }

    /// True when this stream uses the Jasmin routines.
    #[cfg(test)]
    pub fn uses_jasmin(&self) -> bool {
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        if matches!(self, Self::Jasmin(_)) {
            return true;
        }
        false
    }

    pub fn try_apply_keystream(&mut self, data: &mut [u8]) -> Result<(), StreamCipherError> {
        match self {
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            Self::Jasmin(stream) => {
                stream.apply(data);
                Ok(())
            }
            Self::Rust(stream) => stream.try_apply_keystream(data),
        }
    }

    pub fn try_apply_keystream_b2b(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), StreamCipherError> {
        if input.len() != output.len() {
            return Err(StreamCipherError);
        }
        output.copy_from_slice(input);
        self.try_apply_keystream(output)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl JasminCtr {
    fn apply(&mut self, mut data: &mut [u8]) {
        // Finish a block started by an earlier call.
        while self.used < 16 && !data.is_empty() {
            data[0] ^= self.pending[self.used];
            self.used += 1;
            data = &mut data[1..];
        }
        let whole = data.len() / 16 * 16;
        let (blocks, rest) = data.split_at_mut(whole);
        zupt_jasmin::aes::xor_blocks(self.supported, &self.key, &mut self.counter, blocks);
        data = rest;
        if !data.is_empty() {
            *self.pending =
                zupt_jasmin::aes::keystream_block(self.supported, &self.key, &self.counter);
            let low = u64::from_be_bytes(self.counter[8..].try_into().expect("eight bytes"));
            self.counter[8..].copy_from_slice(&low.wrapping_add(1).to_be_bytes());
            for (byte, key) in data.iter_mut().zip(self.pending.iter()) {
                *byte ^= key;
            }
            self.used = data.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(key: &[u8; 32], nonce: &[u8; 16], pieces: &[usize], data: &[u8]) -> Vec<u8> {
        let mut cipher = ctr::Ctr64BE::<aes::Aes256>::new(key.into(), nonce.into());
        let mut out = data.to_vec();
        let mut offset = 0;
        for &piece in pieces {
            cipher.apply_keystream(&mut out[offset..offset + piece]);
            offset += piece;
        }
        out
    }

    #[test]
    fn matches_rustcrypto_across_splits_lengths_and_counters() {
        let mut state = 0x5a50_5554_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let lows = [0, 1, 0xffff_fffe, u64::MAX - (1 << 36), u64::MAX - 3];
        for round in 0..400 {
            let key: [u8; 32] = std::array::from_fn(|_| next() as u8);
            let mut nonce: [u8; 16] = std::array::from_fn(|_| next() as u8);
            nonce[8..].copy_from_slice(&lows[round % lows.len()].to_be_bytes());
            let length = (next() % 700) as usize;
            let data: Vec<u8> = (0..length).map(|_| next() as u8).collect();
            let mut pieces = Vec::new();
            let mut left = length;
            while left > 0 {
                let piece = ((next() % 70) as usize).min(left);
                pieces.push(piece);
                left -= piece;
            }
            let expected = reference(&key, &nonce, &pieces, &data);
            let mut stream = AesCtr::new(&key, &nonce).unwrap();
            let mut actual = data.clone();
            let mut offset = 0;
            for &piece in &pieces {
                stream
                    .try_apply_keystream(&mut actual[offset..offset + piece])
                    .unwrap();
                offset += piece;
            }
            assert_eq!(actual, expected, "round {round}");
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn selects_jasmin_away_from_counter_exhaustion() {
        let key = [7u8; 32];
        let mut nonce = [0u8; 16];
        let stream = AesCtr::new(&key, &nonce).unwrap();
        assert_eq!(stream.uses_jasmin(), zupt_jasmin::aes::detect().is_some());
        nonce[8..].copy_from_slice(&(u64::MAX - 5).to_be_bytes());
        assert!(!AesCtr::new(&key, &nonce).unwrap().uses_jasmin());
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(AesCtr::new(&[0; 31], &[0; 16]).is_none());
        assert!(AesCtr::new(&[0; 32], &[0; 15]).is_none());
        let mut stream = AesCtr::new(&[0; 32], &[0; 16]).unwrap();
        assert!(stream
            .try_apply_keystream_b2b(&[0; 3], &mut [0; 4])
            .is_err());
    }
}
