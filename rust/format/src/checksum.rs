// SPDX-License-Identifier: AGPL-3.0-or-later AND BSD-2-Clause
// Based on src/zupt_xxh.c and xxHash (see LICENSE-BSD-2-Clause).
// Copyright (c) 2012-2021 Yann Collet
// Copyright (c) 2025-2026 Cristian Cezar Moisés
use std::num::Wrapping as W;
use zeroize::Zeroize;

const P1: W<u64> = W(0x9e3779b185ebca87);
const P2: W<u64> = W(0xc2b2ae3d27d4eb4f);
const P3: W<u64> = W(0x165667b19e3779f9);
const P4: W<u64> = W(0x85ebca77c2b2ae63);

const P5: W<u64> = W(0x27d4eb2f165667c5);

/// Incremental XXH64 accumulator. The seed is incorporated once, while input
/// chunks contribute to the same stripe lanes and tail as a single input.
pub(super) struct Xxh64 {
    seed: W<u64>,
    lanes: [W<u64>; 4],
    tail: [u8; 32],
    tail_len: usize,
    total_len: u64,
}

impl Drop for Xxh64 {
    fn drop(&mut self) {
        self.tail.zeroize();
        for lane in &mut self.lanes {
            lane.0.zeroize();
        }
    }
}

impl Xxh64 {
    pub(super) fn new(seed: u64) -> Self {
        let seed = W(seed);
        Self {
            seed,
            lanes: [seed + P1 + P2, seed + P2, seed, seed - P1],
            tail: [0; 32],
            tail_len: 0,
            total_len: 0,
        }
    }

    pub(super) fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.tail_len + input.len() < 32 {
            self.tail[self.tail_len..self.tail_len + input.len()].copy_from_slice(input);
            self.tail_len += input.len();
            return;
        }

        if self.tail_len != 0 {
            let needed = 32 - self.tail_len;
            self.tail[self.tail_len..].copy_from_slice(&input[..needed]);
            Self::consume_stripe(&mut self.lanes, &self.tail);
            input = &input[needed..];
            self.tail_len = 0;
        }
        let (stripes, rest) = input.as_chunks::<32>();
        for stripe in stripes {
            Self::consume_stripe(&mut self.lanes, stripe);
        }
        self.tail[..rest.len()].copy_from_slice(rest);
        self.tail_len = rest.len();
    }

    fn consume_stripe(lanes: &mut [W<u64>; 4], stripe: &[u8; 32]) {
        for (lane, word) in lanes.iter_mut().zip(stripe.as_chunks::<8>().0) {
            *lane = round(*lane, W(u64::from_le_bytes(*word)));
        }
    }

    pub(super) fn digest(&self) -> u64 {
        let mut hash = if self.total_len < 32 {
            self.seed + P5
        } else {
            let mut acc = W(self.lanes[0].0.rotate_left(1))
                + W(self.lanes[1].0.rotate_left(7))
                + W(self.lanes[2].0.rotate_left(12))
                + W(self.lanes[3].0.rotate_left(18));
            for &lane in &self.lanes {
                acc = (acc ^ round(W(0), lane)) * P1 + P4;
            }
            acc
        };
        hash += W(self.total_len);
        let tail = &self.tail[..self.tail_len];
        let (words, mut rest) = tail.as_chunks::<8>();
        for word in words {
            hash ^= round(W(0), W(u64::from_le_bytes(*word)));
            hash = W(hash.0.rotate_left(27)) * P1 + P4;
        }
        if let Some((word, remaining)) = rest.split_first_chunk::<4>() {
            hash ^= W(u64::from(u32::from_le_bytes(*word))) * P1;
            hash = W(hash.0.rotate_left(23)) * P2 + P3;
            rest = remaining;
        }
        for &byte in rest {
            hash ^= W(u64::from(byte)) * P5;
            hash = W(hash.0.rotate_left(11)) * P1;
        }
        hash = (hash ^ (hash >> 33)) * P2;
        hash = (hash ^ (hash >> 29)) * P3;
        (hash ^ (hash >> 32)).0
    }
}

fn round(acc: W<u64>, word: W<u64>) -> W<u64> {
    W((acc + word * P2).0.rotate_left(31)) * P1
}

/// XXH64(seed=0) for the exact 88-byte trailer input of the ZUPT format.
pub(super) fn metadata_xxh64(header: &[u8; 64], footer_fields: &[u8; 24]) -> u64 {
    let mut input = [0; 88];
    input[..64].copy_from_slice(header);
    input[64..].copy_from_slice(footer_fields);
    xxh64(&input)
}

pub(super) fn xxh64(input: &[u8]) -> u64 {
    seeded_xxh64(input, 0)
}

pub(super) fn seeded_xxh64(input: &[u8], seed: u64) -> u64 {
    let mut state = Xxh64::new(seed);
    state.update(input);
    state.digest()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agrees_with_xxhsum_h1() {
        assert_eq!(metadata_xxh64(&[0; 64], &[0; 24]), 0x90544ddf7f0428eb);
        let header = std::array::from_fn(|i| i as u8);
        let footer = std::array::from_fn(|i| (64 + i) as u8);
        assert_eq!(metadata_xxh64(&header, &footer), 0xa6c906bd646a7f46);
        assert_eq!(metadata_xxh64(&[255; 64], &[255; 24]), 0x60ffc85a1a4db56d);
    }

    #[test]
    fn streaming_updates_match_one_shot_hash() {
        let bytes: Vec<_> = (0..200).map(|n| (n * 17) as u8).collect();
        for split in 0..=bytes.len() {
            let mut state = Xxh64::new(0);
            state.update(&bytes[..split]);
            state.update(&bytes[split..]);
            assert_eq!(state.digest(), xxh64(&bytes));
        }
    }
}
