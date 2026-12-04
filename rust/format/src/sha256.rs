// SPDX-License-Identifier: AGPL-3.0-or-later
// Scalar SHA-256 port of src/zupt_sha256.c, copyright 2025-2026 Cristian Cezar Moisés.
use std::num::Wrapping as W;
const INITIAL: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const ROUND: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn transform(state: &mut [W<u32>; 8], block: &[u8; 64]) {
    let mut words = [W(0u32); 64];
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = W(u32::from_be_bytes(*bytes));
    }
    for i in 16..64 {
        let x = words[i - 15].0;
        let y = words[i - 2].0;
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        words[i] = words[i - 16] + W(s0) + words[i - 7] + W(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, w) in ROUND.into_iter().zip(words) {
        let sigma1 = W(e.0.rotate_right(6) ^ e.0.rotate_right(11) ^ e.0.rotate_right(25));
        let t1 = h + sigma1 + ((e & f) ^ (!e & g)) + W(k) + w;
        let sigma0 = W(a.0.rotate_right(2) ^ a.0.rotate_right(13) ^ a.0.rotate_right(22));
        let t2 = sigma0 + ((a & b) ^ (a & c) ^ (b & c));
        [a, b, c, d, e, f, g, h] = [t1 + t2, a, b, c, d + t1, e, f, g];
    }
    for (lane, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *lane += word;
    }
}

/// The first 128 bits of SHA-256, used only to confirm a plaintext dedup match.
pub(super) fn prefix(input: &[u8]) -> [u64; 2] {
    let mut state = INITIAL.map(W);
    let (blocks, tail) = input.as_chunks::<64>();
    for block in blocks {
        transform(&mut state, block);
    }
    let mut end = [0u8; 64];
    end[..tail.len()].copy_from_slice(tail);
    end[tail.len()] = 0x80;
    if tail.len() >= 56 {
        transform(&mut state, &end);
        end = [0; 64];
    }
    end[56..].copy_from_slice(&(input.len() as u64).wrapping_mul(8).to_be_bytes());
    transform(&mut state, &end);
    let [a, b, c, d, ..] = state.map(|w| u64::from(w.0));
    [a << 32 | b, c << 32 | d]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_prefix_matches_independent_padding_vectors() {
        // Python hashlib.sha256(bytes(range(n))).hexdigest()[:32]
        for (n, expected) in [
            (0usize, 0xe3b0c44298fc1c149afbf4c8996fb924u128),
            (1usize, 0x6e340b9cffb37a989ca544e6bb780a2cu128),
            (55usize, 0x463eb28e72f82e0a96c0a4cc53690c57u128),
            (56usize, 0xda2ae4d6b36748f2a318f23e7ab1dfdfu128),
            (63usize, 0x29af2686fd53374a36b0846694cc3421u128),
            (64usize, 0xfdeab9acf3710362bd2658cdc9a29e8fu128),
            (65usize, 0x4bfd2c8b6f1eec7a2afeb48b934ee4b2u128),
            (128usize, 0x471fb943aa23c511f6f72f8d1652d9c8u128),
        ] {
            let data: Vec<_> = (0..n).map(|i| i as u8).collect();
            let [high, low] = prefix(&data);
            assert_eq!((u128::from(high) << 64) | u128::from(low), expected);
        }
    }
}
