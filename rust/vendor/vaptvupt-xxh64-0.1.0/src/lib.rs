// SPDX-License-Identifier: BSD-2-Clause
#![no_std]
#![forbid(unsafe_code)]

//! Allocation-free XXH64 checksum compatible with the codec's frame checksum.
//!
//! XXH64 detects accidental corruption. It provides no message authentication.
//!
//! Derived from xxHash, copyright (c) 2012–2021 Yann Collet. See LICENSE
//! in this crate for the BSD-2-Clause terms and the upstream notice.
//!
//! ```
//! assert_eq!(vaptvupt_xxh64::hash(b"", 0), 0xef46_db37_51d8_e999);
//! ```

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

#[inline]
fn merge_round(acc: u64, value: u64) -> u64 {
    (acc ^ round(0, value)).wrapping_mul(P1).wrapping_add(P4)
}

#[inline]
fn read_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(input[offset..offset + 8].try_into().expect("bounded chunk"))
}

#[inline]
fn read_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(input[offset..offset + 4].try_into().expect("bounded chunk"))
}

fn initial_lanes(seed: u64) -> [u64; 4] {
    [
        seed.wrapping_add(P1).wrapping_add(P2),
        seed.wrapping_add(P2),
        seed,
        seed.wrapping_sub(P1),
    ]
}

#[inline]
fn absorb(lanes: &mut [u64; 4], stripe: &[u8; 32]) {
    for (i, lane) in lanes.iter_mut().enumerate() {
        *lane = round(*lane, read_u64(stripe, i * 8));
    }
}

fn merge_lanes(lanes: [u64; 4]) -> u64 {
    let [a, b, c, d] = lanes;
    let hash = a
        .rotate_left(1)
        .wrapping_add(b.rotate_left(7))
        .wrapping_add(c.rotate_left(12))
        .wrapping_add(d.rotate_left(18));
    lanes.into_iter().fold(hash, merge_round)
}

/// Compute XXH64 over one slice. Use seed zero for a VaptVupt frame.
pub fn hash(mut input: &[u8], seed: u64) -> u64 {
    let len = input.len() as u64;
    let base = if input.len() >= 32 {
        let mut lanes = initial_lanes(seed);
        while let Some((stripe, rest)) = input.split_first_chunk::<32>() {
            absorb(&mut lanes, stripe);
            input = rest;
        }
        merge_lanes(lanes)
    } else {
        seed.wrapping_add(P5)
    };
    finish(base.wrapping_add(len), input)
}

/// Incremental XXH64 for a frame supplied in chunks. The state owns its
/// partial stripe, so callers can immediately reuse each input buffer.
pub struct Xxh64 {
    seed: u64,
    lanes: [u64; 4],
    tail: [u8; 32],
    len: u64,
    has_stripe: bool,
}

impl Xxh64 {
    /// Start a checksum with the given seed. VaptVupt frames use zero.
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            lanes: initial_lanes(seed),
            tail: [0; 32],
            len: 0,
            has_stripe: false,
        }
    }

    /// Rebuild a state from the lanes, partial stripe and total length
    /// returned by [`Xxh64::parts`], as stored in `vv_xxh64_state_t`.
    pub fn from_parts(seed: u64, lanes: [u64; 4], tail: [u8; 32], len: u64) -> Self {
        Self {
            seed,
            lanes,
            tail,
            len,
            has_stripe: len >= 32,
        }
    }

    /// The lanes, partial stripe and total length, for [`Xxh64::from_parts`].
    pub fn parts(&self) -> ([u64; 4], [u8; 32], u64) {
        (self.lanes, self.tail, self.len)
    }

    /// Append the next chunk. An empty slice leaves the state unchanged.
    pub fn update(&mut self, mut input: &[u8]) {
        let pending = (self.len % 32) as usize;
        self.len = self.len.wrapping_add(input.len() as u64);
        if pending != 0 {
            let fill = input.len().min(32 - pending);
            self.tail[pending..pending + fill].copy_from_slice(&input[..fill]);
            if pending + fill < 32 {
                return;
            }
            absorb(&mut self.lanes, &self.tail);
            self.has_stripe = true;
            input = &input[fill..];
        }
        while let Some((stripe, rest)) = input.split_first_chunk::<32>() {
            absorb(&mut self.lanes, stripe);
            self.has_stripe = true;
            input = rest;
        }
        self.tail[..input.len()].copy_from_slice(input);
    }

    /// Return the checksum of the bytes seen so far. Further updates are valid.
    pub fn digest(&self) -> u64 {
        let base = if self.has_stripe {
            merge_lanes(self.lanes)
        } else {
            self.seed.wrapping_add(P5)
        };
        finish(
            base.wrapping_add(self.len),
            &self.tail[..(self.len % 32) as usize],
        )
    }
}

fn finish(mut hash: u64, input: &[u8]) -> u64 {
    let mut offset = 0;
    while input.len() - offset >= 8 {
        let lane = read_u64(input, offset)
            .wrapping_mul(P2)
            .rotate_left(31)
            .wrapping_mul(P1);
        hash = (hash ^ lane)
            .rotate_left(27)
            .wrapping_mul(P1)
            .wrapping_add(P4);
        offset += 8;
    }
    if input.len() - offset >= 4 {
        hash ^= u64::from(read_u32(input, offset)).wrapping_mul(P1);
        hash = hash.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        offset += 4;
    }
    while offset < input.len() {
        hash ^= u64::from(input[offset]).wrapping_mul(P5);
        hash = hash.rotate_left(11).wrapping_mul(P1);
        offset += 1;
    }

    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^ (hash >> 32)
}

#[cfg(test)]
mod tests {
    use super::hash;

    // Upstream libxxhash 0.8.3 outputs recorded in tests/test_xxh64.c.
    const VECTORS: &[(usize, [u64; 3])] = &[
        (
            0,
            [
                0xef46_db37_51d8_e999,
                0xd5af_ba13_36a3_be4b,
                0x6ec6_d05f_61c7_e7a7,
            ],
        ),
        (
            1,
            [
                0xf592_c0c7_639c_4cb6,
                0x653c_e83b_affa_4f91,
                0x11c1_5bc6_4227_a259,
            ],
        ),
        (
            3,
            [
                0x22c0_8528_601d_4f27,
                0x5ebf_da8c_9072_a30d,
                0x680f_b1b0_72b1_2822,
            ],
        ),
        (
            4,
            [
                0xfb1e_5cf2_f1ae_4d95,
                0x76c2_35e6_330f_623d,
                0x1a24_432c_e8cc_a8ab,
            ],
        ),
        (
            7,
            [
                0x5613_ac51_0496_c04e,
                0xe755_81b7_bfa1_5ec7,
                0xeb83_e677_abc7_457f,
            ],
        ),
        (
            8,
            [
                0x57cb_2b75_21f3_e21a,
                0xfbbe_e60b_a1ff_4594,
                0x0eac_b01d_241d_894d,
            ],
        ),
        (
            9,
            [
                0xc3f1_d097_7525_7b66,
                0xb07b_63c7_11f0_f9ba,
                0x9b98_a7a5_5393_f326,
            ],
        ),
        (
            15,
            [
                0x90a9_714e_b00e_8d29,
                0xa362_247c_52f7_6975,
                0x6e06_09ff_46df_0f7e,
            ],
        ),
        (
            16,
            [
                0xc684_3cef_9972_1174,
                0x8381_704f_1079_4f13,
                0x23a8_cf6a_d53b_5290,
            ],
        ),
        (
            31,
            [
                0xe4a0_e629_e519_a4ae,
                0x30c4_94e3_d8ea_5c92,
                0x5c59_f004_b661_1b70,
            ],
        ),
        (
            32,
            [
                0xcc6b_8aaa_da79_0b2d,
                0xe73a_ccc7_5e54_1b60,
                0x7b07_2322_41d2_ce0c,
            ],
        ),
        (
            33,
            [
                0x35ec_4985_0475_a832,
                0x0fd4_b348_0797_1da4,
                0x7b94_d2f1_9b05_1eff,
            ],
        ),
        (
            63,
            [
                0xbf9f_0ba3_cf95_b28a,
                0x09ab_c95b_9a7f_a569,
                0xa4bd_f9e7_d15f_7ed0,
            ],
        ),
        (
            64,
            [
                0x155c_cce4_bf32_befc,
                0x166d_fdfd_b0c6_703e,
                0xd10d_fae7_e9e3_edec,
            ],
        ),
        (
            65,
            [
                0xda5e_e441_a595_cfb8,
                0xba4c_674a_d6c9_34a1,
                0xf9a5_2a50_c1b7_ebf1,
            ],
        ),
        (
            95,
            [
                0xeb8f_a2ed_c955_0675,
                0x14e9_fd5f_9786_eb08,
                0xb7ed_da41_1944_622e,
            ],
        ),
        (
            96,
            [
                0x7c87_4b79_5fa7_ab0c,
                0x7285_2dd1_605e_b34c,
                0x1fc4_cefc_d63e_5391,
            ],
        ),
        (
            97,
            [
                0x665a_ae9f_f640_96d9,
                0xfb0a_a670_69eb_2bbd,
                0xfcfc_09ec_0df7_46c8,
            ],
        ),
        (
            255,
            [
                0x178e_a4a7_d231_9abe,
                0x6c10_2d1f_bdae_d12f,
                0x83af_98e2_2622_0a71,
            ],
        ),
        (
            256,
            [
                0x43c9_2f09_cb3e_28cf,
                0xef03_37c0_c37a_2ab2,
                0x81f1_b189_17fe_0860,
            ],
        ),
        (
            257,
            [
                0x5f0f_93c2_b91f_a7db,
                0x74a6_5f87_d955_8e26,
                0x36c9_ec88_6f37_e9e7,
            ],
        ),
    ];

    #[test]
    fn matches_c_encoder_vectors_at_boundaries_and_seeds() {
        let seeds = [0, 1, 0x9e37_79b1_85eb_ca87];
        let mut data = [0u8; 257];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(37).wrapping_add(11);
        }
        for &(len, expected) in VECTORS {
            for (seed_index, &seed) in seeds.iter().enumerate() {
                assert_eq!(
                    hash(&data[..len], seed),
                    expected[seed_index],
                    "len={len} seed={seed_index}"
                );
            }
        }
    }
}
