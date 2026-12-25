// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Branch-conversion filters that match `src/vv_bcj.c` byte for byte.
//!
//! Both transforms are bijections on arbitrary input. `encoding` selects the
//! forward (compress-side) direction; the decoder uses the inverse.

fn sign_byte(b: u8) -> bool {
    b == 0x00 || b == 0xFF
}

/// x86 CALL/JMP displacement conversion. `ip` is the stream position of
/// `data[0]`. The last four bytes are never modified. Returns the number of
/// leading bytes the scan processed.
pub fn x86(data: &mut [u8], ip: u32, encoding: bool) -> usize {
    let size = data.len();
    if size < 5 {
        return 0;
    }
    let limit = size - 4;
    let ip = ip.wrapping_add(5);
    let mut pos = 0usize;
    let mut mask = 0u32;
    loop {
        let mut p = pos;
        while p < limit && data[p] & 0xFE != 0xE8 {
            p += 1;
        }
        let skipped = p - pos;
        pos = p;
        if p >= limit {
            return pos;
        }
        if skipped > 2 {
            mask = 0;
        } else {
            mask >>= skipped;
            // mask <= 7 here, so the index stays below p + 4 < size.
            if mask != 0 && (mask > 4 || mask == 3 || sign_byte(data[p + (mask >> 1) as usize + 1]))
            {
                mask = (mask >> 1) | 4;
                pos += 1;
                continue;
            }
        }
        if sign_byte(data[p + 4]) {
            let mut v = u32::from_le_bytes([data[p + 1], data[p + 2], data[p + 3], data[p + 4]]);
            let cur = ip.wrapping_add(pos as u32);
            pos += 5;
            let step = |v: u32| {
                if encoding {
                    v.wrapping_add(cur)
                } else {
                    v.wrapping_sub(cur)
                }
            };
            v = step(v);
            if mask != 0 {
                let shift = (mask & 6) << 2;
                if sign_byte((v >> shift) as u8) {
                    v ^= (0x100u32 << shift).wrapping_sub(1);
                    v = step(v);
                }
                mask = 0;
            }
            let bytes = v.to_le_bytes();
            data[p + 1..p + 4].copy_from_slice(&bytes[..3]);
            data[p + 4] = 0u8.wrapping_sub(bytes[3] & 1);
        } else {
            mask = (mask >> 1) | 4;
            pos += 1;
        }
    }
}

/// AArch64 BL and ADRP immediate conversion over whole 4-byte words.
/// Returns the number of bytes processed.
pub fn arm64(data: &mut [u8], ip: u32, encoding: bool) -> usize {
    if data.len() < 4 {
        return 0;
    }
    let limit = data.len() & !3;
    for (index, word) in data[..limit].chunks_exact_mut(4).enumerate() {
        let pos = (index * 4) as u32;
        let mut insn = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        let at = ip.wrapping_add(pos);
        let apply = |imm: u32, cur: u32, bits: u32| {
            let moved = if encoding {
                imm.wrapping_add(cur)
            } else {
                imm.wrapping_sub(cur)
            };
            moved & bits
        };
        if insn >> 26 == 0x25 {
            let imm = apply(insn & 0x03FF_FFFF, at >> 2, 0x03FF_FFFF);
            insn = (insn & 0xFC00_0000) | imm;
        } else if insn & 0x9F00_0000 == 0x9000_0000 {
            let imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7FFFF) << 2);
            let imm = apply(imm, at >> 12, 0x001F_FFFF);
            insn = (insn & 0x9F00_001F) | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5);
        } else {
            continue;
        }
        word.copy_from_slice(&insn.to_le_bytes());
    }
    limit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(seed: &mut u64, buf: &mut [u8]) {
        for b in buf {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            // Bias toward branch opcodes and sign bytes to exercise every path.
            *b = match *seed % 6 {
                0 => 0xE8,
                1 => 0xE9,
                2 => 0x00,
                3 => 0xFF,
                4 => 0x94,
                _ => (*seed >> 24) as u8,
            };
        }
    }

    #[test]
    fn filters_invert_on_arbitrary_input() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut buf = [0u8; 300];
        for len in 0..buf.len() {
            fill(&mut seed, &mut buf[..len]);
            let original = buf;
            x86(&mut buf[..len], 0, true);
            x86(&mut buf[..len], 0, false);
            assert_eq!(buf[..len], original[..len], "x86 length {len}");
            arm64(&mut buf[..len], 0, true);
            arm64(&mut buf[..len], 0, false);
            assert_eq!(buf[..len], original[..len], "arm64 length {len}");
        }
    }

    #[test]
    fn x86_converts_a_call() {
        // CALL rel32 = 0x10 at position 3: absolute target = 3 + 5 + 0x10.
        let mut buf = [
            0x90, 0x90, 0x90, 0xE8, 0x10, 0, 0, 0, 0x90, 0x90, 0x90, 0x90,
        ];
        x86(&mut buf, 0, true);
        assert_eq!(buf[4..8], [0x18, 0, 0, 0]);
    }

    #[test]
    fn arm64_converts_bl_and_adrp() {
        // BL +1 word at byte 4 becomes word index 2; ADRP at byte 8 keeps page 0.
        let mut buf = [0u8; 12];
        buf[4..8].copy_from_slice(&0x9400_0001u32.to_le_bytes());
        buf[8..12].copy_from_slice(&0x9000_0000u32.to_le_bytes());
        arm64(&mut buf, 0, true);
        assert_eq!(
            u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            0x9400_0002
        );
        assert_eq!(
            u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            0x9000_0000
        );
    }
}
