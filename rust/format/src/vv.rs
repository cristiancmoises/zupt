// SPDX-License-Identifier: GPL-3.0-or-later
// VaptVupt v1 wire layout from include/vaptvupt.h and src/vv_decoder.c.
// Copyright (c) 2025-2026 Cristian Cezar Moisés
use crate::{checksum::xxh64, invalid, lz};
use std::io::{self, Read};
use zeroize::Zeroizing;

pub(super) fn field<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn payload<'a>(input: &mut &'a [u8], len: usize) -> io::Result<&'a [u8]> {
    input
        .split_off(..len)
        .ok_or_else(|| invalid("truncated VaptVupt payload"))
}

// Inverse x86 BCJ from src/vv_bcj.c, adapted there from Igor Pavlov's
// public-domain LZMA SDK Bra86.c (see THIRD-PARTY-NOTICES.md).
fn undo_x86_bcj(data: &mut [u8]) {
    let limit = data.len().saturating_sub(4);
    let mut pos = 0;
    let mut mask = 0usize;
    while pos < limit {
        let Some(skipped) = data[pos..limit].iter().position(|&b| b & 0xfe == 0xe8) else {
            break;
        };
        pos += skipped;
        mask = if skipped > 2 { 0 } else { mask >> skipped };
        // Nearby opcode bytes can also be part of another branch's operand.
        if mask != 0 && (mask > 4 || mask == 3 || matches!(data[pos + (mask >> 1) + 1], 0 | 0xff)) {
            mask = (mask >> 1) | 4;
            pos += 1;
            continue;
        }
        let operand = data[pos + 1..]
            .first_chunk_mut::<4>()
            .expect("full x86 operand");
        if !matches!(operand[3], 0 | 0xff) {
            mask = (mask >> 1) | 4;
            pos += 1;
            continue;
        }
        let next_ip = (pos + 5) as u32;
        let mut value = u32::from_le_bytes(*operand).wrapping_sub(next_ip);
        if mask != 0 {
            let shift = (mask & 6) << 2;
            if matches!((value >> shift) as u8, 0 | 0xff) {
                value = (value ^ ((0x100u32 << shift) - 1)).wrapping_sub(next_ip);
            }
        }
        *operand = value.to_le_bytes();
        operand[3] = 0u8.wrapping_sub(operand[3] & 1);
        mask = 0;
        pos += 5;
    }
}

// Inverse of vv_bcj_arm64 in src/vv_bcj.c. The frame starts at IP zero.
fn undo_arm64_bcj(data: &mut [u8]) {
    for (index, bytes) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let insn = u32::from_le_bytes(*bytes);
        let index = index as u32;
        let restored = if insn >> 26 == 0x25 {
            // BL carries a signed 26-bit displacement in instruction words.
            (insn & 0xfc00_0000) | (insn.wrapping_sub(index) & 0x03ff_ffff)
        } else if insn & 0x9f00_0000 == 0x9000_0000 {
            // ADRP splits its 21-bit page delta between immlo and immhi.
            let imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2);
            let relative = imm.wrapping_sub(index >> 10); // 1024 words per 4 KiB page
            (insn & 0x9f00_001f) | ((relative & 3) << 29) | (((relative >> 2) & 0x7ffff) << 5)
        } else {
            continue;
        };
        *bytes = restored.to_le_bytes();
    }
}

// H, A, I and C share a literal-section header followed by stripped LZ tokens.
fn decode_literal_block(
    tag: u8,
    mut body: &[u8],
    output: &mut Vec<u8>,
    end: usize,
    frame_start: usize,
    window: u8,
) -> io::Result<()> {
    let decode_literals: fn(&[u8], usize) -> io::Result<Vec<u8>> = match tag {
        b'H' => |data, n| crate::vv_huffman::literals(data, n, false),
        b'A' => |data, n| crate::vv_ans::literals(data, n, false),
        b'I' => |data, n| crate::vv_ans::literals(data, n, true),
        b'C' => crate::vv_ans::context_literals,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported VaptVupt literal tag",
            ))
        }
    };
    let count = usize::from(u16::from_le_bytes(field(&mut body)?));
    let encoded = usize::from(u16::from_le_bytes(field(&mut body)?));
    if count > end - output.len() {
        return Err(invalid("VaptVupt literal count exceeds block size"));
    }
    let section = payload(&mut body, encoded)?;
    let literals = Zeroizing::new(decode_literals(section, count)?);
    lz::decode_tokens(body, Some(&literals), output, end, frame_start, window, 4)
}

pub(super) fn decode(mut input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::new());
    output.try_reserve_exact(size)?;
    while !input.is_empty() {
        if u32::from_le_bytes(field(&mut input)?) != 0x56560100 {
            return Err(invalid("invalid VaptVupt magic"));
        }
        let [version, flags, _mode_hint, window] = field(&mut input)?;
        if version != 1 || !(10..=24).contains(&window) {
            return Err(invalid("invalid VaptVupt frame header"));
        }
        if flags & !(1 | 4 | 8) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported VaptVupt frame flags",
            ));
        }
        if flags & 12 == 12 {
            return Err(invalid("conflicting VaptVupt branch filters"));
        }
        let declared = u64::from_le_bytes(field(&mut input)?);
        let start = output.len();
        let frame_limit = if declared == 0 {
            size
        } else {
            if declared > (size - start) as u64 {
                return Err(invalid("invalid VaptVupt frame size"));
            }
            start + declared as usize
        };
        loop {
            let header = u32::from_le_bytes(field(&mut input)?);
            let len = (header >> 3) as usize;
            if len > 1 << 20 || len > frame_limit - output.len() {
                return Err(invalid("invalid VaptVupt block size"));
            }
            let end = output.len() + len;
            match header & 3 {
                0 => output.extend_from_slice(payload(&mut input, len)?),
                1 | 3 => {
                    let [a, b, c] = field(&mut input)?;
                    let encoded = u32::from_le_bytes([a, b, c, 0]) as usize;
                    let block = payload(&mut input, encoded)?;
                    if header & 3 == 1 {
                        lz::decode_tokens(block, None, &mut output, end, start, window, 4)?;
                    } else {
                        let (tag, body) = block
                            .split_first()
                            .ok_or_else(|| invalid("missing VaptVupt entropy tag"))?;
                        if matches!(tag, b'S' | b'T') {
                            crate::vv_sequence::decode(
                                *tag,
                                body,
                                &mut output,
                                end,
                                start,
                                window,
                            )?;
                        } else {
                            decode_literal_block(*tag, body, &mut output, end, start, window)?;
                        }
                    }
                }
                _ => output.resize(end, field::<1>(&mut input)?[0]), // RLE
            }
            if header & 4 != 0 {
                break;
            }
        }
        if declared != 0 && output.len() != frame_limit {
            return Err(invalid("VaptVupt frame size mismatch"));
        }
        if flags & 1 != 0 {
            let checksum = u64::from_le_bytes(field(&mut input)?);
            if u32::from_le_bytes(field(&mut input)?) != 0x56564e44
                || checksum != xxh64(&output[start..])
            {
                return Err(invalid("invalid VaptVupt footer"));
            }
        }
        // The optional frame checksum covers filtered bytes. The outer ZUPT
        // DATA checksum covers the original bytes after this inverse.
        if flags & 4 != 0 {
            undo_x86_bcj(&mut output[start..]);
        } else if flags & 8 != 0 {
            undo_arm64_bcj(&mut output[start..]);
        }
    }
    if output.len() != size {
        return Err(invalid("VaptVupt output size mismatch"));
    }
    Ok(std::mem::take(&mut *output))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(flags: u8, window: u8, size: u64) -> Vec<u8> {
        let mut data = vec![0, 1, 0x56, 0x56, 1, flags, 0, window];
        data.extend(size.to_le_bytes());
        data
    }

    #[test]
    fn history_spans_blocks_and_resets_at_frame_boundaries() {
        let mut wire = frame(0, 17, 65540);
        wire.extend(((65536u32 << 3) | 2).to_le_bytes());
        wire.push(b'X');
        let mut last_block = ((4u32 << 3) | 5).to_le_bytes().to_vec();
        last_block.extend([4, 0, 0, 0, 0, 0, 1]); // offset 65536
        wire.extend(&last_block);
        assert_eq!(decode(&wire, 65540).unwrap(), vec![b'X'; 65540]);
        wire.extend(frame(0, 17, 4));
        wire.extend(last_block);
        assert!(decode(&wire, 65544).is_err());
    }

    #[test]
    fn validates_frame_checksum_size_and_truncation() {
        let mut wire = frame(1, 16, 3);
        wire.extend((3u32 << 3 | 4).to_le_bytes());
        wire.extend(b"abc");
        wire.extend(xxh64(b"abc").to_le_bytes());
        wire.extend(0x56564e44u32.to_le_bytes());
        assert_eq!(decode(&wire, 3).unwrap(), b"abc");
        assert!(decode(&wire, 2).is_err());
        for len in 0..wire.len() {
            assert!(decode(&wire[..len], 3).is_err());
        }
        wire[23] ^= 1;
        assert!(decode(&wire, 3).is_err());
    }

    #[test]
    fn x86_adjacent_opcodes_match_the_c_inverse() {
        // Operand MSB 0x01 skips the first candidate. The next candidate
        // triggers the rolling-mask correction before the final jump.
        let mut bytes = [0xe8, 0xe9, 3, 0, 1, 0, 0xe9, 0, 0, 0, 0xff];
        undo_x86_bcj(&mut bytes);
        assert_eq!(
            bytes,
            [0xe8, 0xe9, 0xfc, 0xff, 0xfe, 0, 0xe9, 0xf5, 0xff, 0xff, 0]
        );
    }

    #[test]
    fn x86_filter_crosses_blocks_and_restarts_at_each_frame() {
        let filtered = [0xe8, 5, 0, 0, 0, 0xe9];
        let mut first = frame(5, 16, 6);
        first.extend((2u32 << 3).to_le_bytes());
        first.extend(&filtered[..2]);
        first.extend(((4u32 << 3) | 4).to_le_bytes());
        first.extend(&filtered[2..]);
        first.extend(xxh64(&filtered).to_le_bytes());
        first.extend(0x56564e44u32.to_le_bytes());
        let wire = first.repeat(2);
        let expected = [0xe8, 0, 0, 0, 0, 0xe9].repeat(2);
        assert_eq!(decode(&wire, expected.len()).unwrap(), expected);
        first[30] ^= 1; // first byte of the inner checksum
        assert!(decode(&first, 6).is_err());
    }

    #[test]
    fn arm64_restores_words_and_pages_from_each_frame_origin() {
        let mut filtered = vec![0; 4096];
        filtered.extend(0x9400_0000u32.to_le_bytes()); // BL at word 1024
        filtered.extend(0x9000_0007u32.to_le_bytes()); // ADRP x7 at page 1
        filtered.extend(0x1400_0000u32.to_le_bytes()); // B is never filtered
        filtered.extend(0x1000_0009u32.to_le_bytes()); // ADR is never filtered
        filtered.extend([0xab, 0xcd, 0xef]);
        let size = filtered.len();
        let mut wire = frame(9, 16, size as u64);
        wire.extend((2u32 << 3).to_le_bytes()); // split the first word across two RAW blocks
        wire.extend(&filtered[..2]);
        wire.extend(((((size - 2) as u32) << 3) | 4).to_le_bytes());
        wire.extend(&filtered[2..]);
        wire.extend(xxh64(&filtered).to_le_bytes());
        wire.extend(0x56564e44u32.to_le_bytes());
        let mut expected = filtered;
        expected[4096..4100].copy_from_slice(&0x97ff_fc00u32.to_le_bytes());
        expected[4100..4104].copy_from_slice(&0xf0ff_ffe7u32.to_le_bytes());
        assert_eq!(
            decode(&wire.repeat(2), size * 2).unwrap(),
            expected.repeat(2)
        );
        wire[5] |= 4;
        assert_eq!(
            decode(&wire, size).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn huffman_block_bounds_the_literal_and_token_streams_independently() {
        // One literal (symbol 1), a length-four match at distance one, then one literal (0).
        let valid = [2, 0, 3, 0, 1, 0x11, 1, 0x10, 1, 0, 0x10];
        let mut out = Vec::new();
        decode_literal_block(b'H', &valid, &mut out, 6, 0, 16).unwrap();
        assert_eq!(out, [1, 1, 1, 1, 1, 0]);
        for cut in 0..valid.len() {
            assert!(decode_literal_block(b'H', &valid[..cut], &mut Vec::new(), 6, 0, 16).is_err());
        }
        for (index, value) in [(0, 7), (0, 3), (0, 1), (2, 20), (8, 0), (8, 2)] {
            let mut damaged = valid;
            damaged[index] = value;
            assert!(decode_literal_block(b'H', &damaged, &mut Vec::new(), 6, 0, 16).is_err());
        }
    }

    #[test]
    fn reports_unknown_entropy_and_filters_as_unsupported() {
        let mut wire = frame(0, 16, 1);
        wire.extend(15u32.to_le_bytes()); // last entropy block, one output byte
        wire.extend([1, 0, 0, b'Z']);
        assert_eq!(
            decode(&wire, 1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        wire[5] = 2;
        wire[16] = 12; // last RAW block
        wire.push(b'x');
        assert_eq!(
            decode(&wire, 1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
