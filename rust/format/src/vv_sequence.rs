// SPDX-License-Identifier: GPL-3.0-or-later
// VaptVupt 'S' and 'T' sequences from src/vv_ans.c.
// Copyright (c) 2025-2026 Cristian Cezar Moisés
use crate::{
    invalid,
    vv::{field, payload},
    vv_ans::{self, Bits, Table},
    vv_huffman,
};
use std::io;
use zeroize::Zeroizing;

const LL_BASE: [usize; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 24, 28, 32, 48, 64, 128, 256,
    512, 1024, 2048, 4096, 8192, 16384, 32768, 49152, 57344, 61440,
];
const LL_EXTRA: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 2, 4, 4, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 14, 13, 12, 12,
];
const ML_BASE: [usize; 36] = [
    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 24, 28, 32, 40, 48, 64, 96,
    128, 192, 256, 384, 512, 1024, 2048, 4096, 8192, 16384, 32768,
];
const ML_EXTRA: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 7, 9, 10,
    11, 12, 13, 14, 15,
];

fn table_header<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = u16::from_le_bytes(field(input)?);
    payload(input, usize::from(len))
}

pub(super) fn decode(
    tag: u8,
    mut input: &[u8],
    output: &mut Vec<u8>,
    end: usize,
    frame_start: usize,
    window: u8,
) -> io::Result<()> {
    // The T wire format shifts every S match-length base down by one.
    let match_shift = match tag {
        b'S' => 0,
        b'T' => 1,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported VaptVupt entropy tag",
            ))
        }
    };
    let min_match = ML_BASE[0] - match_shift;
    let size = end - output.len();
    let count = u32::from_le_bytes(field(&mut input)?) as usize;
    let [format] = field(&mut input)?;
    let encoded_len = u32::from_le_bytes(field(&mut input)?) as usize;
    let encoded = payload(&mut input, encoded_len)?;
    let matches = u32::from_le_bytes(field(&mut input)?) as usize;
    if count > size || matches > (size - count) / min_match || (count > 0 && encoded.is_empty()) {
        return Err(invalid("invalid VaptVupt sequence counts"));
    }
    let ml_header = table_header(&mut input)?;
    let of_header = table_header(&mut input)?;
    let ll_header = table_header(&mut input)?;
    let mut ml_state = u16::from_le_bytes(field(&mut input)?);
    let mut of_state = u16::from_le_bytes(field(&mut input)?);
    let mut ll_state = u16::from_le_bytes(field(&mut input)?);
    let bit_len = u32::from_le_bytes(field(&mut input)?) as usize;
    let mut bits = Bits::new(payload(&mut input, bit_len)?);
    if !input.is_empty() {
        return Err(invalid("trailing VaptVupt sequence data"));
    }
    if count == 0 && matches == 0 {
        return if size == 0 {
            Ok(())
        } else {
            Err(invalid("empty VaptVupt sequence block"))
        };
    }

    let ll = Table::new(ll_header, LL_BASE.len())?;
    let match_tables = if matches > 0 {
        Some((
            Table::new(ml_header, ML_BASE.len())?,
            Table::new(of_header, 27)?,
        ))
    } else {
        None
    };
    let decoded;
    let mut remaining = match format {
        0 if encoded.len() == count => encoded,
        1..=4 => {
            decoded = Zeroizing::new(if format <= 2 {
                vv_ans::literals(encoded, count, format == 1)?
            } else {
                vv_huffman::literals(encoded, count, format == 4)?
            });
            decoded.as_slice()
        }
        _ => return Err(invalid("invalid VaptVupt sequence literal format or size")),
    };
    let mut history = [0; 3];
    let mut matches_left = matches;
    let distance_limit = (1usize << window).min(if window <= 16 { 0xffff } else { 0xffffff });
    while !remaining.is_empty() || matches_left != 0 {
        let code = ll.symbol(&mut ll_state, &mut bits)?;
        let len = LL_BASE[code] + bits.read(LL_EXTRA[code])?;
        if len > end - output.len() {
            return Err(invalid("VaptVupt literal run exceeds block size"));
        }
        output.extend_from_slice(payload(&mut remaining, len)?);
        if matches_left == 0 {
            if len == 0 {
                return Err(invalid("empty VaptVupt literal run"));
            }
            continue;
        }
        let (ml, of) = match_tables
            .as_ref()
            .ok_or_else(|| invalid("missing VaptVupt match tables"))?;
        let code = of.symbol(&mut of_state, &mut bits)?;
        let distance = if code < 3 {
            history[code]
        } else {
            let extra = (code - 3) as u8;
            (1 << extra) + bits.read(extra)?
        };
        if distance == 0 || distance > distance_limit || distance > output.len() - frame_start {
            return Err(invalid("invalid VaptVupt sequence offset"));
        }
        if distance != history[0] {
            history = [distance, history[0], history[1]];
        }
        let code = ml.symbol(&mut ml_state, &mut bits)?;
        let len = ML_BASE[code] - match_shift + bits.read(ML_EXTRA[code])?;
        if len > end - output.len() {
            return Err(invalid("VaptVupt match exceeds block size"));
        }
        for _ in 0..len {
            output.push(output[output.len() - distance]);
        }
        matches_left -= 1;
    }
    if output.len() != end {
        return Err(invalid("VaptVupt sequence block size mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // One raw 'a', then a four-byte match at distance one. Singleton ANS
    // tables use zero bits. States and the sequence bitstream size are zero.
    fn one_match() -> Vec<u8> {
        let mut block = vec![1, 0, 0, 0, 0, 1, 0, 0, 0, b'a', 1, 0, 0, 0];
        for symbol in [0, 3, 1] {
            block.extend([2, 0, 1, symbol]);
        }
        block.extend([0; 10]);
        block
    }

    #[test]
    fn enforces_sequence_sizes_and_frame_local_history() {
        let mut block = one_match();
        let mut out = Vec::new();
        decode(b'S', &block, &mut out, 5, 0, 16).unwrap();
        assert_eq!(out, b"aaaaa");
        for cut in 0..block.len() {
            assert!(decode(b'S', &block[..cut], &mut Vec::new(), 5, 0, 16).is_err());
        }
        assert!(decode(b'S', &block, &mut Vec::new(), 4, 0, 16).is_err());
        block[21] = 4; // explicit distance two, only one byte in this frame
        assert!(decode(b'S', &block, &mut out, 10, 5, 16).is_err());
    }

    #[test]
    fn t_allows_a_three_byte_match_and_requires_the_exact_block_size() {
        let block = one_match();
        let mut out = Vec::new();
        decode(b'T', &block, &mut out, 4, 0, 16).unwrap();
        assert_eq!(out, b"aaaa");
        for size in [3, 5] {
            assert!(decode(b'T', &block, &mut Vec::new(), size, 0, 16).is_err());
        }
    }

    #[test]
    fn rejects_zero_progress_after_final_match() {
        let mut block = one_match();
        block[10..14].fill(0); // no matches
        block[25] = 0; // LL table emits an empty literal run
        assert!(decode(b'S', &block, &mut Vec::new(), 1, 0, 16).is_err());
    }
}
