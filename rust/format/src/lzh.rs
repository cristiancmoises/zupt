// SPDX-License-Identifier: AGPL-3.0-or-later
// ZUPT LZH wire format from src/zupt_lzh.c, copyright 2025-2026 Cristian Cezar Moisés.
pub(super) mod encode;
mod huffman;
pub(super) mod predict;

use crate::invalid;
use std::io::{self, Read};
use zeroize::Zeroizing;

fn short() -> io::Error {
    invalid("invalid or truncated LZH index")
}

fn word(input: &mut &[u8]) -> io::Result<usize> {
    let mut bytes = [0; 2];
    input.read_exact(&mut bytes)?;
    Ok(u16::from_le_bytes(bytes).into())
}

struct Bits<'a> {
    input: &'a [u8],
    position: usize,
}
impl Bits<'_> {
    fn read(&mut self, count: usize) -> io::Result<usize> {
        let mut value = 0;
        for shift in 0..count {
            let byte = self.input.get(self.position / 8).ok_or_else(short)?;
            value |= usize::from((byte >> (self.position % 8)) & 1) << shift;
            self.position += 1;
        }
        Ok(value)
    }
}

// Canonical codes arrive most-significant bit first within each Huffman symbol.
struct Tree {
    counts: [usize; 16],
    symbols: Vec<usize>,
}
impl Tree {
    fn read(input: &mut &[u8], count: usize) -> io::Result<Self> {
        let field = word(input)?;
        let size = field & 0x7fff;
        let (mut data, rest) = input.split_at_checked(size).ok_or_else(short)?;
        *input = rest;
        let mut lengths = Vec::with_capacity(count);
        let mut previous = 0;
        while let Some((&code, rest)) = data.split_first() {
            data = rest;
            let (len, repeat) = match code {
                0..=15 => {
                    previous = code;
                    (code, 1)
                }
                16..=18 if field & 0x8000 != 0 => {
                    let (&extra, rest) = data.split_first().ok_or_else(short)?;
                    data = rest;
                    (
                        if code == 16 { previous } else { 0 },
                        usize::from(extra) + if code == 18 { 11 } else { 3 },
                    )
                }
                _ => return Err(short()),
            };
            if repeat > count - lengths.len() {
                return Err(short());
            }
            lengths.resize(lengths.len() + repeat, len);
        }
        if lengths.len() != count {
            return Err(short());
        }
        let mut counts = [0; 16];
        let mut symbols = Vec::with_capacity(count);
        let mut free = 1usize;
        for (bits, n) in counts.iter_mut().enumerate().skip(1) {
            for (symbol, &len) in lengths.iter().enumerate() {
                if usize::from(len) == bits {
                    *n += 1;
                    symbols.push(symbol);
                }
            }
            free = (free * 2).checked_sub(*n).ok_or_else(short)?;
        }
        Ok(Self { counts, symbols })
    }
    fn symbol(&self, bits: &mut Bits<'_>) -> io::Result<usize> {
        let (mut first, mut offset, mut code) = (0, 0, 0);
        for &n in &self.counts[1..] {
            code = code * 2 + bits.read(1)?;
            if code < first + n {
                return Ok(self.symbols[offset + code - first]);
            }
            offset += n;
            first = (first + n) * 2;
        }
        Err(short())
    }
}

const LENGTH: [usize; 36] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 259, 291, 355, 483, 739, 1251, 2275,
];
const EXTRA: [usize; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0, 5, 6, 7,
    8, 9, 10, 11,
];

fn distance_range(code: usize) -> (usize, usize) {
    let extra = (code / 2).saturating_sub(1);
    let base = if code < 4 {
        code + 1
    } else {
        1 + ((2 + code % 2) << extra)
    };
    (base, extra)
}

pub(super) fn decode(mut input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let [flags] = take::<1>(&mut input)?;
    if flags > 1 {
        return Err(short());
    }
    if flags == 1 && u32::from_le_bytes(take(&mut input)?) as usize != size {
        return Err(short());
    }
    let literals = word(&mut input)?;
    let distances = word(&mut input)?;
    if !(257..=293).contains(&literals) || !(1..=40).contains(&distances) {
        return Err(short());
    }
    let literal_tree = Tree::read(&mut input, literals)?;
    let distance_tree = Tree::read(&mut input, distances)?;
    let mut bits = Bits { input, position: 0 };
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(size)?;
    loop {
        match literal_tree.symbol(&mut bits)? {
            256 => break,
            literal @ 0..=255 if out.len() < size => out.push(literal as u8),
            symbol @ 257..=292 => {
                let i = symbol - 257;
                let length = LENGTH[i] + bits.read(EXTRA[i])?;
                let d = distance_tree.symbol(&mut bits)?;
                let (base, extra) = distance_range(d);
                let distance = base + bits.read(extra)?;
                if distance > out.len() || length > size - out.len() {
                    return Err(short());
                }
                for _ in 0..length {
                    let byte = out[out.len() - distance];
                    out.push(byte);
                }
            }
            _ => return Err(short()),
        }
    }
    if flags == 1 {
        let mut expanded = Zeroizing::new(Vec::new());
        expanded.try_reserve_exact(size)?;
        let mut it = out.iter().copied();
        while let Some(byte) = it.next() {
            let count = if byte == 0 {
                usize::from(it.next().unwrap_or(0)).max(1)
            } else {
                1
            };
            if count > size - expanded.len() {
                return Err(short());
            }
            let end = expanded.len() + count;
            expanded.resize(end, byte);
        }
        out = expanded;
    }
    if out.len() != size {
        return Err(short());
    }
    Ok(std::mem::take(&mut *out))
}

fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Undo the per-block XOR predictor described in src/zupt_predict.c.
pub(super) fn decode_predicted(input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let (flags, body) = input
        .split_first()
        .ok_or_else(|| invalid("missing LZHP flag"))?;
    if flags & 1 == 0 {
        return decode(body, size);
    }
    let (table, stream) = body
        .split_first_chunk::<256>()
        .ok_or_else(|| invalid("truncated LZHP prediction table"))?;
    let mut bytes = decode(stream, size)?;
    let mut previous = 0;
    for byte in &mut bytes {
        *byte ^= table[usize::from(previous)];
        previous = *byte;
    }
    Ok(bytes)
}

#[cfg(test)]
mod prediction_tests {
    use super::*;

    #[test]
    fn requires_flag_complete_table_and_lzh_stream() {
        for input in [&[][..], &[0], &[1; 256], &[1; 257]] {
            assert!(decode_predicted(input, 1).is_err());
        }
    }
}
