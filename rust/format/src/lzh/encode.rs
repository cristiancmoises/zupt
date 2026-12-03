// SPDX-License-Identifier: AGPL-3.0-or-later
// LZH encoder from src/zupt_lzh.c, copyright 2025-2026 Cristian Cezar Moisés.
use super::{distance_range, huffman, EXTRA, LENGTH};
use crate::codec_buffer::reserve_output;
use std::collections::HashMap;
use std::io;
use zeroize::Zeroizing;

fn zero_runs(input: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if input.iter().filter(|&&b| b == 0).count() <= input.len() / 8 {
        return Ok(None);
    }
    let cutoff = input.len() * 9 / 10;
    let mut out = Zeroizing::new(Vec::new());
    let mut pos = 0;
    while pos < input.len() {
        let byte = input[pos];
        if byte != 0 {
            reserve_output(&mut out, 1, cutoff)?;
            out.push(byte);
            pos += 1;
        } else {
            let run = input[pos..]
                .iter()
                .take(65535)
                .take_while(|&&b| b == 0)
                .count();
            let needed = 2 * run.div_ceil(255);
            if out.len() + needed >= cutoff {
                return Ok(None);
            }
            reserve_output(&mut out, needed, cutoff)?;
            if run == 1 {
                out.extend_from_slice(&[0, 0]);
            } else {
                let mut left = run;
                while left != 0 {
                    let n = left.min(255);
                    out.extend_from_slice(&[0, n as u8]);
                    left -= n;
                }
            }
            pos += run;
        }
        if out.len() >= cutoff {
            return Ok(None);
        }
    }
    Ok(Some(std::mem::take(&mut *out)))
}

struct Parser<'a> {
    data: &'a [u8],
    heads: HashMap<u32, u32>,
    chain: Vec<u32>,
    window: usize,
    depth: usize,
    lazy: usize,
    minimum: usize,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], level: u8) -> io::Result<Self> {
        let (window, depth, lazy, minimum) = match level.clamp(1, 9) {
            1 => (1 << 16, 12, 0, 4),
            2 => (1 << 17, 24, 1, 4),
            3 => (1 << 17, 48, 1, 3),
            4 => (1 << 18, 96, 2, 3),
            5 => (1 << 19, 160, 2, 3),
            6 => (1 << 19, 256, 3, 3),
            7 => (1 << 20, 384, 3, 3),
            8 => (1 << 20, 512, 3, 3),
            _ => (1 << 20, 768, 3, 3),
        };
        let mut heads = HashMap::new();
        heads.try_reserve(data.len().min(1 << 20))?;
        let mut chain = Vec::new();
        let size = window.min(data.len());
        chain.try_reserve_exact(size)?;
        chain.resize(size, u32::MAX);
        Ok(Self {
            data,
            heads,
            chain,
            window,
            depth,
            lazy,
            minimum,
        })
    }

    fn bucket(&self, pos: usize) -> Option<u32> {
        let word = self.data.get(pos..pos + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(word).wrapping_mul(2654435761) >> 12)
    }

    fn insert(&mut self, pos: usize) {
        if let Some(key) = self.bucket(pos) {
            self.chain[pos % self.window] = self.heads.insert(key, pos as u32).unwrap_or(u32::MAX);
        }
    }

    fn best(&self, pos: usize) -> Option<(usize, usize)> {
        let mut candidate = *self.heads.get(&self.bucket(pos)?)? as usize;
        let mut best = self.minimum - 1;
        let mut result = None;
        let limit = (self.data.len() - pos).min(4322);
        for probe in 0..self.depth {
            if candidate >= pos || pos - candidate > self.window {
                break;
            }
            if best < limit
                && self.data[candidate + best] == self.data[pos + best]
                && self.data[candidate..candidate + 2] == self.data[pos..pos + 2]
            {
                let mut n = 2;
                while n + 8 <= limit
                    && self.data[candidate + n..candidate + n + 8]
                        == self.data[pos + n..pos + n + 8]
                {
                    n += 8;
                }
                while n < limit && self.data[candidate + n] == self.data[pos + n] {
                    n += 1;
                }
                if n > best {
                    best = n;
                    result = Some((n, pos - candidate));
                    if n == 4322 || (n >= 512 && probe > self.depth / 4) {
                        break;
                    }
                }
            }
            candidate = self.chain[candidate % self.window] as usize;
        }
        result
    }

    fn walk(&mut self, mut emit: impl FnMut(usize, Option<Match>)) {
        self.heads.clear();
        let mut pos = 0;
        while pos < self.data.len() {
            let Some(mut matched) = self.best(pos) else {
                emit(usize::from(self.data[pos]), None);
                self.insert(pos);
                pos += 1;
                continue;
            };
            if self.lazy == 0 {
                self.insert(pos);
            }
            for _ in 0..self.lazy {
                self.insert(pos);
                let Some(next) = self.best(pos + 1) else {
                    break;
                };
                if next.0 <= matched.0 + 1 {
                    break;
                }
                emit(usize::from(self.data[pos]), None);
                pos += 1;
                matched = next;
            }
            let (len, dist) = matched;
            let li = LENGTH.partition_point(|&base| base <= len) - 1;
            let dc = if dist <= 4 {
                dist - 1
            } else {
                let power = (dist - 1).ilog2() as usize;
                2 * power + (((dist - 1) >> (power - 1)) & 1)
            };
            emit(257 + li, Some(Match { len, dist, dc }));
            for i in pos + 1..pos + len {
                self.insert(i);
            }
            pos += len;
        }
        emit(256, None);
    }
}

struct Match {
    len: usize,
    dist: usize,
    dc: usize,
}

struct Bits {
    output: Zeroizing<Vec<u8>>,
    pending: Zeroizing<u32>,
    count: usize,
}
impl Bits {
    fn put(&mut self, value: usize, len: usize) {
        *self.pending |= (value as u32) << self.count;
        self.count += len;
        while self.count >= 8 {
            self.output.push(*self.pending as u8);
            *self.pending >>= 8;
            self.count -= 8;
        }
    }
    fn code(&mut self, c: huffman::Code) {
        self.put(usize::from(c.bits), usize::from(c.len));
    }
}

pub(crate) fn compress(input: &[u8], level: u8) -> io::Result<Option<Vec<u8>>> {
    compress_with_prefix(input, level, &[])
}

/// Include the caller's codec prefix in the size comparison. Parse twice to
/// bound memory independently of the number of literal tokens.
pub(super) fn compress_with_prefix(
    input: &[u8],
    level: u8,
    prefix: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    if input.len() <= prefix.len() {
        return Ok(None);
    }
    let transformed = zero_runs(input)?.map(Zeroizing::new);
    let data = transformed.as_ref().map_or(input, |s| s.as_slice());
    let mut parser = Parser::new(data, level)?;
    let mut literals = [0u32; 293];
    let mut distances = [0u32; 40];
    parser.walk(|symbol, matched| {
        literals[symbol] += 1;
        if let Some(m) = matched {
            distances[m.dc] += 1;
        }
    });
    let ll = &literals[..=literals.iter().rposition(|&n| n != 0).unwrap()];
    let dd = &distances[..=distances.iter().rposition(|&n| n != 0).unwrap_or(0)];
    let codes = huffman::codes(ll);
    let d_codes = huffman::codes(dd);
    let mut header = Zeroizing::new(Vec::new());
    // At most one length byte per code, plus both length fields, flags and sizes.
    header.try_reserve_exact(prefix.len() + 13 + codes.len() + d_codes.len())?;
    header.extend_from_slice(prefix);
    header.push(u8::from(transformed.is_some()));
    if transformed.is_some() {
        header.extend_from_slice(&(input.len() as u32).to_le_bytes());
    }
    header.extend_from_slice(&(ll.len() as u16).to_le_bytes());
    header.extend_from_slice(&(dd.len() as u16).to_le_bytes());
    huffman::append_lengths(&mut header, &codes);
    huffman::append_lengths(&mut header, &d_codes);
    let mut bits = 0u64;
    for (i, (&freq, code)) in ll.iter().zip(&codes).enumerate() {
        let extra = if i >= 257 { EXTRA[i - 257] } else { 0 };
        bits += u64::from(freq) * (usize::from(code.len) + extra) as u64;
    }
    for (i, (&freq, code)) in dd.iter().zip(&d_codes).enumerate() {
        bits += u64::from(freq) * (usize::from(code.len) + distance_range(i).1) as u64;
    }
    let bytes = bits.div_ceil(8);
    if header.len() as u64 + bytes >= input.len() as u64 {
        return Ok(None);
    }
    let final_size = header.len() + bytes as usize;
    reserve_output(&mut header, bytes as usize, final_size)?;
    let mut writer = Bits {
        output: header,
        pending: Zeroizing::new(0),
        count: 0,
    };
    parser.walk(|symbol, matched| {
        writer.code(codes[symbol]);
        if let Some(m) = matched {
            let i = symbol - 257;
            writer.put(m.len - LENGTH[i], EXTRA[i]);
            writer.code(d_codes[m.dc]);
            let (base, extra) = distance_range(m.dc);
            writer.put(m.dist - base, extra);
        }
    });
    if writer.count != 0 {
        writer.output.push(*writer.pending as u8);
    }
    Ok(Some(std::mem::take(&mut *writer.output)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_runs_preserve_reference_chunk_and_escape_boundaries() {
        let mut input = vec![0; 65536];
        input.extend([1, 0, 2]);
        let mut expected = [0, 255].repeat(257);
        expected.extend([0, 0, 1, 0, 0, 2]);
        assert_eq!(zero_runs(&input).unwrap().unwrap(), expected);
        let encoded = compress(&input, 7).unwrap().unwrap();
        assert_eq!(crate::lzh::decode(&encoded, input.len()).unwrap(), input);
    }
}
