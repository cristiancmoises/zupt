// SPDX-License-Identifier: AGPL-3.0-or-later
// Port of src/zupt_lz.c, copyright 2025-2026 Cristian Cezar Moisés.
use crate::codec_buffer::reserve_output;
use std::io;
use zeroize::Zeroizing;

const WINDOW: usize = 65535;
const HASH_BITS: u32 = 18;

struct Chains<'a> {
    input: &'a [u8],
    heads: Vec<u32>,
    previous: Vec<u32>,
    depth: usize,
}

impl<'a> Chains<'a> {
    fn new(input: &'a [u8], level: usize) -> io::Result<Self> {
        fn table(size: usize) -> io::Result<Vec<u32>> {
            let mut entries = Vec::new();
            entries.try_reserve_exact(size)?;
            entries.resize(size, u32::MAX);
            Ok(entries)
        }
        Ok(Self {
            input,
            heads: table(1 << HASH_BITS)?,
            previous: table(input.len().min(WINDOW))?,
            depth: 4 + level * level * 3,
        })
    }

    // C hashes a native-endian word. The token stream itself uses LE offsets.
    fn bucket(&self, pos: usize) -> usize {
        let word = u32::from_ne_bytes(self.input[pos..pos + 4].try_into().unwrap());
        (word.wrapping_mul(2654435761) >> (32 - HASH_BITS)) as usize
    }

    fn insert(&mut self, pos: usize) {
        let bucket = self.bucket(pos);
        self.previous[pos % WINDOW] = self.heads[bucket];
        // ZUPT limits raw frames to 256 MiB.
        self.heads[bucket] = pos as u32;
    }

    fn best(&self, pos: usize) -> Option<(usize, u16)> {
        let mut candidate = self.heads[self.bucket(pos)] as usize;
        let limit = (self.input.len() - pos).min(WINDOW);
        let mut best_len = 2;
        let mut result = None;
        for _ in 0..self.depth {
            if candidate >= pos || pos - candidate > WINDOW {
                break;
            }
            if best_len < limit && self.input[candidate + best_len] == self.input[pos + best_len] {
                let mut len = 0;
                while len < limit && self.input[candidate + len] == self.input[pos + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    result = Some((len, (pos - candidate) as u16));
                    if len >= 256 {
                        break;
                    }
                }
            }
            candidate = self.previous[candidate % WINDOW] as usize;
        }
        result
    }
}

fn extra_bytes(len: usize) -> usize {
    if len < 15 {
        0
    } else {
        1 + (len - 15) / 255
    }
}

fn extend_length(out: &mut Vec<u8>, len: usize) {
    if let Some(extra) = len.checked_sub(15) {
        out.resize(out.len() + extra / 255, 255);
        out.push((extra % 255) as u8);
    }
}

// Once a partial encoding reaches the input size it cannot beat STORE.
fn emit(
    out: &mut Vec<u8>,
    literals: &[u8],
    matched: Option<(usize, u16)>,
    raw_size: usize,
) -> io::Result<bool> {
    let lit = literals.len();
    let extra = matched.map_or(0, |(len, _)| len - 3);
    let needed = 1
        + extra_bytes(lit)
        + lit
        + if matched.is_some() {
            2 + extra_bytes(extra)
        } else {
            0
        };
    if out.len() + needed >= raw_size {
        return Ok(false);
    }
    reserve_output(out, needed, raw_size)?;
    out.push(((lit.min(15) << 4) | extra.min(15)) as u8);
    extend_length(out, lit);
    out.extend_from_slice(literals);
    if let Some((_, distance)) = matched {
        out.extend_from_slice(&distance.to_le_bytes());
        extend_length(out, extra);
    }
    Ok(true)
}

pub(super) fn compress(input: &[u8], level: u8) -> io::Result<Option<Vec<u8>>> {
    if input.len() < 6 {
        return Ok(None);
    }
    let level = usize::from(level.clamp(1, 9));
    let mut chains = Chains::new(input, level)?;
    let mut out = Zeroizing::new(Vec::new());
    let mut anchor = 0;
    let mut pos = 0;
    while pos + 4 <= input.len() {
        let Some(mut matched) = chains.best(pos) else {
            chains.insert(pos);
            pos += 1;
            continue;
        };
        chains.insert(pos);
        if level >= 3 && pos + 5 <= input.len() {
            if let Some(next) = chains.best(pos + 1) {
                if next.0 > matched.0 + 1 {
                    pos += 1;
                    matched = next;
                }
            }
        }
        if !emit(&mut out, &input[anchor..pos], Some(matched), input.len())? {
            return Ok(None);
        }
        let end = pos + matched.0;
        // When lazy matching advances, C omits the new match start from the chain.
        for i in pos + 1..end.min(input.len() - 3) {
            chains.insert(i);
        }
        pos = end;
        anchor = end;
    }
    // C emits a final literal token even when the last match ends at EOF.
    if emit(&mut out, &input[anchor..], None, input.len())? {
        Ok(Some(std::mem::take(&mut *out)))
    } else {
        Ok(None)
    }
}
