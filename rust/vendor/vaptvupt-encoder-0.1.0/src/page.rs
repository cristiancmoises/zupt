// SPDX-License-Identifier: Apache-2.0

//! Allocation-free FAST frame encoding with borrowed 16-bit tables.
//! The caller supplies initialized tables, a reusable frame buffer and an
//! epoch counter initially set to zero. Clear the frame buffer after use
//! when it contains sensitive data.

use crate::lz::{self, Config, MatchFinder, Parse};
use crate::{compress_bound, Error, Filter, Mode, Options, FOOTER_MAGIC, MAGIC};

pub const MAX_INPUT: usize = 65536;
pub const ROOTS: usize = 1 << lz::HASH_BITS;

/// Required frame scratch capacity for a page of at most max_input bytes.
pub fn scratch_size(max_input: usize) -> Option<usize> {
    (1..=MAX_INPUT)
        .contains(&max_input)
        .then(|| max_input + max_input / 255 + 1024)
}

struct PageMatcher<'a> {
    roots: &'a mut [u16],
    chain: &'a mut [u16],
    base: i32,
    mask: usize,
    config: Config,
    rep: [u32; 3],
}

impl MatchFinder for PageMatcher<'_> {
    #[inline(always)]
    fn config(&self) -> &Config {
        &self.config
    }
    #[inline(always)]
    fn reps(&self) -> &[u32; 3] {
        &self.rep
    }
    #[inline(always)]
    fn max_match(&self) -> usize {
        65535
    }
    #[inline(always)]
    fn candidate(&self, data: &[u8], pos: usize, end: usize) -> i32 {
        i32::from(self.roots[lz::hash(data, pos, end)]) - self.base
    }
    #[inline(always)]
    fn previous(&self, pos: usize) -> i32 {
        i32::from(self.chain[pos & self.mask]) - self.base
    }
    #[inline(always)]
    fn insert(&mut self, data: &[u8], pos: usize, end: usize) {
        if pos + 4 <= end {
            let hash = lz::hash(data, pos, end);
            self.chain[pos & self.mask] = self.roots[hash];
            self.roots[hash] = (self.base + pos as i32) as u16;
        }
    }
    #[inline(always)]
    fn update_rep(&mut self, offset: u32) {
        if offset != self.rep[0] {
            self.rep = [offset, self.rep[0], self.rep[1]];
        }
    }
    #[inline(always)]
    fn rep_match(&self, data: &[u8], pos: usize, end: usize) -> Option<(usize, usize)> {
        lz::rep_match4(data, pos, end, &self.rep, 65535)
    }
    #[inline(always)]
    fn chain_match(&self, data: &[u8], pos: usize, end: usize) -> (usize, usize) {
        self.single_probe(data, pos, end)
    }
}

/// Reserve disjoint position ranges, exactly as vv_page_begin does.
fn begin(next: &mut u32, length: usize) -> i32 {
    if length < 4 {
        return 0;
    }
    let positions = length as u32 - 3;
    let base = if *next == 0 || *next > MAX_INPUT as u32 - positions {
        1
    } else {
        *next
    };
    *next = base + positions;
    base as i32
}

/// Encode one independent frame in the caller's initialized frame buffer.
///
/// roots needs ROOTS entries. chain needs a power-of-two entry count that
/// covers min(input length, window size). Reuse the same tables with next,
/// initially zero, to avoid clearing the roots on every small page. While
/// next is zero the roots must be all zero; they are cleared again only
/// when the position range wraps.
/// All buffers are borrowed and this function performs no heap allocation.
pub fn compress(
    src: &[u8],
    frame: &mut [u8],
    roots: &mut [u16],
    chain: &mut [u16],
    next: &mut u32,
    options: &Options,
) -> Result<usize, Error> {
    let window_log = if options.window_log == 0 {
        16
    } else {
        options.window_log
    };
    if src.len() > MAX_INPUT
        || options.mode != Mode::Fast
        || options.filter != Filter::None
        || !(10..=24).contains(&window_log)
        || roots.len() < ROOTS
        || !chain.len().is_power_of_two()
        || chain.len() > MAX_INPUT
        || chain.len() < src.len().max(1).next_power_of_two().min(1 << window_log)
    {
        return Err(Error::Param);
    }
    if frame.len() < compress_bound(src.len()).ok_or(Error::Overflow)? {
        return Err(Error::Overflow);
    }
    let first = *next == 0;
    let base = begin(next, src.len());
    if base == 1 && !first {
        roots[..ROOTS].fill(0);
    }
    let slots = chain.len().min(1 << window_log);
    let mut matcher = PageMatcher {
        roots,
        chain,
        base,
        mask: slots - 1,
        config: Config {
            window_log,
            depth: if options.depth == 0 {
                4
            } else {
                options.depth.min(4096)
            },
            accel: if options.accel == 0 {
                2
            } else {
                options.accel.min(64)
            },
            no_rep: options.no_rep,
            single_probe: true,
            hash4: false,
            hash3: false,
            v2_cap: false,
            page: true,
        },
        rep: [0; 3],
    };
    // Tokens start exactly where the compressed payload belongs, leaving
    // room for the frame header, block header and 24-bit compressed size.
    let token_size = lz::compress_block(
        src,
        0,
        src.len(),
        &mut frame[23..],
        &mut matcher,
        Parse::Greedy,
        4,
    )
    .unwrap_or(0);
    let compressed = token_size != 0 && token_size < src.len();
    frame[..4].copy_from_slice(&MAGIC.to_le_bytes());
    frame[4..8].copy_from_slice(&[1, u8::from(options.checksum), 0, window_log]);
    frame[8..16].copy_from_slice(&(src.len() as u64).to_le_bytes());
    let header = u32::from(compressed) | 4 | (src.len() as u32) << 3;
    frame[16..20].copy_from_slice(&header.to_le_bytes());
    let mut written = if compressed {
        frame[20..23].copy_from_slice(&(token_size as u32).to_le_bytes()[..3]);
        23 + token_size
    } else {
        frame[20..20 + src.len()].copy_from_slice(src);
        20 + src.len()
    };
    if options.checksum {
        frame[written..written + 8].copy_from_slice(&crate::xxh64::hash(src, 0).to_le_bytes());
        frame[written + 8..written + 12].copy_from_slice(&FOOTER_MAGIC.to_le_bytes());
        written += 12;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_size_rejects_out_of_range_without_arithmetic_overflow() {
        assert_eq!(scratch_size(0), None);
        assert_eq!(scratch_size(MAX_INPUT + 1), None);
        assert_eq!(scratch_size(usize::MAX), None);
        assert_eq!(scratch_size(1), Some(1025));
        assert_eq!(scratch_size(MAX_INPUT), Some(66817));
    }
}
