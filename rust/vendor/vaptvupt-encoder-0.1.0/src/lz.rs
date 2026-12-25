// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Match finder and greedy/lazy parser, following `matcher_t`,
//! `chain_match_ex`, `single_probe_match`, `try_rep_match`, `compress_block`
//! and `emit_seq` in `src/vv_encoder.c`. Every choice must match C exactly,
//! because the encoder's output is compared byte for byte.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::{zeroed, Error};

pub(crate) const HASH_BITS: u32 = 18;
const HASH4_BITS: u32 = 16;
const HASH3_BITS: u32 = 14;
const MAX_MATCH: usize = 65535;
/// Without a match for this many bytes, a block is stored raw.
const RAW_BAIL: u32 = 1 << 17;

#[inline(always)]
pub(crate) fn read32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"))
}

fn read24(data: &[u8], at: usize) -> u32 {
    u32::from(data[at]) | u32::from(data[at + 1]) << 8 | u32::from(data[at + 2]) << 16
}

/// `hash_safe`: multiply-shift hash of 5 bytes, or of 4 when only 4 remain.
#[inline(always)]
pub(crate) fn hash(data: &[u8], pos: usize, end: usize) -> usize {
    if end - pos >= 5 {
        let b: [u8; 5] = data[pos..pos + 5].try_into().expect("5 bytes");
        let v = u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])) | u64::from(b[4]) << 32;
        (v.wrapping_mul(889_523_592_379) >> (64 - HASH_BITS)) as usize
    } else {
        (read32(data, pos).wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
    }
}

#[inline(always)]
fn hash4(data: &[u8], pos: usize) -> usize {
    (read32(data, pos).wrapping_mul(2_654_435_761) >> (32 - HASH4_BITS)) as usize
}

#[inline(always)]
fn hash3(data: &[u8], pos: usize) -> usize {
    (read24(data, pos).wrapping_mul(2_654_435_761) >> (32 - HASH3_BITS)) as usize
}

/// floor(log2(v)) with 0 mapped to 0 (`enc_ilog2`).
pub(crate) fn ilog2(v: usize) -> i64 {
    i64::from(31 - ((v as u32) | 1).leading_zeros())
}

/// Number of equal leading bytes of `data[a..]` and `data[b..]`, at most
/// `max`.
#[inline(always)]
pub(crate) fn extend(data: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut len = 0;
    while len + 8 <= max {
        let x = u64::from_le_bytes(data[a + len..a + len + 8].try_into().unwrap_or([0; 8]))
            ^ u64::from_le_bytes(data[b + len..b + len + 8].try_into().unwrap_or([0; 8]));
        if x != 0 {
            return len + (x.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < max && data[a + len] == data[b + len] {
        len += 1;
    }
    len
}

/// A secondary hash table and its chain.
struct Side {
    table: Vec<i32>,
    chain: Vec<i32>,
}

impl Side {
    fn new(bits: u32, slots: usize) -> Result<Self, Error> {
        Ok(Self {
            table: zeroed(1 << bits, -1)?,
            chain: zeroed(slots, -1)?,
        })
    }
}

/// Match-finder configuration.
pub(crate) struct Config {
    pub window_log: u8,
    pub depth: u32,
    pub accel: u32,
    pub no_rep: bool,
    /// FAST's lean chain walk (`single_probe_match`) instead of
    /// `chain_match_ex`.
    pub single_probe: bool,
    /// Secondary 4-byte hash chain for binary input (`use_hash4`).
    pub hash4: bool,
    /// Format v2 hash3 chain and 3-byte rep matches (`use_hash3`).
    pub hash3: bool,
    /// Format v2 match-length cap of 65534 bytes.
    pub v2_cap: bool,
    /// A literal-only block is stored raw without emitting tokens, as for
    /// C's 16-bit FAST page matcher.
    pub page: bool,
}

pub(crate) struct Matcher {
    /// Latest position for each hash, or -1. A fixed size lets hash
    /// indices skip bounds checks.
    pub(crate) table: Box<[i32; 1 << HASH_BITS]>,
    /// Previous position with the same hash, indexed by `pos & mask`.
    pub(crate) chain: Vec<i32>,
    side4: Option<Side>,
    side3: Option<Side>,
    pub(crate) mask: usize,
    rep: [u32; 3],
    pub(crate) max_match: usize,
    pub(crate) cfg: Config,
}

impl Matcher {
    /// `len` is the input length; as in C, the chains need no more slots
    /// than the input can address. Chain links are only reached through
    /// the tables, so stale slots are never read.
    pub(crate) fn new(cfg: Config, len: usize) -> Result<Self, Error> {
        let mut slots = 1usize << cfg.window_log;
        while slots > 1 && slots / 2 >= len {
            slots /= 2;
        }
        let side = |on: bool, bits| on.then(|| Side::new(bits, slots)).transpose();
        Ok(Self {
            table: zeroed(1 << HASH_BITS, -1)?
                .into_boxed_slice()
                .try_into()
                .expect("hash table size"),
            chain: zeroed(slots, -1)?,
            side4: side(cfg.hash4, HASH4_BITS)?,
            side3: side(cfg.hash3, HASH3_BITS)?,
            mask: slots - 1,
            rep: [0; 3],
            max_match: if cfg.v2_cap { 65534 } else { MAX_MATCH },
            cfg,
        })
    }

    /// The hash3 chain when format v2 matching is on. A stream keeps the
    /// storage after a reset to format v1, as C does.
    fn side3(&self) -> Option<&Side> {
        self.side3.as_ref().filter(|_| self.cfg.hash3)
    }

    /// Apply a stream's new configuration (`vv_cstream_reset`), allocating
    /// hash3 storage on first use of format v2. The window must not change.
    pub(crate) fn reconfigure(&mut self, cfg: Config) -> Result<(), Error> {
        if cfg.hash3 && self.side3.is_none() {
            self.side3 = Some(Side::new(HASH3_BITS, self.mask + 1)?);
        }
        self.max_match = if cfg.v2_cap { 65534 } else { MAX_MATCH };
        self.cfg = cfg;
        Ok(())
    }

    /// `matcher_reset`: forget all positions and rep offsets. Chain links
    /// are only reached through the tables, so they need no clearing.
    pub(crate) fn reset(&mut self) {
        self.table.fill(-1);
        for side in [&mut self.side4, &mut self.side3].into_iter().flatten() {
            side.table.fill(-1);
        }
        self.rep = [0; 3];
    }

    /// Re-base every stored position after a stream drops `drop` bytes of
    /// history; positions that fall off become -1. `drop` must be a
    /// multiple of the chain size so links stay in their slots.
    pub(crate) fn rebase(&mut self, drop: usize) {
        let shift = |v: &mut i32| {
            *v = if *v as i64 >= drop as i64 {
                *v - drop as i32
            } else {
                -1
            }
        };
        self.table.iter_mut().for_each(shift);
        self.chain.iter_mut().for_each(shift);
        for side in [&mut self.side4, &mut self.side3].into_iter().flatten() {
            side.table.iter_mut().for_each(shift);
            side.chain.iter_mut().for_each(shift);
        }
    }

    /// `matcher_insert`, where `end - pos` may be 4, and, with `end` set to
    /// `pos + 5`, `matcher_insert_fast`.
    #[inline(always)]
    pub(crate) fn insert(&mut self, data: &[u8], pos: usize, end: usize) {
        if pos + 4 > end {
            return;
        }
        let slot = pos & self.mask;
        let h = hash(data, pos, end);
        self.chain[slot] = self.table[h];
        self.table[h] = pos as i32;
        if let Some(s) = &mut self.side4 {
            let h = hash4(data, pos);
            s.chain[slot] = s.table[h];
            s.table[h] = pos as i32;
        }
        if let (true, Some(s)) = (self.cfg.hash3, &mut self.side3) {
            let h = hash3(data, pos);
            s.chain[slot] = s.table[h];
            s.table[h] = pos as i32;
        }
    }

    /// `try_rep_match`: the first recent offset whose next 4 bytes match,
    /// else with format v2 the first whose next 3 bytes do. Returns the
    /// length and the rep index.
    fn rep_match(&self, data: &[u8], pos: usize, end: usize) -> Option<(usize, usize)> {
        if let Some(found) = rep_match4(data, pos, end, &self.rep, self.max_match) {
            return Some(found);
        }
        if self.side3().is_some() && pos + 3 <= end {
            for (i, &d) in self.rep.iter().enumerate() {
                let d = d as usize;
                if d != 0 && pos >= d && read24(data, pos - d) == read24(data, pos) {
                    return Some((3, i));
                }
            }
        }
        None
    }

    /// Walk one 4-byte hash chain as `chain_match_ex` does: keep a strictly
    /// longer match unless its extra length does not pay for a larger
    /// offset. Returns true on a match of 256 bytes or more.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        data: &[u8],
        pos: usize,
        end: usize,
        mut candidate: i64,
        chain: &[i32],
        mut depth: u32,
        limit: i64,
        best: &mut (usize, usize),
    ) -> bool {
        let here = read32(data, pos);
        while candidate >= limit && candidate < pos as i64 && depth > 0 {
            depth -= 1;
            let c = candidate as usize;
            let next = i64::from(chain[c & self.mask]);
            if read32(data, c) == here {
                let max = (end - pos).min(self.max_match);
                let len = 4 + extend(data, pos + 4, c + 4, max - 4);
                if len > best.0 {
                    let worse =
                        best.0 >= 4 && ((len - best.0) as i64) * 6 < ilog2(pos - c) - ilog2(best.1);
                    if !worse {
                        *best = (len, pos - c);
                        if len >= 256 {
                            return true;
                        }
                    }
                }
            }
            candidate = next;
        }
        false
    }

    /// `chain_match_ex` with the matcher's hash4 setting: the primary
    /// chain, then the hash4 chain (depth 8) when nothing matched, then
    /// with format v2 the hash3 chain (depth 4).
    fn chain_match(&self, data: &[u8], pos: usize, end: usize) -> (usize, usize) {
        let min_bytes = if self.side3().is_some() { 3 } else { 4 };
        if pos + min_bytes > end {
            return (0, 0);
        }
        let limit = (pos as i64 - ((1i64 << self.cfg.window_log) - 1)).max(0);
        let mut best = (0, 0);
        if pos + 4 <= end {
            let start = i64::from(self.table[hash(data, pos, end)]);
            if self.walk(
                data,
                pos,
                end,
                start,
                &self.chain,
                self.cfg.depth,
                limit,
                &mut best,
            ) {
                return best;
            }
            if let (Some(s), 0) = (&self.side4, best.0) {
                let start = i64::from(s.table[hash4(data, pos)]);
                if self.walk(data, pos, end, start, &s.chain, 8, limit, &mut best) {
                    return best;
                }
            }
        }
        if let Some(s) = self.side3() {
            if best.0 < 4 && pos + 3 <= end {
                let here = read24(data, pos);
                let mut candidate = i64::from(s.table[hash3(data, pos)]);
                let mut depth = 4;
                while candidate >= limit && candidate < pos as i64 && depth > 0 {
                    depth -= 1;
                    let c = candidate as usize;
                    let next = i64::from(s.chain[c & self.mask]);
                    if read24(data, c) == here {
                        let max = (end - pos).min(self.max_match);
                        let len = 3 + extend(data, pos + 3, c + 3, max - 3);
                        // A bare 3-byte match far back costs more than it saves.
                        if !(len == 3 && pos - c > 4096) && len > best.0 {
                            best = (len, pos - c);
                            if len >= 8 {
                                break;
                            }
                        }
                    }
                    candidate = next;
                }
            }
        }
        best
    }

    pub(crate) fn update_rep(&mut self, offset: u32) {
        if offset != self.rep[0] {
            self.rep = [offset, self.rep[0], self.rep[1]];
        }
    }
}

pub(crate) fn rep_match4(
    data: &[u8],
    pos: usize,
    end: usize,
    reps: &[u32; 3],
    max_match: usize,
) -> Option<(usize, usize)> {
    let here = read32(data, pos);
    for (i, &d) in reps.iter().enumerate() {
        let d = d as usize;
        if d != 0 && pos >= d && read32(data, pos - d) == here {
            let max = (end - pos).min(max_match);
            return Some((4 + extend(data, pos + 4, pos - d + 4, max - 4), i));
        }
    }
    None
}

/// Operations used by the shared greedy/lazy parser. The page backend
/// borrows 16-bit caller storage, while Matcher owns full-width tables.
pub(crate) trait MatchFinder {
    fn config(&self) -> &Config;
    fn reps(&self) -> &[u32; 3];
    fn max_match(&self) -> usize;
    fn candidate(&self, data: &[u8], pos: usize, end: usize) -> i32;
    fn previous(&self, pos: usize) -> i32;
    fn insert(&mut self, data: &[u8], pos: usize, end: usize);
    fn update_rep(&mut self, offset: u32);
    fn rep_match(&self, data: &[u8], pos: usize, end: usize) -> Option<(usize, usize)>;
    fn chain_match(&self, data: &[u8], pos: usize, end: usize) -> (usize, usize);

    /// `single_probe_match`: the first strictly longest match within
    /// `depth` chain steps, stopping early at 256 bytes.
    fn single_probe(&self, data: &[u8], pos: usize, end: usize) -> (usize, usize) {
        if pos + 4 > end {
            return (0, 0);
        }
        let limit = (pos as i64 - ((1i64 << self.config().window_log) - 1)).max(0);
        let here = read32(data, pos);
        let mut candidate = i64::from(self.candidate(data, pos, end));
        let mut best = (0, 0);
        let mut depth = self.config().depth;
        while candidate >= limit && candidate < pos as i64 && depth > 0 {
            depth -= 1;
            let c = candidate as usize;
            let next = self.previous(c);
            if read32(data, c) == here {
                let max = (end - pos).min(self.max_match());
                let len = 4 + extend(data, pos + 4, c + 4, max - 4);
                if len > best.0 {
                    best = (len, pos - c);
                    if len >= 256 {
                        break;
                    }
                }
            }
            candidate = i64::from(next);
        }
        best
    }
}

impl MatchFinder for Matcher {
    #[inline(always)]
    fn config(&self) -> &Config {
        &self.cfg
    }
    #[inline(always)]
    fn reps(&self) -> &[u32; 3] {
        &self.rep
    }
    #[inline(always)]
    fn max_match(&self) -> usize {
        self.max_match
    }
    #[inline(always)]
    fn candidate(&self, data: &[u8], pos: usize, end: usize) -> i32 {
        self.table[hash(data, pos, end)]
    }
    #[inline(always)]
    fn previous(&self, pos: usize) -> i32 {
        self.chain[pos & self.mask]
    }
    #[inline(always)]
    fn insert(&mut self, data: &[u8], pos: usize, end: usize) {
        Matcher::insert(self, data, pos, end);
    }
    #[inline(always)]
    fn update_rep(&mut self, offset: u32) {
        Matcher::update_rep(self, offset);
    }
    #[inline(always)]
    fn rep_match(&self, data: &[u8], pos: usize, end: usize) -> Option<(usize, usize)> {
        Matcher::rep_match(self, data, pos, end)
    }
    #[inline(always)]
    fn chain_match(&self, data: &[u8], pos: usize, end: usize) -> (usize, usize) {
        Matcher::chain_match(self, data, pos, end)
    }
}

fn write_ext(out: &mut [u8], mut op: usize, mut value: usize) -> usize {
    while value >= 255 {
        out[op] = 255;
        op += 1;
        value -= 255;
    }
    out[op] = value as u8;
    op + 1
}

/// `emit_seq`: token, literal run and, when `ml > 0`, offset and length.
pub(crate) fn emit_seq(
    out: &mut [u8],
    mut op: usize,
    lits: &[u8],
    ml: usize,
    offset: u32,
    offset_bytes: usize,
    min_match: usize,
) -> usize {
    let ll = lits.len();
    let ml_code = if ml == 0 {
        0
    } else {
        (ml - min_match).min(15) as u8
    };
    out[op] = (ll.min(15) as u8) << 4 | ml_code;
    op += 1;
    if ll >= 15 {
        op = write_ext(out, op, ll - 15);
    }
    out[op..op + ll].copy_from_slice(lits);
    op += ll;
    if ml > 0 {
        out[op..op + offset_bytes].copy_from_slice(&offset.to_le_bytes()[..offset_bytes]);
        op += offset_bytes;
        if ml - min_match >= 15 {
            op = write_ext(out, op, ml - min_match - 15);
        }
    }
    op
}

/// Parsing strategy of `compress_block`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parse {
    /// FAST mode and the window trial.
    Greedy,
    /// Balanced (cost constant 18) and extreme (14): one-step lazy
    /// evaluation, stride capped at 8.
    Lazy(i64),
}

/// `compress_block`: tokens for `data[start..start + len]` in `out`, or
/// `None` when the block should be stored raw (early bail, or `out` too
/// small by C's conservative size estimate).
pub(crate) fn compress_block<M: MatchFinder>(
    data: &[u8],
    start: usize,
    len: usize,
    out: &mut [u8],
    m: &mut M,
    parse: Parse,
    min_match: usize,
) -> Option<usize> {
    let end = start + len;
    let offset_bytes = if m.config().window_log > 16 { 3 } else { 2 };
    let (mut pos, mut lit) = (start, start);
    let mut op = 0;
    let (mut failures, mut matches) = (0u32, 0u32);

    while pos + min_match < end {
        // (length, offset, rep index)
        let mut found: (usize, usize, Option<usize>) = (0, 0, None);
        let mut inserted = false;
        if !m.config().no_rep {
            if let Some((rl, i)) = m.rep_match(data, pos, end) {
                if rl >= min_match {
                    found = (rl, m.reps()[i] as usize, Some(i));
                }
            }
        }
        if found.0 < 8 {
            let (cl, co) = if m.config().single_probe {
                m.single_probe(data, pos, end)
            } else {
                m.chain_match(data, pos, end)
            };
            if cl > found.0 {
                found = (cl, co, None);
            }
        }

        let lazy_cost = match parse {
            Parse::Lazy(cost) => Some(cost),
            Parse::Greedy => None,
        };
        if let (Some(cost), true) = (
            lazy_cost,
            found.0 >= min_match && found.0 < 8 && pos + 1 + min_match < end,
        ) {
            m.insert(data, pos, end);
            inserted = true;
            let (mut nlen, mut noff) = m.chain_match(data, pos + 1, end);
            let next_rep = if m.config().no_rep {
                None
            } else {
                m.rep_match(data, pos + 1, end)
            };
            if let Some((rl, i)) = next_rep {
                if rl > nlen {
                    (nlen, noff) = (rl, m.reps()[i] as usize);
                }
            }
            if nlen >= min_match {
                // Shift by one when the next match costs fewer bits per byte.
                // As in C, a rep found at pos + 1 prices the candidate as a
                // rep even when a longer chain match was chosen.
                let bits = |rep: bool, off: usize| if rep { 2 } else { cost + ilog2(off) };
                let lhs = (6 + bits(next_rep.is_some(), noff)) * found.0 as i64;
                let rhs = bits(found.2.is_some(), found.1) * (nlen as i64 + 1);
                if lhs < rhs {
                    pos += 1;
                    inserted = false;
                    found = (nlen, noff, next_rep.map(|r| r.1));
                }
            }
        }

        let (ml, offset, _) = found;
        if ml >= min_match {
            let ll = pos - lit;
            let needed = 1 + if ll >= 15 { ll / 255 + 2 } else { 0 } + ll + 2 + (ml / 255 + 2);
            if op + needed > out.len() {
                return None;
            }
            op = emit_seq(
                out,
                op,
                &data[lit..pos],
                ml,
                offset as u32,
                offset_bytes,
                min_match,
            );
            // Index the match's positions; long matches only at both ends.
            let first = pos + usize::from(inserted);
            let ranges = if ml >= 16 {
                [first..pos + 3, pos + ml - 3..pos + ml]
            } else {
                [first..pos + ml, 0..0]
            };
            for range in ranges {
                for j in range.take_while(|&j| j + 5 <= end) {
                    m.insert(data, j, j + 5);
                }
            }
            m.update_rep(offset as u32);
            pos += ml;
            lit = pos;
            failures = 0;
            matches += 1;
        } else {
            m.insert(data, pos, end);
            // lz4-style acceleration over unmatchable input.
            let mut step = 1 + (failures.wrapping_mul(m.config().accel) >> 6);
            if lazy_cost.is_some() {
                step = step.min(8);
            }
            let next = (pos as u32).wrapping_add(step);
            failures = failures.wrapping_add(1);
            if matches == 0 && next.wrapping_sub(start as u32) >= RAW_BAIL {
                return None;
            }
            if next >= end as u32 {
                break;
            }
            pos = next as usize;
        }
    }

    if m.config().page && matches == 0 {
        return None;
    }
    let ll = end - lit;
    let needed = 1 + if ll >= 15 { ll / 255 + 2 } else { 0 } + ll;
    if op + needed > out.len() {
        return None;
    }
    Some(emit_seq(
        out,
        op,
        &data[lit..end],
        0,
        0,
        offset_bytes,
        min_match,
    ))
}
