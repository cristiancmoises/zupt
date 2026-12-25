// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Entropy coders of the balanced and extreme modes, ported from the encode
//! side of `src/vv_ans.c` (tANS, 4-way tANS, sequence coding) and
//! `src/vv_huffman.c` (Huffman, 4-stream Huffman). Output is byte-identical
//! to C. Each coder writes into `dst`, honours its capacity like C, and
//! returns the encoded length or [`Failed`] wherever C returns an error.
//!
//! The module is public so that `tests/rust_encoder_parity.py` can compare
//! each coder with its C counterpart; frames are built with
//! [`compress`](crate::compress).

use alloc::vec::Vec;

/// The coder declined: output would not fit, would not shrink the input,
/// or the token stream is not representable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

type Result<T> = core::result::Result<T, Failed>;

const SYMBOLS: usize = 256;
const TABLE_LOG: u32 = 12;
const TABLE_SIZE: usize = 1 << TABLE_LOG;
const SPARSE_MAX: usize = 64;
const HUF_MAX_LEN: usize = 15;

fn ilog2(v: u32) -> u32 {
    31 - (v | 1).leading_zeros()
}

/// `vva_bound`: scratch bound for coding `n` bytes.
pub fn bound(n: usize) -> usize {
    12288 + (n * 15 + 7) / 8 + 16
}

/// LSB-first bit writer; both C writers behave like this when their
/// buffer is large enough, which the callers guarantee.
#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u32,
}

impl BitWriter {
    fn add(&mut self, value: u32, n: u32) {
        if n == 0 {
            return;
        }
        self.acc |= u64::from(value & ((1u32 << n) - 1)) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

fn histogram(src: &[u8]) -> [u32; SYMBOLS] {
    let mut h = [0u32; SYMBOLS];
    for &b in src {
        h[usize::from(b)] += 1;
    }
    h
}

/// `normalize_freq`: scale counts to sum 4096, keeping every used symbol.
/// Returns the number of used symbols.
fn normalize(raw: &[u32; SYMBOLS], norm: &mut [u16; SYMBOLS]) -> usize {
    let total: u64 = raw.iter().map(|&r| u64::from(r)).sum();
    let used = raw.iter().filter(|&&r| r != 0).count();
    *norm = [0; SYMBOLS];
    if used == 0 {
        return 0;
    }
    if used == 1 {
        for (n, &r) in norm.iter_mut().zip(raw) {
            if r != 0 {
                *n = TABLE_SIZE as u16;
            }
        }
        return 1;
    }
    let mut frac = [0i32; SYMBOLS];
    let mut assigned = 0i32;
    for i in 0..SYMBOLS {
        if raw[i] == 0 {
            continue;
        }
        let scaled = u64::from(raw[i]) * TABLE_SIZE as u64;
        let base = ((scaled / total) as u32).max(1);
        norm[i] = base as u16;
        frac[i] = (scaled % total) as i32;
        assigned += base as i32;
    }
    let mut diff = TABLE_SIZE as i32 - assigned;
    while diff > 0 {
        let (mut best, mut best_frac) = (None, -1);
        for i in 0..SYMBOLS {
            if raw[i] != 0 && frac[i] > best_frac {
                (best, best_frac) = (Some(i), frac[i]);
            }
        }
        let Some(b) = best else { break };
        norm[b] += 1;
        frac[b] = -1;
        diff -= 1;
    }
    while diff < 0 {
        let (mut best, mut best_frac) = (None, i32::MAX);
        for i in 0..SYMBOLS {
            if norm[i] > 1 && frac[i] < best_frac {
                (best, best_frac) = (Some(i), frac[i]);
            }
        }
        match best {
            Some(b) => {
                norm[b] -= 1;
                frac[b] = i32::MAX;
                diff += 1;
            }
            None => {
                let (mut largest, mut largest_norm) = (None, 0);
                for (i, &n) in norm.iter().enumerate() {
                    if n > largest_norm {
                        (largest, largest_norm) = (Some(i), n);
                    }
                }
                match largest {
                    Some(l) if norm[l] > 1 => {
                        norm[l] -= 1;
                        diff += 1;
                    }
                    _ => break,
                }
            }
        }
    }
    used
}

/// `write_hdr_v2`: single, sparse or dense table header, or `None` when it
/// exceeds `cap`.
fn table_header(norm: &[u16; SYMBOLS], cap: usize) -> Option<Vec<u8>> {
    let active = norm.iter().filter(|&&n| n > 0).count();
    let max_sym = norm.iter().rposition(|&n| n > 0)?;
    let mut h = Vec::new();
    if active == 1 {
        if cap < 2 {
            return None;
        }
        h.extend_from_slice(&[1, max_sym as u8]);
    } else if active <= SPARSE_MAX {
        if 2 + 3 * active > cap {
            return None;
        }
        h.extend_from_slice(&[2, active as u8]);
        for (s, &n) in norm.iter().enumerate().filter(|(_, &n)| n > 0) {
            h.push(s as u8);
            h.extend_from_slice(&n.to_le_bytes());
        }
    } else {
        if 2 + 2 * (max_sym + 1) > cap {
            return None;
        }
        h.extend_from_slice(&[3, max_sym as u8]);
        for n in &norm[..=max_sym] {
            h.extend_from_slice(&n.to_le_bytes());
        }
    }
    Some(h)
}

/// tANS encoding tables: for each symbol, its spread slots in state
/// order. C sorts each symbol's occurrences by baseline, but baselines
/// already rise with the occurrence rank, so slot order is that order.
struct AnsEncoder {
    norm: [u16; SYMBOLS],
    start: [u16; SYMBOLS],
    slots: Vec<u16>,
}

impl AnsEncoder {
    fn new(norm: &[u16; SYMBOLS]) -> Self {
        let step = (TABLE_SIZE >> 1) + (TABLE_SIZE >> 3) + 3;
        let mut spread = [0u8; TABLE_SIZE];
        let mut pos = 0;
        for (s, &n) in norm.iter().enumerate() {
            for _ in 0..n {
                spread[pos] = s as u8;
                pos = (pos + step) & (TABLE_SIZE - 1);
            }
        }
        let mut start = [0u16; SYMBOLS];
        let mut cum = 0u16;
        for s in 0..SYMBOLS {
            start[s] = cum;
            cum = cum.wrapping_add(norm[s]);
        }
        let mut next = start;
        let mut slots = alloc::vec![0u16; TABLE_SIZE];
        for (x, &s) in spread.iter().enumerate() {
            let s = usize::from(s);
            slots[usize::from(next[s])] = x as u16;
            next[s] += 1;
        }
        Self {
            norm: *norm,
            start,
            slots,
        }
    }

    /// `enc_sym`: the next state and the bits (value, count) to emit.
    fn encode(&self, state: u32, sym: u8) -> (u32, u32, u32) {
        let count = u32::from(self.norm[usize::from(sym)]);
        if count as usize == TABLE_SIZE {
            return (0, 0, 0);
        }
        let flg = ilog2(count);
        let nb_max = TABLE_LOG - flg;
        let low = (1u32 << (flg + 1)) - count;
        let threshold = low << nb_max;
        let (k, nb, baseline) = if state < threshold {
            let k = state >> nb_max;
            (k, nb_max, k << nb_max)
        } else {
            let nb = nb_max - 1;
            let k = low + ((state - threshold) >> nb);
            (k, nb, threshold + ((k - low) << nb))
        };
        let slot = self.slots[usize::from(self.start[usize::from(sym)]) + k as usize];
        (u32::from(slot), state - baseline, nb)
    }
}

/// Encode `symbols` backward from state 0 and return the final state and
/// the forward bitstream.
fn ans_stream(enc: &AnsEncoder, symbols: impl DoubleEndedIterator<Item = u8>) -> (u32, Vec<u8>) {
    let mut pairs = Vec::new();
    let mut state = 0;
    for sym in symbols.rev() {
        let (next, value, n) = enc.encode(state, sym);
        pairs.push((value, n));
        state = next;
    }
    let mut w = BitWriter::default();
    for &(value, n) in pairs.iter().rev() {
        w.add(value, n);
    }
    (state, w.finish())
}

/// Shared prologue of `vva_encode` and `vva_encode4`: the table header, or
/// the complete output for a single-symbol input.
fn ans_prologue(src: &[u8], cap: usize) -> Result<(AnsEncoder, Vec<u8>, bool)> {
    let mut norm = [0u16; SYMBOLS];
    let used = normalize(&histogram(src), &mut norm);
    let header = table_header(&norm, cap).ok_or(Failed)?;
    if used == 1 {
        if header.len() >= src.len() {
            return Err(Failed);
        }
        return Ok((AnsEncoder::new(&norm), header, true));
    }
    Ok((AnsEncoder::new(&norm), header, false))
}

fn emit(dst: &mut [u8], parts: &[&[u8]]) -> usize {
    let mut n = 0;
    for p in parts {
        dst[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    n
}

/// `vva_encode`: single-stream tANS literals (tag 'A', `lit_fmt` 2).
pub fn ans(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if src.is_empty() {
        return Ok(0);
    }
    let (enc, header, single) = ans_prologue(src, dst.len())?;
    if single {
        return Ok(emit(dst, &[&header]));
    }
    let (state, bits) = ans_stream(&enc, src.iter().copied());
    let total = header.len() + 2 + bits.len();
    if total > dst.len() || total >= src.len() {
        return Err(Failed);
    }
    Ok(emit(dst, &[&header, &(state as u16).to_le_bytes(), &bits]))
}

/// `vva_encode4`: four interleaved tANS lanes (tag 'I', `lit_fmt` 1).
pub fn ans4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if src.is_empty() {
        return Ok(0);
    }
    let (enc, header, single) = ans_prologue(src, dst.len())?;
    if single {
        return Ok(emit(dst, &[&header]));
    }
    let lanes: [(u32, Vec<u8>); 4] =
        core::array::from_fn(|lane| ans_stream(&enc, src.iter().copied().skip(lane).step_by(4)));
    let total = header.len() + 24 + lanes.iter().map(|l| l.1.len()).sum::<usize>();
    if total > dst.len() || total >= src.len() {
        return Err(Failed);
    }
    let mut n = emit(dst, &[&header]);
    for (state, _) in &lanes {
        n += emit(&mut dst[n..], &[&(*state as u16).to_le_bytes()]);
    }
    for (_, bits) in &lanes {
        n += emit(&mut dst[n..], &[&(bits.len() as u32).to_le_bytes()]);
    }
    for (_, bits) in &lanes {
        n += emit(&mut dst[n..], &[bits]);
    }
    Ok(n)
}

/// Contexts seen fewer times than this share the global table (`CTX_MIN_OBS`).
const CONTEXT_MIN: u32 = 16;

/// `vva_encode_ctx`: order-1 context tANS (tag 'C'). Each literal is coded
/// with the table of the previous literal (0 before the first), and each
/// context keeps its own state. Output: global table, inherited-context
/// bitmap, the other contexts' tables, 256 initial states, bitstream.
pub fn context(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if src.is_empty() {
        return Ok(0);
    }
    let mut counts = alloc::vec![[0u32; SYMBOLS]; SYMBOLS];
    let mut prev = 0;
    for &b in src {
        counts[prev][usize::from(b)] += 1;
        prev = usize::from(b);
    }
    let mut global = [0u16; SYMBOLS];
    normalize(&histogram(src), &mut global);

    // A context with enough observations gets its own table, even when it
    // holds a single symbol.
    let mut inherited = [0xFFu8; 32];
    let mut norms = alloc::vec![global; SYMBOLS];
    for (c, row) in counts.iter().enumerate() {
        if row.iter().sum::<u32>() >= CONTEXT_MIN {
            normalize(row, &mut norms[c]);
            inherited[c / 8] &= !(1 << (c % 8));
        }
    }
    let own = |c: usize| inherited[c / 8] & (1 << (c % 8)) == 0;

    let header = table_header(&global, 600).ok_or(Failed)?;
    if dst.len() < 2 + header.len() + 32 {
        return Err(Failed);
    }
    let mut head = Vec::new();
    head.extend_from_slice(&(header.len() as u16).to_le_bytes());
    head.extend_from_slice(&header);
    head.extend_from_slice(&inherited);
    for c in (0..SYMBOLS).filter(|&c| own(c)) {
        let table = table_header(&norms[c], 600).ok_or(Failed)?;
        if head.len() + 3 + table.len() > dst.len() {
            return Err(Failed);
        }
        head.push(c as u8);
        head.extend_from_slice(&(table.len() as u16).to_le_bytes());
        head.extend_from_slice(&table);
    }

    let shared = AnsEncoder::new(&global);
    let tables: Vec<Option<AnsEncoder>> = (0..SYMBOLS)
        .map(|c| own(c).then(|| AnsEncoder::new(&norms[c])))
        .collect();
    let mut states = [0u32; SYMBOLS];
    let mut pairs = Vec::with_capacity(src.len());
    for i in (0..src.len()).rev() {
        let c = if i == 0 { 0 } else { usize::from(src[i - 1]) };
        let enc = tables[c].as_ref().unwrap_or(&shared);
        let (next, value, n) = enc.encode(states[c], src[i]);
        pairs.push((value, n));
        states[c] = next;
    }
    let mut w = BitWriter::default();
    for &(value, n) in pairs.iter().rev() {
        w.add(value, n);
    }
    let bits = w.finish();

    let total = head.len() + 2 * SYMBOLS + bits.len();
    if total > dst.len() || total >= src.len() {
        return Err(Failed);
    }
    let mut raw_states = [0u8; 2 * SYMBOLS];
    for (c, &state) in states.iter().enumerate() {
        raw_states[2 * c..2 * c + 2].copy_from_slice(&(state as u16).to_le_bytes());
    }
    Ok(emit(dst, &[&head, &raw_states, &bits]))
}

/// Huffman code lengths without a depth limit, by the two-queue merge of
/// `build_code_lengths` and `est_huff_lengths` (stable ascending sort,
/// leaves first on ties).
fn tree_lengths(freq: &[u32; SYMBOLS]) -> [u8; SYMBOLS] {
    let mut len = [0u8; SYMBOLS];
    let mut syms: Vec<usize> = (0..SYMBOLS).filter(|&s| freq[s] > 0).collect();
    let n = syms.len();
    if n < 2 {
        if n == 1 {
            len[syms[0]] = 1;
        }
        return len;
    }
    // Insertion sort is stable, as in C.
    for i in 1..n {
        let t = syms[i];
        let mut j = i;
        while j > 0 && freq[syms[j - 1]] > freq[t] {
            syms[j] = syms[j - 1];
            j -= 1;
        }
        syms[j] = t;
    }
    let total = 2 * n - 1;
    let mut weight: Vec<u64> = syms.iter().map(|&s| u64::from(freq[s])).collect();
    weight.resize(total, 0);
    let mut parent = alloc::vec![0usize; total];
    let (mut leaf, mut inner, mut next) = (0, n, n);
    for _ in 0..n - 1 {
        let mut cost = 0;
        for _ in 0..2 {
            let pick = if leaf < n && (inner >= next || weight[leaf] <= weight[inner]) {
                leaf += 1;
                leaf - 1
            } else {
                inner += 1;
                inner - 1
            };
            cost += weight[pick];
            parent[pick] = next;
        }
        weight[next] = cost;
        next += 1;
    }
    let mut depth = alloc::vec![0u8; total];
    for i in (0..total - 1).rev() {
        depth[i] = depth[parent[i]] + 1;
    }
    for (i, &s) in syms.iter().enumerate() {
        len[s] = depth[i].max(1);
    }
    len
}

/// `build_code_lengths`: tree lengths limited to 15 bits.
fn huffman_lengths(freq: &[u32; SYMBOLS]) -> [u8; SYMBOLS] {
    let mut len = tree_lengths(freq);
    if usize::from(*len.iter().max().unwrap_or(&0)) <= HUF_MAX_LEN {
        return len;
    }
    let mut count = [0u32; 256];
    for &l in len.iter().filter(|&&l| l > 0) {
        count[usize::from(l)] += 1;
    }
    for d in HUF_MAX_LEN + 1..256 {
        count[HUF_MAX_LEN] += count[d];
        count[d] = 0;
    }
    loop {
        let kraft: u32 = (1..=HUF_MAX_LEN)
            .map(|d| count[d] << (HUF_MAX_LEN - d))
            .sum();
        if kraft <= 1 << HUF_MAX_LEN {
            break;
        }
        if let Some(d) = (1..HUF_MAX_LEN).rev().find(|&d| count[d] > 0) {
            count[d] -= 1;
            count[d + 1] += 1;
        }
    }
    // Reassign by (capped length, symbol), shortest codes first.
    let mut order: Vec<(u8, usize)> = (0..SYMBOLS)
        .filter(|&s| len[s] > 0)
        .map(|s| (len[s].min(HUF_MAX_LEN as u8), s))
        .collect();
    order.sort_unstable();
    let mut it = order.iter();
    'assign: for d in 1..=HUF_MAX_LEN {
        for _ in 0..count[d] {
            let Some(&(_, s)) = it.next() else {
                break 'assign;
            };
            len[s] = d as u8;
        }
    }
    len
}

/// Bit-reversed canonical codes for LSB-first writing.
fn huffman_codes(len: &[u8; SYMBOLS]) -> [u16; SYMBOLS] {
    let mut count = [0u16; HUF_MAX_LEN + 1];
    for &l in len.iter().filter(|&&l| l > 0) {
        count[usize::from(l)] += 1;
    }
    let mut next = [0u16; HUF_MAX_LEN + 1];
    let mut code = 0u16;
    for bits in 1..=HUF_MAX_LEN {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    let mut codes = [0u16; SYMBOLS];
    for s in 0..SYMBOLS {
        let l = usize::from(len[s]);
        if l > 0 {
            let c = next[l];
            next[l] += 1;
            codes[s] = c.reverse_bits() >> (16 - l);
        }
    }
    codes
}

/// Code-length header and codes for `src`.
fn huffman_table(src: &[u8], cap: usize) -> Result<(Vec<u8>, [u8; SYMBOLS], [u16; SYMBOLS])> {
    let len = huffman_lengths(&histogram(src));
    let max_sym = len.iter().rposition(|&l| l > 0).unwrap_or(0);
    let size = 1 + (max_sym + 2) / 2;
    if size > cap {
        return Err(Failed);
    }
    let mut header = alloc::vec![max_sym as u8];
    for i in (0..=max_sym).step_by(2) {
        let lo = if i < max_sym { len[i + 1] } else { 0 };
        header.push(len[i] << 4 | (lo & 15));
    }
    Ok((header, len, huffman_codes(&len)))
}

fn huffman_stream(
    symbols: impl Iterator<Item = u8>,
    len: &[u8; SYMBOLS],
    codes: &[u16; SYMBOLS],
) -> Vec<u8> {
    let mut w = BitWriter::default();
    for s in symbols {
        let s = usize::from(s);
        w.add(u32::from(codes[s]), u32::from(len[s]));
    }
    w.finish()
}

/// `vvh_encode`: Huffman literals (tag 'H', `lit_fmt` 3).
pub fn huffman(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if src.is_empty() {
        return Ok(0);
    }
    let (header, len, codes) = huffman_table(src, dst.len())?;
    let bits = huffman_stream(src.iter().copied(), &len, &codes);
    let total = header.len() + bits.len();
    if total > dst.len() || total >= src.len() {
        return Err(Failed);
    }
    Ok(emit(dst, &[&header, &bits]))
}

/// `vvh_encode4`: four round-robin Huffman streams (`lit_fmt` 4); needs at
/// least 1024 literals.
pub fn huffman4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let cap = dst.len();
    if src.len() < 1024 || cap < 200 {
        return Err(Failed);
    }
    let (header, len, codes) = huffman_table(src, cap)?;
    if header.len() + 9 >= cap {
        return Err(Failed);
    }
    let streams: [Vec<u8>; 4] = core::array::from_fn(|s| {
        huffman_stream(src.iter().copied().skip(s).step_by(4), &len, &codes)
    });
    let total = header.len() + 9 + streams.iter().map(Vec::len).sum::<usize>();
    if total > cap || streams.iter().any(|s| s.len() > 0xFF_FFFF) || total >= src.len() {
        return Err(Failed);
    }
    let mut n = emit(dst, &[&header]);
    for s in &streams[1..] {
        n += emit(&mut dst[n..], &[&(s.len() as u32).to_le_bytes()[..3]]);
    }
    for s in &streams {
        n += emit(&mut dst[n..], &[s]);
    }
    Ok(n)
}

// ─── Sequence coding ('S' and 'T' ENTROPY blocks) ───

const ML_BASE: [u32; 36] = [
    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 24, 28, 32, 40, 48, 64, 96,
    128, 192, 256, 384, 512, 1024, 2048, 4096, 8192, 16384, 32768,
];
const ML_EXTRA: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 7, 9, 10,
    11, 12, 13, 14, 15,
];
const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 24, 28, 32, 48, 64, 128, 256,
    512, 1024, 2048, 4096, 8192, 16384, 32768, 49152, 57344, 61440,
];
const LL_EXTRA: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 2, 4, 4, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 14, 13, 12, 12,
];
const LL_MAX: usize = 65535;

/// A code and its raw extra bits (value, count).
#[derive(Clone, Copy, Default)]
struct Code {
    code: u8,
    extra: u32,
    nbits: u32,
}

/// `ml_encode_with` and `ll_encode`: direct codes below 16, else the
/// largest base not above `v`.
fn length_code(v: u32, base: &[u32; 36], extra: &[u32; 36]) -> Code {
    if v <= base[15] {
        return Code {
            code: v.saturating_sub(base[0]) as u8,
            ..Code::default()
        };
    }
    let (mut lo, mut hi) = (16, 35);
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        if v >= base[mid] {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Code {
        code: lo as u8,
        extra: v - base[lo],
        nbits: extra[lo],
    }
}

/// `of_encode`: explicit offset codes 3..=26.
fn offset_code(offset: u32) -> Code {
    if offset == 0 {
        return Code {
            code: 3,
            ..Code::default()
        };
    }
    let c = ilog2(offset).min(23);
    Code {
        code: (c + 3) as u8,
        extra: offset - (1 << c),
        nbits: c,
    }
}

struct Seq {
    litlen: u32,
    matchlen: u32,
    offset: u32,
}

/// `parse_sequences`, including its quirks: an extension that ends the
/// stream on a 255 byte is accepted, and an oversize literal run is only
/// representable at the end.
fn parse_sequences(
    mut t: &[u8],
    offset_bytes: usize,
    min_match: u32,
    seq_cap: usize,
    lits: &mut Vec<u8>,
) -> Result<Vec<Seq>> {
    fn ext(t: &mut &[u8]) -> Result<usize> {
        let mut sum = 0;
        loop {
            let (&b, rest) = t.split_first().ok_or(Failed)?;
            *t = rest;
            sum += usize::from(b);
            if b < 255 || t.is_empty() {
                return Ok(sum);
            }
        }
    }
    let mut seqs = Vec::new();
    while !t.is_empty() && seqs.len() < seq_cap {
        let token = t[0];
        t = &t[1..];
        let mut ll = usize::from(token >> 4);
        if ll == 15 {
            ll += ext(&mut t)?;
        }
        if ll > t.len() {
            return Err(Failed);
        }
        lits.extend_from_slice(&t[..ll]);
        t = &t[ll..];
        if ll > LL_MAX && !t.is_empty() {
            return Err(Failed);
        }
        while ll > LL_MAX {
            if seqs.len() >= seq_cap {
                return Err(Failed);
            }
            seqs.push(Seq {
                litlen: LL_MAX as u32,
                matchlen: 0,
                offset: 0,
            });
            ll -= LL_MAX;
        }
        if seqs.len() >= seq_cap {
            return Err(Failed);
        }
        if t.is_empty() {
            seqs.push(Seq {
                litlen: ll as u32,
                matchlen: 0,
                offset: 0,
            });
            break;
        }
        if t.len() < offset_bytes {
            return Err(Failed);
        }
        let offset = t[..offset_bytes]
            .iter()
            .rev()
            .fold(0u32, |acc, &b| acc << 8 | u32::from(b));
        t = &t[offset_bytes..];
        let mut ml = usize::from(token & 15) + min_match as usize;
        if token & 15 == 15 {
            ml += ext(&mut t)?;
        }
        seqs.push(Seq {
            litlen: ll as u32,
            matchlen: ml as u32,
            offset,
        });
    }
    if !t.is_empty() {
        return Err(Failed);
    }
    Ok(seqs)
}

/// Fixed-point log2 in 1/256 units (`log2_fp8`).
fn log2_fp8(v: u32) -> u32 {
    let t = ilog2(v);
    t * 256 + (((v << 8) >> t) - 256)
}

/// The literal-section race of `vva_encode_sequences_impl`: returns
/// `lit_fmt` and the encoded literals.
fn code_literals(lits: &[u8], disable_huf4: bool) -> (u8, Vec<u8>) {
    let n = lits.len();
    let cap = bound(n);
    let mut buf = alloc::vec![0u8; cap];
    let mut try_code = |f: fn(&[u8], &mut [u8]) -> Result<usize>| {
        f(lits, &mut buf).ok().map(|len| buf[..len].to_vec())
    };
    if n >= 4096 {
        // Estimate first; encode at most the two finalists.
        let hist = histogram(lits);
        let active = hist.iter().filter(|&&h| h != 0).count();
        let max_sym = hist.iter().rposition(|&h| h != 0).unwrap_or(0);
        let mut norm = [0u16; SYMBOLS];
        normalize(&hist, &mut norm);
        let bits256: u64 = (0..SYMBOLS)
            .filter(|&s| hist[s] != 0)
            .map(|s| {
                let nf = u32::from(norm[s]).max(1);
                u64::from(hist[s]) * u64::from(TABLE_LOG * 256 - log2_fp8(nf))
            })
            .sum();
        let header = if active <= 64 {
            2 + 3 * active
        } else {
            2 + 2 * (max_sym + 1)
        };
        let ans4_est = (bits256 / 2048) as usize + header + 26;
        let hlen = tree_lengths(&hist);
        let hbits: u64 = (0..SYMBOLS)
            .map(|s| u64::from(hist[s]) * u64::from(hlen[s]))
            .sum();
        let huf_est = (hbits / 8) as usize + 130;
        let huf4_est = huf_est + 12;
        let (mut hb_fmt, mut hb_est) = if disable_huf4 {
            (3, huf_est)
        } else {
            (4, huf4_est)
        };
        if !disable_huf4 && huf_est + 32 < huf4_est {
            (hb_fmt, hb_est) = (3, huf_est);
        }
        let mut best: Option<(u8, Vec<u8>)> = None;
        if ans4_est < n {
            if let Some(out) = try_code(ans4).filter(|o| o.len() < n) {
                best = Some((1, out));
            }
        }
        let best_len = best.as_ref().map_or(0, |b| b.1.len());
        if hb_est < n && (best.is_none() || hb_est < best_len + best_len / 8) {
            let coder = if hb_fmt == 4 { huffman4 } else { huffman };
            if let Some(out) = try_code(coder) {
                if out.len() < n && (best.is_none() || out.len() < best_len) {
                    best = Some((hb_fmt, out));
                }
            }
        }
        return best.unwrap_or_else(|| (0, lits.to_vec()));
    }
    // Small sections: encode every coder and keep the smallest. Ties
    // prefer 4-way tANS, then tANS, then Huffman; 4-stream Huffman is
    // kept within 32 bytes of single-stream Huffman.
    let a4 = try_code(ans4);
    let a1 = try_code(ans);
    let h1 = try_code(huffman);
    let h4 = if !disable_huf4 && n >= 1024 {
        try_code(huffman4)
    } else {
        None
    };
    let mut best: Option<(u8, Vec<u8>)> = a4.map(|o| (1, o));
    if let Some(o) = a1 {
        if best.as_ref().map_or(true, |b| o.len() < b.1.len()) {
            best = Some((2, o));
        }
    }
    let huf = match (h4, h1) {
        (Some(f), Some(s)) if f.len() <= s.len() + 32 => Some((4, f)),
        (Some(_), Some(s)) => Some((3, s)),
        (Some(f), None) => Some((4, f)),
        (None, s) => s.map(|s| (3, s)),
    };
    if let Some(h) = huf {
        if best.as_ref().map_or(true, |b| h.1.len() < b.1.len()) {
            best = Some(h);
        }
    }
    best.filter(|b| b.1.len() <= cap)
        .unwrap_or_else(|| (0, lits.to_vec()))
}

/// Build the tANS encoder for a code histogram and its header.
fn code_table(freq: &[u32; 36]) -> Result<(AnsEncoder, Vec<u8>)> {
    let mut raw = [0u32; SYMBOLS];
    raw[..36].copy_from_slice(freq);
    let mut norm = [0u16; SYMBOLS];
    normalize(&raw, &mut norm);
    let header = table_header(&norm, 600).ok_or(Failed)?;
    Ok((AnsEncoder::new(&norm), header))
}

/// Why [`sequences`] failed, following the error codes of
/// `vva_encode_sequences*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqError {
    /// More than 1 GiB of tokens (`VVA_ERR_PARAM`).
    Param,
    /// The token stream does not parse (`VVA_ERR_CORRUPT`).
    Corrupt,
    /// A table or the output does not fit (`VVA_ERR_OVERFLOW`).
    Overflow,
}

impl SeqError {
    /// The matching `vva_error_t` value.
    pub fn c_code(self) -> i32 {
        match self {
            Self::Param => -6,
            Self::Corrupt => -2,
            Self::Overflow => -4,
        }
    }
}

impl From<Failed> for SeqError {
    fn from(_: Failed) -> Self {
        Self::Overflow
    }
}

/// `vva_encode_sequences_compat` (`v2` false, tag 'S') and
/// `vva_encode_sequences_v2_compat` (`v2` true, tag 'T'): code a plain token
/// stream as literals plus tANS-coded literal-length, offset and
/// match-length codes.
pub fn sequences(
    tokens: &[u8],
    dst: &mut [u8],
    offset_bytes: usize,
    v2: bool,
    disable_huf4: bool,
) -> core::result::Result<usize, SeqError> {
    if tokens.is_empty() {
        return Ok(0);
    }
    if tokens.len() > 1 << 30 {
        return Err(SeqError::Param);
    }
    let min_match = if v2 { 3 } else { 4 };
    let mut ml_base = ML_BASE;
    if v2 {
        for b in &mut ml_base {
            *b -= 1;
        }
    }
    let seq_cap = tokens.len() / 3 + tokens.len() / 65535 + 8;
    let mut lits = Vec::new();
    let seqs = parse_sequences(tokens, offset_bytes, min_match, seq_cap, &mut lits)
        .map_err(|_| SeqError::Corrupt)?;
    if seqs.is_empty() {
        return Err(SeqError::Corrupt);
    }
    let (lit_fmt, lit_enc) = if lits.is_empty() {
        (0, Vec::new())
    } else {
        code_literals(&lits, disable_huf4)
    };

    // Forward pass: codes, with rep-offset detection.
    let (mut freq_ml, mut freq_of, mut freq_ll) = ([0u32; 36], [0u32; 36], [0u32; 36]);
    let mut codes: Vec<(Code, Code, Code)> = Vec::with_capacity(seqs.len());
    let mut rep = [0u32; 3];
    let mut matches = 0u32;
    for s in &seqs {
        let (mut ml, mut of) = (Code::default(), Code::default());
        if s.matchlen > 0 {
            ml = length_code(s.matchlen, &ml_base, &ML_EXTRA);
            freq_ml[usize::from(ml.code)] += 1;
            let off = s.offset;
            of = match rep.iter().position(|&r| r == off && off != 0) {
                Some(i) => Code {
                    code: i as u8,
                    ..Code::default()
                },
                None => offset_code(off),
            };
            freq_of[usize::from(of.code)] += 1;
            if off != rep[0] && off != 0 {
                rep = [off, rep[0], rep[1]];
            }
            matches += 1;
        }
        let ll = length_code(s.litlen, &LL_BASE, &LL_EXTRA);
        freq_ll[usize::from(ll.code)] += 1;
        codes.push((ml, of, ll));
    }

    let (ll_enc, ll_hdr) = code_table(&freq_ll)?;
    let ml_of = if matches > 0 {
        Some((code_table(&freq_ml)?, code_table(&freq_of)?))
    } else {
        None
    };

    // Backward pass: per sequence ML extra, ML, OF extra, OF, LL extra,
    // LL; the bitstream is written in reverse so decoding runs forward.
    let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(seqs.len() * 6);
    let (mut st_ml, mut st_of, mut st_ll) = (0, 0, 0);
    for (s, &(ml, of, ll)) in seqs.iter().zip(&codes).rev() {
        if let (true, Some(((ml_enc, _), (of_enc, _)))) = (s.matchlen > 0, &ml_of) {
            if ml.nbits > 0 {
                pairs.push((ml.extra, ml.nbits));
            }
            let (next, value, n) = ml_enc.encode(st_ml, ml.code);
            pairs.push((value, n));
            st_ml = next;
            if of.nbits > 0 {
                pairs.push((of.extra, of.nbits));
            }
            let (next, value, n) = of_enc.encode(st_of, of.code);
            pairs.push((value, n));
            st_of = next;
        }
        if ll.nbits > 0 {
            pairs.push((ll.extra, ll.nbits));
        }
        let (next, value, n) = ll_enc.encode(st_ll, ll.code);
        pairs.push((value, n));
        st_ll = next;
    }
    let mut w = BitWriter::default();
    for &(value, n) in pairs.iter().rev() {
        w.add(value, n);
    }
    let bits = w.finish();

    let (ml_hdr, of_hdr): (&[u8], &[u8]) = match &ml_of {
        Some(((_, mh), (_, oh))) => (mh, oh),
        None => (&[], &[]),
    };
    let total = 9
        + lit_enc.len()
        + 4
        + 4
        + ml_hdr.len()
        + 4
        + of_hdr.len()
        + 2
        + ll_hdr.len()
        + 4
        + 2
        + 4
        + bits.len();
    if total > dst.len() {
        return Err(SeqError::Overflow);
    }
    let le16 = |v: usize| (v as u16).to_le_bytes();
    let le32 = |v: usize| (v as u32).to_le_bytes();
    Ok(emit(
        dst,
        &[
            &le32(lits.len()),
            &[lit_fmt],
            &le32(lit_enc.len()),
            &lit_enc,
            &le32(matches as usize),
            &le16(ml_hdr.len()),
            ml_hdr,
            &le16(of_hdr.len()),
            of_hdr,
            &le16(ll_hdr.len()),
            &ll_hdr,
            &le16(st_ml as usize),
            &le16(st_of as usize),
            &le16(st_ll as usize),
            &le32(bits.len()),
            &bits,
        ],
    ))
}
