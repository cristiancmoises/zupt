// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.
#![no_std]
#![forbid(unsafe_code)]

//! Compress VaptVupt frames into a caller-owned buffer, following
//! `vv_compress` in `src/vv_encoder.c` byte for byte.
//!
//! FAST mode emits plain-token COMPRESSED blocks with RAW fallback.
//! Balanced mode adds the lazy parser, the adaptive window and format v2
//! decisions, and a per-block race between SEQ/SEQ_V2 entropy blocks,
//! legacy literal-only blocks, plain tokens and RAW. Extreme mode replaces
//! the parser with a whole-block optimal parse (the lazy parser on format v2
//! input) and widens the window to cover inputs above 1 MiB. Every mode
//! supports every window size, the XXH64 footer, the chain-depth,
//! acceleration and rep-match options, and the x86 and ARM64 BCJ filters
//! including automatic detection.
//!
//! The encoder allocates a 1 MiB hash table, chains of up to
//! `4 << window_log` bytes (up to three in balanced mode on binary input),
//! a token buffer of about one block, about 6 MiB of entropy scratch per
//! 1 MiB block in balanced and extreme modes, about 24 MiB of parser state
//! per 1 MiB block in extreme mode and, with a BCJ filter, a copy of the
//! input. Allocation failure returns
//! [`Error::OutOfMemory`]. Buffers that held input-derived bytes are
//! cleared before they are freed, on a best-effort basis.
//!
//! ```
//! use vaptvupt_encoder::{compress, compress_bound, Mode, Options};
//! let src = b"In Code We Trust. In Code We Trust. In Code We Trust.";
//! let mut dst = vec![0u8; compress_bound(src.len()).unwrap()];
//! let options = Options { mode: Mode::Fast, ..Options::default() };
//! let n = compress(src, &mut dst, &options).unwrap();
//! let mut out = [0u8; 64];
//! assert_eq!(vaptvupt_decoder::decompress(&dst[..n], &mut out), Ok(src.len()));
//! assert_eq!(&out[..src.len()], src);
//! ```

extern crate alloc;

pub mod entropy;
mod lz;
mod optimal;
pub mod page;
mod stream;

pub use stream::StreamEncoder;

use alloc::vec::Vec;
use vaptvupt_decoder::{bcj, FOOTER_MAGIC, MAGIC, MAX_BLOCK_SIZE};
use vaptvupt_xxh64 as xxh64;

/// Largest input of one `compress` call (`VV_MAX_ONESHOT_SIZE`).
pub const MAX_INPUT: usize = i32::MAX as usize - 4;
const HEADER_LEN: usize = 16;
const FOOTER_LEN: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Invalid options (`VV_ERR_PARAM`).
    Param,
    /// The output does not fit `dst`, or the input exceeds [`MAX_INPUT`]
    /// (`VV_ERR_OVERFLOW`).
    Overflow,
    /// A working buffer could not be allocated (`VV_ERR_NOMEM`).
    OutOfMemory,
}

impl Error {
    /// The C library's error code for this error.
    pub fn c_code(self) -> i32 {
        match self {
            Error::OutOfMemory => -3,
            Error::Overflow => -4,
            Error::Param => -6,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Greedy parse, plain tokens, no entropy stage (`VV_MODE_ULTRA_FAST`).
    Fast,
    /// Lazy parse and entropy coding (`VV_MODE_BALANCED`), the C default.
    #[default]
    Balanced,
    /// Optimal parse and entropy coding (`VV_MODE_EXTREME`).
    Extreme,
}

/// Reversible branch filter applied before compression.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    None,
    /// x86 / x86-64 (`filter_x86`, header flag bit 2).
    X86,
    /// AArch64 BL and ADRP (`filter_arm64`, header flag bit 3).
    Arm64,
    /// Pick X86, Arm64 or none from an ELF, PE or Mach-O header
    /// (`filter_auto`).
    Auto,
}

/// Compression options; the defaults match `vv_default_options`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub mode: Mode,
    /// 0 picks the mode's default; otherwise 10..=24.
    pub window_log: u8,
    /// Append the XXH64 footer.
    pub checksum: bool,
    pub filter: Filter,
    /// Match-finder chain depth; 0 is the mode default, larger values are
    /// clamped to 4096.
    pub depth: u32,
    /// Skip acceleration over unmatchable input; 0 is the mode default,
    /// larger values are clamped to 64.
    pub accel: u32,
    /// Disable rep-match probing.
    pub no_rep: bool,
    /// Balanced and extreme: always use format v2 ('T' blocks, 3-byte
    /// matches), which needs a v2.33.0+ decoder (`format_v2`).
    pub format_v2: bool,
    /// Keep output readable by v2.46.5 decoders: no 4-stream Huffman
    /// literals and no automatic format v2 (`compat_v246_5_decoder`).
    pub compat_v246_5: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Balanced,
            window_log: 0,
            checksum: true,
            filter: Filter::None,
            depth: 0,
            accel: 0,
            no_rep: false,
            format_v2: false,
            compat_v246_5: false,
        }
    }
}

/// Worst-case frame size for `len` input bytes (`vv_compress_bound`), or
/// `None` if it overflows `usize`.
pub fn compress_bound(len: usize) -> Option<usize> {
    let overhead = len / 255 + 256 + HEADER_LEN + FOOTER_LEN;
    len.checked_add(overhead)
}

pub(crate) fn zeroed<T: Clone>(len: usize, value: T) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::OutOfMemory)?;
    v.resize(len, value);
    Ok(v)
}

/// Clear a buffer that held input-derived bytes before it is freed.
fn scrub(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
}

/// `vv_bcj_detect`: the filter for an ELF, PE or Mach-O executable header.
pub fn detect_filter(data: &[u8]) -> Filter {
    let le32 = |at: usize| u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    if data.len() >= 20 && data[..4] == *b"\x7FELF" {
        let machine = if data[5] == 2 {
            u16::from_be_bytes([data[18], data[19]])
        } else {
            u16::from_le_bytes([data[18], data[19]])
        };
        return match machine {
            62 | 3 => Filter::X86,
            183 => Filter::Arm64,
            _ => Filter::None,
        };
    }
    if data.len() >= 0x40 && data[..2] == *b"MZ" {
        let pe = le32(0x3C) as usize;
        if pe.checked_add(6).is_some_and(|e| e <= data.len()) && data[pe..pe + 4] == *b"PE\0\0" {
            return match u16::from_le_bytes([data[pe + 4], data[pe + 5]]) {
                0x8664 | 0x014C => Filter::X86,
                0xAA64 => Filter::Arm64,
                _ => Filter::None,
            };
        }
        return Filter::None;
    }
    if data.len() >= 8 && matches!(le32(0), 0xFEED_FACE | 0xFEED_FACF) {
        return match le32(4) {
            0x0100_0007 | 7 => Filter::X86,
            0x0100_000C => Filter::Arm64,
            _ => Filter::None,
        };
    }
    Filter::None
}

/// Compress `src` into one frame in `dst` and return the frame length.
/// `dst` of [`compress_bound`] bytes always suffices. On error, `dst`
/// may hold partial output.
pub fn compress(src: &[u8], dst: &mut [u8], options: &Options) -> Result<usize, Error> {
    if options.window_log != 0 && !(10..=24).contains(&options.window_log) {
        return Err(Error::Param);
    }
    if src.len() > MAX_INPUT {
        return Err(Error::Overflow);
    }
    // An explicit filter is recorded even for empty input, as in C.
    let filter = match options.filter {
        Filter::Auto if !src.is_empty() => detect_filter(src),
        Filter::Auto => Filter::None,
        f => f,
    };
    if filter == Filter::None || src.is_empty() {
        return compress_frame(src, dst, options, filter);
    }
    let mut copy = Vec::new();
    copy.try_reserve_exact(src.len())
        .map_err(|_| Error::OutOfMemory)?;
    copy.extend_from_slice(src);
    if filter == Filter::X86 {
        bcj::x86(&mut copy, 0, true);
    } else {
        bcj::arm64(&mut copy, 0, true);
    }
    let result = compress_frame(&copy, dst, options, filter);
    scrub(&mut copy);
    result
}

/// Frame parameters resolved from the options and, in balanced mode, the
/// adaptive decisions of `vv_compress_inner`.
struct Plan {
    window_log: u8,
    parse: lz::Parse,
    /// Extreme mode's optimal parser, used outside format v2.
    optimal: bool,
    min_match: usize,
    v2: bool,
    hash4: bool,
}

/// `vv_compress_mt` without threads: split `src` into `chunk_size` pieces
/// (4 MiB when 0, at least 1 MiB) and concatenate one independent frame per
/// piece, or a single frame when `src` fits one piece. The frames do not
/// depend on each other, so callers may compress the pieces in parallel
/// with [`compress`] and concatenate the results in order to get the same
/// bytes.
pub fn compress_chunked(
    src: &[u8],
    dst: &mut [u8],
    options: &Options,
    chunk_size: usize,
) -> Result<usize, Error> {
    let chunk = if chunk_size == 0 { 4 << 20 } else { chunk_size }.max(MAX_BLOCK_SIZE);
    if src.len() <= chunk {
        return compress(src, dst, options);
    }
    if chunk > MAX_INPUT {
        return Err(Error::Overflow);
    }
    let mut buf = zeroed(compress_bound(chunk).ok_or(Error::Overflow)?, 0u8)?;
    let mut total = 0;
    let mut result = Ok(());
    for piece in src.chunks(chunk) {
        match compress(piece, &mut buf, options) {
            Ok(n) if n <= dst.len() - total => {
                dst[total..total + n].copy_from_slice(&buf[..n]);
                total += n;
            }
            Ok(_) => result = Err(Error::Overflow),
            Err(err) => result = Err(err),
        }
        if result.is_err() {
            break;
        }
    }
    scrub(&mut buf);
    result.map(|()| total)
}

/// `vv_compress_inner`'s window trial: FAST-style token sizes of the first
/// 128 KiB with 64 KiB and 1 MiB windows, 0 for an early RAW bail.
fn window_trial(src: &[u8]) -> Result<[usize; 2], Error> {
    let len = src.len().min(131_072);
    let mut buf = zeroed(len + len / 255 + 1024, 0u8)?;
    let mut sizes = [0; 2];
    for (size, window_log) in sizes.iter_mut().zip([16, 20]) {
        let cfg = lz::Config {
            window_log,
            depth: 4,
            accel: 2,
            no_rep: false,
            single_probe: false,
            hash4: false,
            hash3: false,
            v2_cap: false,
            page: false,
        };
        let mut m = lz::Matcher::new(cfg, len)?;
        *size =
            lz::compress_block(src, 0, len, &mut buf, &mut m, lz::Parse::Greedy, 4).unwrap_or(0);
    }
    scrub(&mut buf);
    Ok(sizes)
}

fn plan(src: &[u8], options: &Options) -> Result<Plan, Error> {
    let explicit = options.window_log;
    let mut window_log = if explicit == 0 { 16 } else { explicit };
    if options.mode == Mode::Fast {
        return Ok(Plan {
            window_log,
            parse: lz::Parse::Greedy,
            optimal: false,
            min_match: 4,
            v2: false,
            hash4: false,
        });
    }
    let mut hash4 = false;
    if explicit == 0 && src.len() > 65536 {
        let [sz16, sz20] = window_trial(src)?;
        if sz20 > 0 && sz16 > 0 && sz20 < sz16 * 97 / 100 {
            window_log = 20;
        }
        // Binary-like input: the better trial ratio is below 2:1.
        let best = if sz20 > 0 && sz20 < sz16 { sz20 } else { sz16 };
        hash4 = best == 0 || best * 2 > src.len().min(131_072);
    }
    let v2 = options.format_v2 || (hash4 && !options.compat_v246_5);
    if explicit == 0 && !v2 && window_log == 16 && src.len() >= 3 << 20 {
        window_log = 18;
    }
    let extreme = options.mode == Mode::Extreme;
    if explicit == 0 && extreme && !v2 && src.len() > 1 << 20 {
        // The optimal parser uses a window that covers the input, up to
        // the 24-bit offset limit.
        let mut want = 20;
        while (1usize << want) < src.len() && want < 24 {
            want += 1;
        }
        window_log = window_log.max(want);
    }
    Ok(Plan {
        window_log,
        parse: lz::Parse::Lazy(if extreme { 14 } else { 18 }),
        optimal: extreme && !v2,
        min_match: if v2 { 3 } else { 4 },
        v2,
        hash4,
    })
}

/// Working buffers of one frame.
struct Scratch {
    tokens: Vec<u8>,
    /// Sequence-coded block (`ent_buf`, all of `ent_cap`).
    seq: Vec<u8>,
    /// Literal-only entropy section (`ent_buf + ent_cap / 2`).
    lit: Vec<u8>,
}

/// `vv_compress_inner` for FAST and balanced modes.
fn compress_frame(
    src: &[u8],
    dst: &mut [u8],
    options: &Options,
    filter: Filter,
) -> Result<usize, Error> {
    if dst.len() < HEADER_LEN + FOOTER_LEN + 16 {
        return Err(Error::Overflow);
    }
    let fast = options.mode == Mode::Fast;
    let plan = plan(src, options)?;
    let depth = match options.depth {
        0 if fast => 4,
        0 if options.mode == Mode::Extreme => 256,
        0 => 24,
        d => d.min(4096),
    };
    let accel = match options.accel {
        0 if fast => 2,
        0 => 1,
        a => a.min(64),
    };

    let flags = u8::from(options.checksum)
        | if filter == Filter::X86 { 4 } else { 0 }
        | if filter == Filter::Arm64 { 8 } else { 0 };
    let mode_hint = options.mode as u8;
    dst[..4].copy_from_slice(&MAGIC.to_le_bytes());
    dst[4..8].copy_from_slice(&[1, flags, mode_hint, plan.window_log]);
    dst[8..16].copy_from_slice(&(src.len() as u64).to_le_bytes());
    let mut op = HEADER_LEN;

    let cfg = lz::Config {
        window_log: plan.window_log,
        depth,
        accel,
        no_rep: options.no_rep,
        single_probe: fast,
        hash4: plan.hash4,
        hash3: plan.v2 && plan.hash4,
        v2_cap: plan.v2,
        page: fast && src.len() <= 65536,
    };
    let mut matcher = lz::Matcher::new(cfg, src.len())?;
    let block_bound = src.len().min(MAX_BLOCK_SIZE);
    let ent_cap = if fast {
        0
    } else {
        2 * entropy::bound(block_bound)
    };
    let mut scratch = Scratch {
        tokens: zeroed(block_bound + block_bound / 255 + 1024, 0u8)?,
        seq: zeroed(ent_cap, 0u8)?,
        lit: zeroed(ent_cap / 2, 0u8)?,
    };

    if src.is_empty() {
        dst[op..op + 4].copy_from_slice(&4u32.to_le_bytes());
        op += 4;
    }
    let mut result = Ok(());
    let mut start = 0;
    while start < src.len() {
        let len = (src.len() - start).min(MAX_BLOCK_SIZE);
        let block = Block {
            start,
            len,
            last: start + len == src.len(),
        };
        let emitted = emit_block(
            src,
            block,
            &plan,
            options,
            &mut matcher,
            &mut scratch,
            &mut dst[op..],
        );
        match emitted {
            Ok(Some(n)) => op += n,
            Ok(None) => {
                result = Err(Error::Overflow);
                break;
            }
            Err(err) => {
                result = Err(err);
                break;
            }
        }
        start += len;
    }
    scrub(&mut scratch.tokens);
    scrub(&mut scratch.seq);
    scrub(&mut scratch.lit);
    result?;

    if options.checksum {
        if FOOTER_LEN > dst.len() - op {
            return Err(Error::Overflow);
        }
        dst[op..op + 8].copy_from_slice(&xxh64::hash(src, 0).to_le_bytes());
        dst[op + 8..op + 12].copy_from_slice(&FOOTER_MAGIC.to_le_bytes());
        op += FOOTER_LEN;
    }
    Ok(op)
}

#[derive(Clone, Copy)]
struct Block {
    start: usize,
    len: usize,
    last: bool,
}

/// Write a block header and payload parts into `dst`, or `None` if they do
/// not fit.
fn put(dst: &mut [u8], kind: u32, block: Block, parts: &[&[u8]]) -> Option<usize> {
    let total = 4 + parts.iter().map(|p| p.len()).sum::<usize>();
    if total > dst.len() {
        return None;
    }
    let header = kind | u32::from(block.last) << 2 | (block.len as u32) << 3;
    dst[..4].copy_from_slice(&header.to_le_bytes());
    let mut n = 4;
    for p in parts {
        dst[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    Some(n)
}

/// `extract_literals`: the literal bytes of a token stream and the stream
/// without them, or `None` if the stream is malformed.
fn extract_literals(mut t: &[u8], offset_bytes: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    fn ext(t: &mut &[u8], out: &mut Vec<u8>) -> Option<usize> {
        let mut sum = 0;
        loop {
            let (&b, rest) = t.split_first()?;
            *t = rest;
            out.push(b);
            sum += usize::from(b);
            if b < 255 || t.is_empty() {
                return Some(sum);
            }
        }
    }
    let (mut lits, mut stripped) = (Vec::new(), Vec::new());
    while let Some((&token, rest)) = t.split_first() {
        t = rest;
        stripped.push(token);
        let mut ll = usize::from(token >> 4);
        if ll == 15 {
            ll += ext(&mut t, &mut stripped)?;
        }
        let (run, rest) = t.split_at_checked(ll)?;
        lits.extend_from_slice(run);
        t = rest;
        if t.is_empty() {
            break;
        }
        let (offset, rest) = t.split_at_checked(offset_bytes)?;
        stripped.extend_from_slice(offset);
        t = rest;
        if token & 15 == 15 {
            ext(&mut t, &mut stripped)?;
        }
    }
    Some((lits, stripped))
}

/// `emit_block`. FAST: a COMPRESSED block, or RAW when tokens do not save
/// space. Balanced and extreme: the smallest of a SEQ block, a literal-only
/// entropy block, a COMPRESSED block and RAW. `None` when `dst` is too
/// small.
fn emit_block(
    src: &[u8],
    block: Block,
    plan: &Plan,
    options: &Options,
    matcher: &mut lz::Matcher,
    scratch: &mut Scratch,
    dst: &mut [u8],
) -> Result<Option<usize>, Error> {
    let Block { start, len, .. } = block;
    let tokens = &mut scratch.tokens;
    let csz = if plan.optimal {
        optimal::compress_block(src, start, len, tokens, matcher, plan.min_match)?
    } else {
        lz::compress_block(src, start, len, tokens, matcher, plan.parse, plan.min_match)
    }
    .unwrap_or(0);
    Ok(race(src, block, plan, options, csz, scratch, dst))
}

/// The block choice of `emit_block` once the parser has produced `csz`
/// token bytes (0 for RAW).
fn race(
    src: &[u8],
    block: Block,
    plan: &Plan,
    options: &Options,
    csz: usize,
    scratch: &mut Scratch,
    dst: &mut [u8],
) -> Option<usize> {
    let Block { start, len, .. } = block;
    let raw = &src[start..start + len];
    let tokens = &scratch.tokens[..csz];
    let size3 = |n: usize| (n as u32).to_le_bytes();
    if options.mode == Mode::Fast {
        if csz == 0 || csz >= len {
            return put(dst, 0, block, &[raw]);
        }
        return put(dst, 1, block, &[&size3(csz)[..3], tokens]);
    }

    // Balanced: an entropy stage can still win slightly above raw size.
    if csz == 0 || csz >= len + len / 8 {
        return put(dst, 0, block, &[raw]);
    }
    let offset_bytes = if plan.window_log > 16 { 3 } else { 2 };
    let seq = entropy::sequences(
        tokens,
        &mut scratch.seq,
        offset_bytes,
        plan.v2,
        options.compat_v246_5,
    )
    .ok();
    let seq_size = seq.map_or(usize::MAX, |n| 8 + n);

    // Literal-only entropy ('I', else 'A'), v1 only and only when SEQ is
    // weak. Its header stores the literal count and the smaller coded size
    // in 16 bits each.
    let mut lit_block = None;
    if !plan.v2 && (seq.is_none() || seq_size >= len * 7 / 8) {
        if let Some((lits, stripped)) = extract_literals(tokens, offset_bytes) {
            if !lits.is_empty() && lits.len() <= 0xFFFF {
                let coded = entropy::ans4(&lits, &mut scratch.lit)
                    .map(|n| (b'I', n))
                    .or_else(|_| entropy::ans(&lits, &mut scratch.lit).map(|n| (b'A', n)));
                if let Ok((tag, n)) = coded {
                    lit_block = Some((tag, n, lits.len(), stripped));
                }
            }
        }
    }
    let lit_size = lit_block
        .as_ref()
        .map_or(usize::MAX, |(_, n, _, s)| 12 + n + s.len());
    let plain_size = (7 + csz).min(4 + len);

    if let Some(n) = seq {
        if seq_size <= lit_size && seq_size < plain_size {
            let tag = if plan.v2 { b'T' } else { b'S' };
            return put(
                dst,
                3,
                block,
                &[&size3(1 + n)[..3], &[tag], &scratch.seq[..n]],
            );
        }
    }
    if let Some((tag, n, count, stripped)) = &lit_block {
        if !plan.v2 && lit_size < plain_size {
            return put(
                dst,
                3,
                block,
                &[
                    &size3(5 + n + stripped.len())[..3],
                    &[*tag],
                    &(*count as u16).to_le_bytes(),
                    &(*n as u16).to_le_bytes(),
                    &scratch.lit[..*n],
                    stripped,
                ],
            );
        }
    }
    if !plan.v2 && csz < len {
        return put(dst, 1, block, &[&size3(csz)[..3], tokens]);
    }
    put(dst, 0, block, &[raw])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn fast() -> Options {
        Options {
            mode: Mode::Fast,
            ..Options::default()
        }
    }

    fn roundtrip(src: &[u8], options: &Options) -> Vec<u8> {
        let mut dst = vec![0u8; compress_bound(src.len()).unwrap()];
        let n = compress(src, &mut dst, options).unwrap();
        let mut out = vec![0u8; src.len() + 1];
        assert_eq!(
            vaptvupt_decoder::decompress(&dst[..n], &mut out),
            Ok(src.len())
        );
        assert_eq!(&out[..src.len()], src);
        dst.truncate(n);
        dst
    }

    #[test]
    fn round_trips_matches_raw_and_multi_block_input() {
        let text: Vec<u8> = b"abcdefgh lorem ipsum 0123456789 "
            .iter()
            .cycle()
            .take(3 << 20)
            .copied()
            .collect();
        for len in [0, 1, 4, 5, 16, 100, 4096, 70_000, 3 << 20] {
            let frame = roundtrip(&text[..len], &fast());
            if len >= 4096 {
                assert!(frame.len() < len / 2, "{len} -> {}", frame.len());
            }
        }
        let mut noise = vec![0u8; 300_000];
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let frame = roundtrip(&noise, &fast());
        assert_eq!(frame.len(), 16 + 4 + noise.len() + 12);
        for wl in [10, 17, 24] {
            let o = Options {
                window_log: wl,
                checksum: false,
                no_rep: true,
                depth: 9,
                accel: 70,
                ..fast()
            };
            roundtrip(&text[..200_000], &o);
        }
    }

    #[test]
    fn balanced_round_trips_text_binary_and_format_v2() {
        let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog 0123456789\n"
            .iter()
            .cycle()
            .take(1_500_000)
            .copied()
            .collect();
        let mut binary = vec![0u8; 400_000];
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for (i, b) in binary.iter_mut().enumerate() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = if i % 16 < 6 {
                (i / 16) as u8
            } else {
                x as u8 & 7
            };
        }
        let balanced = Options::default();
        let extreme = Options {
            mode: Mode::Extreme,
            ..balanced
        };
        for input in [&text[..], &text[..5000], &binary[..], b"abc"] {
            roundtrip(input, &extreme);
            roundtrip(input, &balanced);
            roundtrip(
                input,
                &Options {
                    format_v2: true,
                    ..balanced
                },
            );
            roundtrip(
                input,
                &Options {
                    compat_v246_5: true,
                    window_log: 20,
                    ..balanced
                },
            );
        }
        let frame = roundtrip(&text, &balanced);
        assert_eq!(frame[6], 1);
        assert!(frame.len() < text.len() / 50, "{}", frame.len());
    }

    #[test]
    fn writes_header_flags_and_footer() {
        let o = Options {
            filter: Filter::X86,
            ..fast()
        };
        let empty = roundtrip(b"", &o);
        assert_eq!(empty[..8], [0x00, 0x01, 0x56, 0x56, 1, 5, 0, 16]);
        assert_eq!(empty[16..20], 4u32.to_le_bytes());
        assert_eq!(empty.len(), 16 + 4 + 12);
        let auto = Options {
            filter: Filter::Auto,
            ..fast()
        };
        assert_eq!(roundtrip(b"", &auto)[5], 1);
        let mut elf = vec![0u8; 4000];
        elf[..4].copy_from_slice(b"\x7FELF");
        elf[18] = 183;
        for i in (64..4000).step_by(16) {
            elf[i..i + 4].copy_from_slice(&(0x9400_0000u32 | i as u32).to_le_bytes());
        }
        assert_eq!(roundtrip(&elf, &auto)[5], 1 | 8);
    }

    #[test]
    fn rejects_bad_options_and_small_buffers() {
        let mut dst = [0u8; 64];
        let bad = Options {
            window_log: 9,
            ..fast()
        };
        assert_eq!(compress(b"x", &mut dst, &bad), Err(Error::Param));
        let extreme = Options {
            mode: Mode::Extreme,
            window_log: 25,
            ..Options::default()
        };
        assert_eq!(compress(b"x", &mut dst, &extreme), Err(Error::Param));
        assert_eq!(
            compress(b"x", &mut dst[..43], &fast()),
            Err(Error::Overflow)
        );
        // A RAW block that fits, followed by a footer that does not.
        let distinct: Vec<u8> = (0..40).collect();
        assert_eq!(
            compress(&distinct, &mut dst[..60], &fast()),
            Err(Error::Overflow)
        );
        assert_eq!(compress(b"", &mut dst[..44], &fast()), Ok(32));
    }

    #[test]
    fn detects_executable_headers() {
        let mut pe = [0u8; 0x48];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x40;
        pe[0x40..0x46].copy_from_slice(b"PE\0\0\x64\x86");
        assert_eq!(detect_filter(&pe), Filter::X86);
        pe[0x44] = 0x64;
        pe[0x45] = 0xAA;
        assert_eq!(detect_filter(&pe), Filter::Arm64);
        let mut macho = [0u8; 8];
        macho[..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho[4..].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        assert_eq!(detect_filter(&macho), Filter::X86);
        assert_eq!(detect_filter(b"plain text here"), Filter::None);
    }
}
