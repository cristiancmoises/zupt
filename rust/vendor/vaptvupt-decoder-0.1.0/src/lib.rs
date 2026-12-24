// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.
#![no_std]
#![forbid(unsafe_code)]

//! Decode VaptVupt frames into a caller-owned buffer, following
//! `vv_decompress_flags` in `src/vv_decoder.c`.
//!
//! It decodes RAW, RLE and COMPRESSED blocks, ENTROPY blocks with the
//! current SEQ ('S') and SEQ_V2 ('T') tags and every literal format, the
//! legacy 'H', 'A', 'I' and 'C' tags of format v0.3-v0.7, the XXH64 footer
//! and both BCJ inverses. [`StreamDecoder`] decodes one frame from input
//! that arrives in chunks.
//!
//! Only legacy ENTROPY blocks allocate: a literal buffer of up to 64 KiB and,
//! for 'C', up to 257 decode tables of 16 KiB. [`StreamDecoder`] also keeps
//! a buffer of pending input. Allocation failure returns
//! [`Error::OutOfMemory`]. Other blocks use at most about 66 KiB of stack.
//!
//! ```
//! // One frame without checksum: a final RLE block of four 'a' bytes.
//! let mut frame = vec![0x00, 0x01, 0x56, 0x56, 1, 0, 0, 16, 4, 0, 0, 0, 0, 0, 0, 0];
//! frame.extend_from_slice(&(2u32 | 4 | (4 << 3)).to_le_bytes());
//! frame.push(b'a');
//! let mut out = [0u8; 8];
//! assert_eq!(vaptvupt_decoder::decompress(&frame, &mut out), Ok(4));
//! assert_eq!(&out[..4], b"aaaa");
//! ```

extern crate alloc;

pub mod bcj;
mod entropy;
mod legacy;
mod stream;

/// The SEQ ('S') and SEQ_V2 ('T') payload decoder of `vv_ans.h`, for the
/// C ABI.
pub mod sequences {
    use crate::{entropy, Error};

    /// Decode one SEQ payload into `frame[start..]`, with matches reaching
    /// back to the start of `frame` and at most `max_offset` bytes. Returns
    /// the bytes written. On error, `frame[start..]` holds unspecified bytes.
    pub fn decode(
        src: &[u8],
        frame: &mut [u8],
        start: usize,
        v2: bool,
        max_offset: usize,
    ) -> Result<usize, Error> {
        Ok(entropy::decode_sequences(src, frame, start, v2, max_offset)? - start)
    }
}

/// The literal coders of `vv_ans.h` and `vv_huffman.h`, for the C ABI.
pub mod literals {
    use crate::{entropy, legacy, Error};

    /// A literal coding, by its ENTROPY tag.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Coder {
        /// `vva_decode` (tag 'A').
        Ans,
        /// `vva_decode4` (tag 'I').
        Ans4,
        /// `vvh_decode` (tag 'H').
        Huffman,
        /// `vvh_decode4`.
        Huffman4,
        /// `vva_decode_ctx` (tag 'C').
        Context,
    }

    /// Decode `out.len()` literals from the start of `src` and return the
    /// input bytes consumed, as `src_consumed` reports in C. On error,
    /// `out` holds unspecified bytes.
    pub fn decode(coder: Coder, src: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if out.is_empty() {
            return Ok(0);
        }
        Ok(match coder {
            Coder::Ans => entropy::literals_ans(src, out)?,
            Coder::Ans4 => entropy::literals_ans4(src, out)?,
            Coder::Huffman => entropy::literals_huffman(src, out)?,
            Coder::Huffman4 => entropy::literals_huffman4(src, out)?,
            Coder::Context => legacy::literals_context(src, out)?,
        })
    }
}

pub use stream::{Progress, StreamDecoder, StreamError};

use alloc::vec::Vec;
use vaptvupt_xxh64 as xxh64;

/// Frame magic, little-endian (bytes 00 01 56 56).
pub const MAGIC: u32 = 0x5656_0100;
/// Footer magic "VVND", little-endian.
pub const FOOTER_MAGIC: u32 = 0x5656_4E44;
/// Largest decompressed block the reference decoder accepts.
pub const MAX_BLOCK_SIZE: usize = 1 << 20;
const MIN_MATCH: usize = 4;
const HEADER_LEN: usize = 16;
const FOOTER_LEN: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed or truncated input, or a checksum mismatch (`VV_ERR_CORRUPT`).
    Corrupt,
    /// The output would exceed the caller's buffer or a block limit (`VV_ERR_OVERFLOW`).
    Overflow,
    /// A frame does not start with [`MAGIC`] (`VV_ERR_BAD_MAGIC`).
    BadMagic,
    /// A legacy ENTROPY block's buffers, or the streaming input buffer,
    /// could not be allocated (`VV_ERR_NOMEM`).
    OutOfMemory,
    /// A streaming call passed a different output buffer (`VV_ERR_PARAM`).
    Param,
}

impl Error {
    /// The C library's error code for this error.
    pub fn c_code(self) -> i32 {
        match self {
            Error::Corrupt => -2,
            Error::OutOfMemory => -3,
            Error::Overflow => -4,
            Error::BadMagic => -5,
            Error::Param => -6,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Skip XXH64 verification; the footer magic is still checked
    /// (`VV_DECOMPRESS_SKIP_CHECKSUM`).
    pub skip_checksum: bool,
}

/// Decode every frame in `src` into `dst` and return the bytes written.
/// On error, `dst` may hold partial output and must be discarded.
pub fn decompress(src: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    decompress_with(src, dst, Options::default())
}

/// [`decompress`] with explicit [`Options`].
pub fn decompress_with(src: &[u8], dst: &mut [u8], options: Options) -> Result<usize, Error> {
    decode_frames(src, &mut Output::Fixed(dst), options)
}

/// Decode every frame into a vector, growing it only for complete blocks.
///
/// The previous contents are discarded. On error the vector may contain
/// partially decoded bytes. `limit` caps the decoded size independently
/// of the vector's capacity.
pub fn decompress_grow(
    src: &[u8],
    dst: &mut Vec<u8>,
    limit: usize,
    options: Options,
) -> Result<usize, Error> {
    dst.clear();
    decode_frames(src, &mut Output::Growing(dst, limit), options)
}

enum Output<'a> {
    Fixed(&'a mut [u8]),
    Growing(&'a mut Vec<u8>, usize),
}

impl Output<'_> {
    fn limit(&self) -> usize {
        match self {
            Self::Fixed(dst) => dst.len(),
            Self::Growing(_, limit) => *limit,
        }
    }

    fn prefix(&mut self, len: usize) -> Result<&mut [u8], Error> {
        match self {
            Self::Fixed(dst) => Ok(&mut dst[..len]),
            Self::Growing(dst, _) => {
                if len > dst.len() {
                    dst.try_reserve(len - dst.len())
                        .map_err(|_| Error::OutOfMemory)?;
                    dst.resize(len, 0);
                }
                Ok(&mut dst[..len])
            }
        }
    }
}

fn decode_frames(src: &[u8], dst: &mut Output<'_>, options: Options) -> Result<usize, Error> {
    if src.len() < HEADER_LEN {
        return Err(Error::Corrupt);
    }
    let mut input = src;
    let mut written = 0;
    while !input.is_empty() {
        written = decode_frame(&mut input, dst, written, options)?;
    }
    Ok(written)
}

/// Sum decoded block sizes across all frames, up to `limit`.
///
/// This checks the framing needed to size an output buffer, including
/// bounds on every block body. Decode separately to validate the payload
/// and verify its checksums. The header's content-size hint is ignored
/// because it can be zero in streaming frames.
pub fn decompressed_size(mut input: &[u8], limit: usize) -> Result<usize, Error> {
    if input.is_empty() {
        return Err(Error::Corrupt);
    }
    let mut total = 0;
    while !input.is_empty() {
        let (flags, _) = parse_header(take(&mut input, HEADER_LEN)?)?;
        loop {
            let (packed, size) = block_header(take(&mut input, 4)?, limit - total)?;
            let len = body_len(packed, size, input).ok_or(Error::Corrupt)?;
            take(&mut input, len)?;
            total += size;
            if packed & 4 != 0 {
                break;
            }
        }
        if flags & 1 != 0 {
            take(&mut input, FOOTER_LEN)?;
        }
    }
    Ok(total)
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (head, rest) = input.split_at_checked(len).ok_or(Error::Corrupt)?;
    *input = rest;
    Ok(head)
}

/// Largest valid match distance for a window, or `None` outside 10..=24.
fn max_offset(window_log: u8) -> Option<usize> {
    match window_log {
        10..=16 => Some((1usize << window_log).min(0xFFFF)),
        17..=24 => Some((1usize << window_log).min(0xFF_FFFF)),
        _ => None,
    }
}

/// Validate a frame header and return its flags and window.
fn parse_header(header: &[u8]) -> Result<(u8, Window), Error> {
    if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != MAGIC {
        return Err(Error::BadMagic);
    }
    let flags = header[5];
    if header[4] != 1 || flags & 0x0C == 0x0C {
        return Err(Error::Corrupt);
    }
    let window = Window {
        max_offset: max_offset(header[7]).ok_or(Error::Corrupt)?,
        offset_bytes: if header[7] > 16 { 3 } else { 2 },
    };
    Ok((flags, window))
}

/// First-frame metadata validated by the same header parser as decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub version: u8,
    pub has_checksum: u8,
    pub mode_hint: u8,
    pub window_log: u8,
    /// Zero when the encoder did not know the size in advance.
    pub content_size: u64,
}

/// Read the frame header without decoding any block or verifying a checksum.
pub fn frame_info(src: &[u8]) -> Result<FrameInfo, Error> {
    let header = src.first_chunk::<HEADER_LEN>().ok_or(Error::Corrupt)?;
    let (flags, _) = parse_header(header)?;
    let [_, _, _, _, version, _, mode_hint, window_log, a, b, c, d, e, f, g, h] = *header;
    Ok(FrameInfo {
        version,
        has_checksum: flags & 1,
        mode_hint,
        window_log,
        content_size: u64::from_le_bytes([a, b, c, d, e, f, g, h]),
    })
}

/// Read a block header and check its decoded size against `room`.
/// Returns the packed header and the decoded size.
fn block_header(header: &[u8], room: usize) -> Result<(u32, usize), Error> {
    let packed = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let size = ((packed >> 3) & 0x1F_FFFF) as usize;
    if size > MAX_BLOCK_SIZE || size > room {
        return Err(Error::Overflow);
    }
    Ok((packed, size))
}

/// Length of the block body that follows its 4-byte header, or `None` when
/// `rest` is too short to hold the compressed size field.
fn body_len(packed: u32, size: usize, rest: &[u8]) -> Option<usize> {
    match packed & 3 {
        0 => Some(size),
        2 => Some(1),
        _ => rest
            .get(..3)
            .map(|b| 3 + (usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16)),
    }
}

/// Decode one block body into `dst[written..written + size]`. Matches may
/// reach back to `frame_start`.
fn decode_block(
    packed: u32,
    size: usize,
    body: &[u8],
    dst: &mut [u8],
    frame_start: usize,
    written: usize,
    window: Window,
) -> Result<(), Error> {
    let block_end = written + size;
    let frame = &mut dst[frame_start..block_end];
    let start = written - frame_start;
    let end = match packed & 3 {
        0 => {
            frame[start..].copy_from_slice(body);
            return Ok(());
        }
        2 => {
            frame[start..].fill(body[0]);
            return Ok(());
        }
        1 => decode_tokens(&body[3..], None, frame, start, window)?,
        _ => {
            let (&tag, payload) = body[3..].split_first().ok_or(Error::Corrupt)?;
            match tag {
                b'S' | b'T' => {
                    entropy::decode_sequences(payload, frame, start, tag == b'T', window.max_offset)
                        .map_err(|_| Error::Corrupt)?
                }
                b'H' | b'A' | b'I' | b'C' => {
                    legacy::decode_block(tag, payload, frame, start, window)?
                }
                _ => return Err(Error::Corrupt),
            }
        }
    };
    if end != frame.len() {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Check a footer's magic and, when `expected` is given, its checksum.
fn check_footer(footer: &[u8], expected: Option<u64>) -> Result<(), Error> {
    let checksum = u64::from_le_bytes(footer[..8].try_into().unwrap_or([0; 8]));
    if u32::from_le_bytes([footer[8], footer[9], footer[10], footer[11]]) != FOOTER_MAGIC {
        return Err(Error::Corrupt);
    }
    if expected.is_some_and(|sum| sum != checksum) {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// The checksum covers the transformed bytes; invert BCJ once per frame.
fn finish(frame: &mut [u8], flags: u8) {
    if flags & 4 != 0 {
        bcj::x86(frame, 0, false);
    }
    if flags & 8 != 0 {
        bcj::arm64(frame, 0, false);
    }
}

fn decode_frame(
    input: &mut &[u8],
    dst: &mut Output<'_>,
    frame_start: usize,
    options: Options,
) -> Result<usize, Error> {
    let (flags, window) = parse_header(take(input, HEADER_LEN)?)?;
    let mut written = frame_start;
    loop {
        let (packed, size) = block_header(take(input, 4)?, dst.limit() - written)?;
        let body = take(input, body_len(packed, size, input).ok_or(Error::Corrupt)?)?;
        let output = dst.prefix(written + size)?;
        decode_block(packed, size, body, output, frame_start, written, window)?;
        written += size;
        if packed & 4 != 0 {
            break;
        }
    }

    let frame = &mut dst.prefix(written)?[frame_start..];
    if flags & 1 != 0 {
        let expected = (!options.skip_checksum).then(|| xxh64::hash(frame, 0));
        check_footer(take(input, FOOTER_LEN)?, expected)?;
    }
    finish(frame, flags);
    Ok(written)
}

#[derive(Clone, Copy)]
struct Window {
    max_offset: usize,
    offset_bytes: usize,
}

/// Read an lz4-style byte-sum extension; the terminating byte below 255 is
/// mandatory. Sums stay small because payloads are bounded by 24-bit sizes.
fn extension(input: &mut &[u8]) -> Result<usize, Error> {
    let mut sum = 0usize;
    loop {
        let (&b, rest) = input.split_first().ok_or(Error::Corrupt)?;
        *input = rest;
        sum += usize::from(b);
        if b < 255 {
            return Ok(sum);
        }
    }
}

/// Copy `len` bytes from `distance` back, allowing overlap (`distance < len`).
#[inline(always)]
pub(crate) fn copy_match(out: &mut [u8], pos: usize, distance: usize, len: usize) {
    let src = pos - distance;
    // Wild copies may write up to WILD - 1 bytes past the match. Those bytes
    // lie inside the block and are rewritten by the next literal run or
    // match, because output is produced strictly in order.
    let room = out.len() - pos;
    if distance >= 2 * WILD && room >= len + 2 * WILD {
        let mut done = 0;
        while done < len {
            let (head, tail) = out.split_at_mut(pos + done);
            tail[..2 * WILD].copy_from_slice(&head[src + done..src + done + 2 * WILD]);
            done += 2 * WILD;
        }
    } else if distance >= WILD && room >= len + WILD {
        // Each 16-byte step reads only bytes that are already final, and
        // its source ends at or before its destination.
        let mut done = 0;
        while done < len {
            let (head, tail) = out.split_at_mut(pos + done);
            tail[..WILD].copy_from_slice(&head[src + done..src + done + WILD]);
            done += WILD;
        }
    } else if distance >= 8 && room >= len + 8 {
        let mut done = 0;
        while done < len {
            let chunk: [u8; 8] = out[src + done..src + done + 8].try_into().expect("8 bytes");
            out[pos + done..pos + done + 8].copy_from_slice(&chunk);
            done += 8;
        }
    } else if distance >= len {
        out.copy_within(src..src + len, pos);
    } else if distance == 1 {
        let b = out[src];
        out[pos..pos + len].fill(b);
    } else {
        // Overlapping: each byte may depend on one written in this call.
        for i in 0..len {
            out[pos + i] = out[src + i];
        }
    }
}

/// Bytes a wild copy may move at once.
pub(crate) const WILD: usize = 16;

/// Copy a literal run, as one 16-byte move when it is short and both
/// buffers have room; the extra bytes are rewritten later, as in
/// [`copy_match`].
#[inline(always)]
fn copy_literals(out: &mut [u8], pos: usize, src: &[u8], len: usize) {
    if len <= WILD && src.len() >= WILD && out.len() - pos >= WILD {
        out[pos..pos + WILD].copy_from_slice(&src[..WILD]);
    } else {
        out[pos..pos + len].copy_from_slice(&src[..len]);
    }
}

/// Decode a token stream that must occupy all of `tokens`. Literal bytes
/// follow their tokens inline, or come in order from `stripped` for legacy
/// ENTROPY blocks, which need not use all of them. `frame` spans from the
/// frame start to the block end, and `pos` is the block start inside it.
/// Returns the end position.
fn decode_tokens(
    mut tokens: &[u8],
    mut stripped: Option<&[u8]>,
    frame: &mut [u8],
    mut pos: usize,
    window: Window,
) -> Result<usize, Error> {
    while let Some((&token, rest)) = tokens.split_first() {
        tokens = rest;
        let mut literals = usize::from(token >> 4);
        if literals == 15 {
            literals += extension(&mut tokens)?;
        }
        let source = stripped.unwrap_or(tokens);
        if literals > source.len() {
            return Err(Error::Corrupt);
        }
        if literals > frame.len() - pos {
            return Err(Error::Overflow);
        }
        copy_literals(frame, pos, source, literals);
        match &mut stripped {
            Some(rest) => *rest = &rest[literals..],
            None => tokens = &tokens[literals..],
        }
        pos += literals;
        if tokens.is_empty() {
            // The final literal run may omit its match.
            break;
        }

        let raw = take(&mut tokens, window.offset_bytes)?;
        let distance = match *raw {
            [a, b] => usize::from(u16::from_le_bytes([a, b])),
            [a, b, c] => usize::from(a) | usize::from(b) << 8 | usize::from(c) << 16,
            _ => unreachable!("offsets are 2 or 3 bytes"),
        };
        let mut length = usize::from(token & 15) + MIN_MATCH;
        if token & 15 == 15 {
            length += extension(&mut tokens)?;
        }
        if distance == 0 || distance > window.max_offset || distance > pos {
            return Err(Error::Corrupt);
        }
        if length > frame.len() - pos {
            return Err(Error::Overflow);
        }
        copy_match(frame, pos, distance, length);
        pos += length;
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: [u8; 16] = [0x00, 0x01, 0x56, 0x56, 1, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0];

    fn frame(flags: u8, blocks: &[(u32, bool, &[u8], usize)]) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..16].copy_from_slice(&HEADER);
        out[5] = flags;
        let mut n = 16;
        for &(kind, last, body, size) in blocks {
            let packed = kind | u32::from(last) << 2 | (size as u32) << 3;
            out[n..n + 4].copy_from_slice(&packed.to_le_bytes());
            n += 4;
            if kind == 1 {
                out[n..n + 3].copy_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
                n += 3;
            }
            out[n..n + body.len()].copy_from_slice(body);
            n += body.len();
        }
        out
    }

    fn len_of(blocks: &[(u32, bool, &[u8], usize)]) -> usize {
        16 + blocks
            .iter()
            .map(|b| 4 + b.2.len() + if b.0 == 1 { 3 } else { 0 })
            .sum::<usize>()
    }

    #[test]
    fn growing_output_matches_fixed_buffers_on_corrupt_and_short_frames() {
        let blocks: &[(u32, bool, &[u8], usize)] =
            &[(0, false, b"wxyz", 4), (1, true, &[0x00, 4, 0], 4)];
        let src = frame(0, blocks);
        let len = len_of(blocks);
        for capacity in [0, 3, 4, 7, 8, 9] {
            for cut in 0..=len {
                for flip in 0..=len {
                    let mut candidate = src[..cut].to_vec();
                    if let Some(byte) = candidate.get_mut(flip) {
                        *byte ^= 0xFF;
                    }
                    let mut fixed = alloc::vec![0; capacity];
                    let mut growing = alloc::vec![0xA5; 100];
                    let expected = decompress(&candidate, &mut fixed);
                    let actual =
                        decompress_grow(&candidate, &mut growing, capacity, Options::default());
                    assert_eq!(
                        actual, expected,
                        "capacity={capacity} cut={cut} flip={flip}"
                    );
                    if let Ok(n) = actual {
                        assert_eq!(&growing[..], &fixed[..n]);
                    }
                }
            }
        }
    }

    #[test]
    fn growing_output_keeps_history_within_each_frame() {
        let blocks: &[(u32, bool, &[u8], usize)] =
            &[(0, false, b"wxyz", 4), (1, true, &[0x00, 4, 0], 4)];
        let first = frame(0, blocks);
        let mut src = first[..len_of(blocks)].to_vec();
        src.extend_from_slice(&first[..len_of(blocks)]);
        let mut out = alloc::vec![0xA5; 100];
        assert_eq!(
            decompress_grow(&src, &mut out, 16, Options::default()),
            Ok(16)
        );
        assert_eq!(&out, b"wxyzwxyzwxyzwxyz");

        // The second frame starts with a match and cannot use the first
        // frame's output as dictionary history.
        let bad = frame(0, &[(1, true, &[0x00, 4, 0], 4)]);
        src.truncate(len_of(blocks));
        src.extend_from_slice(&bad[..23]);
        assert_eq!(
            decompress_grow(&src, &mut out, 16, Options::default()),
            Err(Error::Corrupt),
        );
    }

    #[test]
    fn decodes_raw_rle_and_overlapping_matches() {
        // "ab" + match(distance 2, length 6) = "abababab", then RLE "zzz".
        let tokens: &[u8] = &[0x22, b'a', b'b', 2, 0];
        let blocks: &[(u32, bool, &[u8], usize)] = &[
            (1, false, tokens, 8),
            (2, false, b"z", 3),
            (0, true, b"!", 1),
        ];
        let src = frame(0, blocks);
        let mut out = [0u8; 16];
        assert_eq!(decompress(&src[..len_of(blocks)], &mut out), Ok(12));
        assert_eq!(&out[..12], b"ababababzzz!");
    }

    #[test]
    fn matches_reach_earlier_blocks_of_the_same_frame() {
        let blocks: &[(u32, bool, &[u8], usize)] =
            &[(0, false, b"wxyz", 4), (1, true, &[0x00, 4, 0], 4)];
        let src = frame(0, blocks);
        let mut out = [0u8; 8];
        assert_eq!(decompress(&src[..len_of(blocks)], &mut out), Ok(8));
        assert_eq!(&out, b"wxyzwxyz");
    }

    #[test]
    fn rejects_bad_headers_offsets_and_sizes() {
        let mut out = [0u8; 16];
        let good: &[(u32, bool, &[u8], usize)] = &[(0, true, b"ok", 2)];
        let src = frame(0, good);
        let n = len_of(good);
        let mut bad = src;
        bad[0] = 1;
        assert_eq!(decompress(&bad[..n], &mut out), Err(Error::BadMagic));
        bad = src;
        bad[4] = 2;
        assert_eq!(decompress(&bad[..n], &mut out), Err(Error::Corrupt));
        bad = src;
        bad[5] = 0x0C;
        assert_eq!(decompress(&bad[..n], &mut out), Err(Error::Corrupt));
        bad = src;
        bad[7] = 9;
        assert_eq!(decompress(&bad[..n], &mut out), Err(Error::Corrupt));
        assert_eq!(decompress(&src[..n - 1], &mut out), Err(Error::Corrupt));
        assert_eq!(decompress(&src[..n], &mut out[..1]), Err(Error::Overflow));
        // A match before the frame start, a zero distance, and a match that
        // overruns its block.
        let cases: [(&[u8], Error); 3] = [
            (&[0x10, b'q', 2, 0], Error::Corrupt),
            (&[0x10, b'q', 0, 0], Error::Corrupt),
            (&[0x10, b'q', 1, 0], Error::Overflow),
        ];
        for (tokens, expect) in cases {
            let blocks: &[(u32, bool, &[u8], usize)] = &[(1, true, tokens, 3)];
            let src = frame(0, blocks);
            assert_eq!(decompress(&src[..len_of(blocks)], &mut out), Err(expect));
        }
        // An unterminated extension.
        let blocks: &[(u32, bool, &[u8], usize)] = &[(1, true, &[0xF0, 0xFF], 300)];
        let src = frame(0, blocks);
        let mut big = [0u8; 512];
        assert_eq!(
            decompress(&src[..len_of(blocks)], &mut big),
            Err(Error::Corrupt)
        );
    }

    #[test]
    fn verifies_the_footer_checksum() {
        let mut src = [0u8; 64];
        src[..16].copy_from_slice(&HEADER);
        src[5] = 1;
        src[16..20].copy_from_slice(&(2u32 | 4 | 3 << 3).to_le_bytes());
        src[20] = b'k';
        src[21..29].copy_from_slice(&xxh64::hash(b"kkk", 0).to_le_bytes());
        src[29..33].copy_from_slice(&FOOTER_MAGIC.to_le_bytes());
        let mut out = [0u8; 4];
        assert_eq!(decompress(&src[..33], &mut out), Ok(3));
        src[21] ^= 1;
        assert_eq!(decompress(&src[..33], &mut out), Err(Error::Corrupt));
        let skip = Options {
            skip_checksum: true,
        };
        assert_eq!(decompress_with(&src[..33], &mut out, skip), Ok(3));
        src[29] ^= 1;
        assert_eq!(
            decompress_with(&src[..33], &mut out, skip),
            Err(Error::Corrupt)
        );
    }
}
