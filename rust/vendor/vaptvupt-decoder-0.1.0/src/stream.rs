// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Incremental decoding of one frame, following `vv_dstream_*` in
//! `src/vv_decoder.c`.
//!
//! Input may arrive in chunks of any size; incomplete headers and blocks are
//! buffered. Output goes straight into the caller's buffer, which must be the
//! same buffer on every call for one frame and large enough for the whole
//! frame, because matches reach back into earlier blocks.

use alloc::vec::Vec;

use crate::{
    block_header, body_len, check_footer, decode_block, finish, parse_header, xxh64, Error, Output,
    Window, FOOTER_LEN, HEADER_LEN,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Header,
    Block,
    Footer,
    Done,
    Failed,
}

/// Result of one [`StreamDecoder::decompress_chunk`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Input bytes taken from this call's `src`.
    pub consumed: usize,
    /// Total bytes of the frame written to `dst` so far, not this call's share.
    pub written: usize,
    /// The frame ended and was verified; later calls take no input.
    pub finished: bool,
}

/// A streaming failure and the input accepted before it occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamError {
    pub error: Error,
    pub consumed: usize,
}

/// Streaming decoder for a single frame.
///
/// ```
/// use vaptvupt_decoder::StreamDecoder;
/// // One frame without checksum: a final RLE block of four 'a' bytes.
/// let mut frame = vec![0x00, 0x01, 0x56, 0x56, 1, 0, 0, 16, 4, 0, 0, 0, 0, 0, 0, 0];
/// frame.extend_from_slice(&(2u32 | 4 | (4 << 3)).to_le_bytes());
/// frame.push(b'a');
/// let mut out = [0u8; 8];
/// let mut decoder = StreamDecoder::new();
/// let mut last = None;
/// for byte in frame.chunks(1) {
///     last = Some(decoder.decompress_chunk(byte, &mut out).unwrap());
/// }
/// let progress = last.unwrap();
/// assert!(progress.finished);
/// assert_eq!(&out[..progress.written], b"aaaa");
/// ```
pub struct StreamDecoder {
    stage: Stage,
    flags: u8,
    window: Window,
    pending: Vec<u8>,
    written: usize,
    dst_addr: Option<usize>,
    checksum: xxh64::Xxh64,
}

impl Default for StreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self {
            stage: Stage::Header,
            flags: 0,
            window: Window {
                max_offset: 0,
                offset_bytes: 2,
            },
            pending: Vec::new(),
            written: 0,
            dst_addr: None,
            checksum: xxh64::Xxh64::new(0),
        }
    }

    /// Prepare for another independent frame, keeping the input buffer's
    /// allocation (`vv_dstream_reset`).
    pub fn reset(&mut self) {
        let mut pending = core::mem::take(&mut self.pending);
        pending.clear();
        *self = Self {
            pending,
            ..Self::new()
        };
    }

    /// Buffer `src` and decode every block it completes into `dst`.
    ///
    /// `dst` must be the same buffer on every call for this frame. Errors
    /// other than [`Error::Param`] and an entry-time [`Error::Overflow`] are
    /// permanent: later calls return [`Error::Corrupt`] until
    /// [`reset`](Self::reset). Once the frame has finished, further input is
    /// ignored and not consumed.
    pub fn decompress_chunk(&mut self, src: &[u8], dst: &mut [u8]) -> Result<Progress, Error> {
        let identity = dst.as_ptr() as usize;
        self.decode_into(src, &mut Output::Fixed(dst), identity)
            .map_err(|failure| failure.error)
    }

    /// Decode into initialized storage that grows as complete blocks arrive.
    ///
    /// `limit` is the destination's current output capacity. Preserve the
    /// vector's contents between calls and use the same `identity` token
    /// for a frame. An FFI adapter can use the external destination address
    /// as that token while keeping the vector in Rust-owned memory.
    ///
    /// Errors include the input accepted before the failure, as required by
    /// the C streaming API. The vector may contain partial output on error.
    pub fn decompress_chunk_grow(
        &mut self,
        src: &[u8],
        dst: &mut Vec<u8>,
        limit: usize,
        identity: usize,
    ) -> Result<Progress, StreamError> {
        self.decode_into(src, &mut Output::Growing(dst, limit), identity)
    }

    fn decode_into(
        &mut self,
        src: &[u8],
        dst: &mut Output<'_>,
        identity: usize,
    ) -> Result<Progress, StreamError> {
        let failure = |error| StreamError { error, consumed: 0 };
        match self.stage {
            Stage::Failed => return Err(failure(Error::Corrupt)),
            Stage::Done => return Ok(self.progress(0)),
            _ => {}
        }
        if self.dst_addr.is_some_and(|a| a != identity) {
            return Err(failure(Error::Param));
        }
        if self.written > dst.limit() {
            return Err(failure(Error::Overflow));
        }
        if self.pending.try_reserve(src.len()).is_err() {
            self.stage = Stage::Failed;
            return Err(failure(Error::OutOfMemory));
        }
        self.pending.extend_from_slice(src);
        self.dst_addr = Some(identity);

        let mut used = 0;
        let result = self.run(dst, &mut used);
        self.pending.drain(..used);
        match result {
            Ok(()) => Ok(self.progress(src.len())),
            Err(error) => {
                self.stage = Stage::Failed;
                Err(StreamError {
                    error,
                    consumed: src.len(),
                })
            }
        }
    }

    fn progress(&self, consumed: usize) -> Progress {
        Progress {
            consumed,
            written: self.written,
            finished: self.stage == Stage::Done,
        }
    }

    /// Decode as far as the buffered input allows, advancing `used` past
    /// every complete header, block and footer.
    fn run(&mut self, dst: &mut Output<'_>, used: &mut usize) -> Result<(), Error> {
        loop {
            let input = &self.pending[*used..];
            match self.stage {
                Stage::Header => {
                    let Some(header) = input.get(..HEADER_LEN) else {
                        return Ok(());
                    };
                    (self.flags, self.window) = parse_header(header)?;
                    *used += HEADER_LEN;
                    self.stage = Stage::Block;
                }
                Stage::Block => {
                    let Some(head) = input.get(..4) else {
                        return Ok(());
                    };
                    let (packed, size) = block_header(head, dst.limit() - self.written)?;
                    let Some(len) = body_len(packed, size, &input[4..]) else {
                        return Ok(());
                    };
                    let Some(body) = input[4..].get(..len) else {
                        return Ok(());
                    };
                    let output = dst.prefix(self.written + size)?;
                    decode_block(packed, size, body, output, 0, self.written, self.window)?;
                    let block = &output[self.written..];
                    if self.flags & 1 != 0 {
                        self.checksum.update(block);
                    }
                    self.written += size;
                    *used += 4 + len;
                    if packed & 4 != 0 {
                        if self.flags & 1 != 0 {
                            self.stage = Stage::Footer;
                        } else {
                            self.complete(dst)?;
                        }
                    }
                }
                Stage::Footer => {
                    let Some(footer) = input.get(..FOOTER_LEN) else {
                        return Ok(());
                    };
                    check_footer(footer, Some(self.checksum.digest()))?;
                    *used += FOOTER_LEN;
                    self.complete(dst)?;
                }
                Stage::Done | Stage::Failed => return Ok(()),
            }
        }
    }

    fn complete(&mut self, dst: &mut Output<'_>) -> Result<(), Error> {
        finish(dst.prefix(self.written)?, self.flags);
        self.stage = Stage::Done;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decompress, FOOTER_MAGIC};
    use alloc::vec;

    /// Header, a RAW block "wxyz", a final COMPRESSED block that repeats it,
    /// and a checksum footer.
    fn sample() -> Vec<u8> {
        let mut f = vec![0x00, 0x01, 0x56, 0x56, 1, 1, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0];
        f.extend_from_slice(&(4u32 << 3).to_le_bytes());
        f.extend_from_slice(b"wxyz");
        f.extend_from_slice(&(1u32 | 4 | 4 << 3).to_le_bytes());
        f.extend_from_slice(&[3, 0, 0, 0x00, 4, 0]);
        f.extend_from_slice(&xxh64::hash(b"wxyzwxyz", 0).to_le_bytes());
        f.extend_from_slice(&FOOTER_MAGIC.to_le_bytes());
        f
    }

    #[test]
    fn any_chunking_matches_one_shot_decoding() {
        let frame = sample();
        let mut expect = [0u8; 16];
        assert_eq!(decompress(&frame, &mut expect), Ok(8));
        for step in 1..=frame.len() {
            let mut out = [0u8; 16];
            let mut d = StreamDecoder::new();
            let mut last = None;
            for chunk in frame.chunks(step) {
                let p = d.decompress_chunk(chunk, &mut out).unwrap();
                assert_eq!(p.consumed, chunk.len());
                last = Some(p);
            }
            let p = last.unwrap();
            assert!(p.finished && p.written == 8, "step {step}");
            assert_eq!(out, expect);
            // Trailing input after the frame is ignored.
            assert_eq!(
                d.decompress_chunk(b"junk", &mut out),
                Ok(Progress {
                    consumed: 0,
                    written: 8,
                    finished: true
                })
            );
        }
    }

    #[test]
    fn errors_are_permanent_until_reset() {
        let mut frame = sample();
        let n = frame.len();
        frame[n - 12] ^= 1;
        let mut out = [0u8; 16];
        let mut d = StreamDecoder::new();
        assert_eq!(d.decompress_chunk(&frame, &mut out), Err(Error::Corrupt));
        assert_eq!(d.decompress_chunk(&[], &mut out), Err(Error::Corrupt));
        d.reset();
        let p = d.decompress_chunk(&sample(), &mut out).unwrap();
        assert!(p.finished && p.written == 8);

        let mut d = StreamDecoder::new();
        let mut bad = sample();
        bad[2] = 0;
        assert_eq!(d.decompress_chunk(&bad, &mut out), Err(Error::BadMagic));
        assert_eq!(d.decompress_chunk(&[], &mut out), Err(Error::Corrupt));
    }

    #[test]
    fn requires_a_stable_large_enough_buffer() {
        let frame = sample();
        let mut d = StreamDecoder::new();
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        let p = d.decompress_chunk(&frame[..20], &mut a).unwrap();
        assert_eq!((p.written, p.finished), (0, false));
        assert_eq!(d.decompress_chunk(&frame[20..], &mut b), Err(Error::Param));
        // A wrong buffer is not a permanent error.
        let p = d.decompress_chunk(&frame[20..], &mut a).unwrap();
        assert!(p.finished && p.written == 8);

        let mut d = StreamDecoder::new();
        let mut small = [0u8; 7];
        assert_eq!(d.decompress_chunk(&frame, &mut small), Err(Error::Overflow));
    }
}
