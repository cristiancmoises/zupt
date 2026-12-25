// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Streaming compression of one frame per context, following
//! `vv_cstream_*` in `src/vv_encoder.c`. Each call compresses one chunk of
//! at most 1 MiB into one block; the first call also writes the frame
//! header and the last one the footer. Match history, rep offsets and the
//! checksum carry across chunks. Streams use the configured window (16 when
//! unset) without the one-shot encoder's adaptive decisions, and record a
//! content size of 0.

use alloc::vec::Vec;

use crate::{
    emit_block, entropy, lz, zeroed, Block, Error, Filter, Mode, Options, Plan, Scratch,
    FOOTER_LEN, HEADER_LEN,
};
use vaptvupt_decoder::{FOOTER_MAGIC, MAGIC, MAX_BLOCK_SIZE};
use vaptvupt_xxh64::Xxh64;

/// A compression stream for one frame at a time.
///
/// ```
/// use vaptvupt_encoder::{compress_bound, Mode, Options, StreamEncoder};
/// let options = Options { mode: Mode::Fast, ..Options::default() };
/// let mut enc = StreamEncoder::new(&options).unwrap();
/// let mut frame = vec![0u8; compress_bound(8).unwrap()];
/// let mut n = enc.compress_chunk(b"abcd", &mut frame, false).unwrap();
/// n += enc.compress_chunk(b"abcd", &mut frame[n..], true).unwrap();
/// let mut out = [0u8; 8];
/// assert_eq!(vaptvupt_decoder::decompress(&frame[..n], &mut out), Ok(8));
/// assert_eq!(&out, b"abcdabcd");
/// ```
pub struct StreamEncoder {
    options: Options,
    window_log: u8,
    matcher: lz::Matcher,
    scratch: Scratch,
    /// Recent input: at least one window of history plus the new chunk.
    history: Vec<u8>,
    capacity: usize,
    checksum: Xxh64,
    header_written: bool,
}

fn validate(options: &Options) -> Result<u8, Error> {
    // Whole-frame BCJ filters need the complete input.
    if options.filter != Filter::None {
        return Err(Error::Param);
    }
    match options.window_log {
        0 => Ok(16),
        w @ 10..=24 => Ok(w),
        _ => Err(Error::Param),
    }
}

fn format_v2(options: &Options) -> bool {
    options.format_v2 && options.mode != Mode::Fast
}

/// Matcher settings of `vv_cstream_create` and `vv_cstream_reset`.
fn config(options: &Options, window_log: u8) -> lz::Config {
    let fast = options.mode == Mode::Fast;
    let v2 = format_v2(options);
    lz::Config {
        window_log,
        depth: match (options.depth, options.mode) {
            (0, Mode::Fast) => 4,
            (0, Mode::Balanced) => 24,
            (0, Mode::Extreme) => 256,
            (d, _) => d.min(4096),
        },
        accel: match options.accel {
            0 if fast => 2,
            0 => 1,
            a => a.min(64),
        },
        no_rep: options.no_rep,
        single_probe: fast,
        hash4: false,
        hash3: v2,
        v2_cap: v2,
        page: false,
    }
}

impl StreamEncoder {
    /// `vv_cstream_create`. BCJ filters are rejected with
    /// [`Error::Param`], as is a window outside 10..=24.
    pub fn new(options: &Options) -> Result<Self, Error> {
        let window_log = validate(options)?;
        let matcher = lz::Matcher::new(config(options, window_log), usize::MAX)?;
        let token_cap = MAX_BLOCK_SIZE + MAX_BLOCK_SIZE / 255 + 1024;
        let ent_cap = 2 * entropy::bound(MAX_BLOCK_SIZE);
        let capacity = 2 * (1usize << window_log) + MAX_BLOCK_SIZE;
        let mut history = Vec::new();
        history
            .try_reserve_exact(capacity)
            .map_err(|_| Error::OutOfMemory)?;
        Ok(Self {
            options: *options,
            window_log,
            matcher,
            scratch: Scratch {
                tokens: zeroed(token_cap, 0u8)?,
                seq: zeroed(ent_cap, 0u8)?,
                lit: zeroed(ent_cap / 2, 0u8)?,
            },
            history,
            capacity,
            checksum: Xxh64::new(0),
            header_written: false,
        })
    }

    /// `vv_cstream_reset`: start a new frame, optionally with new options.
    /// The window cannot change. On error the stream keeps its options.
    pub fn reset(&mut self, options: Option<&Options>) -> Result<(), Error> {
        let next = options.copied().unwrap_or(self.options);
        if options.is_some() && validate(&next)? != self.window_log {
            return Err(Error::Param);
        }
        self.matcher.reconfigure(config(&next, self.window_log))?;
        self.options = next;
        self.matcher.reset();
        self.history.clear();
        self.checksum = Xxh64::new(0);
        self.header_written = false;
        Ok(())
    }

    /// `vv_cstream_compress_chunk`: append `chunk` (at most 1 MiB) and
    /// write its block into `dst`, preceded by the frame header on the
    /// first call and followed by the footer when `last` is set. Returns
    /// the bytes written. An empty last chunk writes an empty final block.
    pub fn compress_chunk(
        &mut self,
        chunk: &[u8],
        dst: &mut [u8],
        last: bool,
    ) -> Result<usize, Error> {
        if chunk.len() > MAX_BLOCK_SIZE {
            return Err(Error::Param);
        }
        let mut op = 0;
        if !self.header_written {
            if dst.len() < HEADER_LEN {
                return Err(Error::Overflow);
            }
            let flags = u8::from(self.options.checksum);
            dst[..4].copy_from_slice(&MAGIC.to_le_bytes());
            dst[4..8].copy_from_slice(&[1, flags, self.options.mode as u8, self.window_log]);
            dst[8..16].fill(0);
            op = HEADER_LEN;
            self.header_written = true;
        }

        if !chunk.is_empty() {
            if self.history.len() + chunk.len() > self.capacity {
                // Drop whole windows of history; see the C fix in
                // vv_cstream_compress_chunk.
                let window = 1usize << self.window_log;
                let drop = (self.history.len() - window) / window * window;
                self.history.drain(..drop);
                self.matcher.rebase(drop);
            }
            self.history.extend_from_slice(chunk);
            if self.options.checksum {
                self.checksum.update(chunk);
            }
        }

        if chunk.is_empty() && last {
            if dst.len() - op < 4 {
                return Err(Error::Overflow);
            }
            dst[op..op + 4].copy_from_slice(&4u32.to_le_bytes());
            op += 4;
        } else if !chunk.is_empty() {
            let v2 = format_v2(&self.options);
            let plan = Plan {
                window_log: self.window_log,
                parse: match self.options.mode {
                    Mode::Fast => lz::Parse::Greedy,
                    Mode::Balanced => lz::Parse::Lazy(18),
                    Mode::Extreme => lz::Parse::Lazy(14),
                },
                optimal: self.options.mode == Mode::Extreme && !v2,
                min_match: if v2 { 3 } else { 4 },
                v2,
                hash4: false,
            };
            let block = Block {
                start: self.history.len() - chunk.len(),
                len: chunk.len(),
                last,
            };
            let n = emit_block(
                &self.history,
                block,
                &plan,
                &self.options,
                &mut self.matcher,
                &mut self.scratch,
                &mut dst[op..],
            )?
            .ok_or(Error::Overflow)?;
            op += n;
        }

        if last && self.options.checksum {
            if dst.len() - op < FOOTER_LEN {
                return Err(Error::Overflow);
            }
            dst[op..op + 8].copy_from_slice(&self.checksum.digest().to_le_bytes());
            dst[op + 8..op + 12].copy_from_slice(&FOOTER_MAGIC.to_le_bytes());
            op += FOOTER_LEN;
        }
        Ok(op)
    }
}

impl Drop for StreamEncoder {
    fn drop(&mut self) {
        // Clear input-derived buffers before they are freed.
        crate::scrub(&mut self.history);
        crate::scrub(&mut self.scratch.tokens);
        crate::scrub(&mut self.scratch.seq);
        crate::scrub(&mut self.scratch.lit);
    }
}
