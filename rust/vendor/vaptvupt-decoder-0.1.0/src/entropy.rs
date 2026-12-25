// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! ENTROPY block decoding for the SEQ ('S') and SEQ_V2 ('T') tags, following
//! `vva_decode_sequences_impl` in `src/vv_ans.c` and the literal decoders in
//! `src/vv_ans.c` and `src/vv_huffman.c`.
//!
//! Every failure maps to [`Corrupt`], as the C frame decoder reports for
//! these tags. Literals are decoded into the tail of the block's own output
//! region instead of a separate buffer. On valid input the sequence output
//! never overtakes unread literals, because the block size equals literals
//! plus match bytes. If corrupt input makes it overtake them, the block
//! cannot fill its declared size exactly and is rejected, as in C.

/// Any decoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt;

pub(crate) type Result<T> = core::result::Result<T, Corrupt>;

const TABLE_LOG: u32 = 12;
pub(crate) const TABLE_SIZE: usize = 1 << TABLE_LOG;
pub(crate) const SYMBOLS: usize = 256;
const SEQ_CODES: usize = 36;
const OFFSET_CODES: usize = 27;

const ML_BASE: [u32; SEQ_CODES] = [
    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 24, 28, 32, 40, 48, 64, 96,
    128, 192, 256, 384, 512, 1024, 2048, 4096, 8192, 16384, 32768,
];
const ML_BASE_V2: [u32; SEQ_CODES] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 23, 27, 31, 39, 47, 63, 95,
    127, 191, 255, 383, 511, 1023, 2047, 4095, 8191, 16383, 32767,
];
const ML_EXTRA: [u8; SEQ_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 7, 9, 10,
    11, 12, 13, 14, 15,
];
const LL_BASE: [u32; SEQ_CODES] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 24, 28, 32, 48, 64, 128, 256,
    512, 1024, 2048, 4096, 8192, 16384, 32768, 49152, 57344, 61440,
];
const LL_EXTRA: [u8; SEQ_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 2, 4, 4, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 14, 13, 12, 12,
];

/// A code table extended to every `u8`, so indexing by a decoded symbol
/// needs no bounds check. Table symbols are validated to lie below
/// [`SEQ_CODES`] when the block header is read, so the padding is unused.
const fn by_symbol(table: [u32; SEQ_CODES]) -> [u32; SYMBOLS] {
    let mut out = [0; SYMBOLS];
    let mut i = 0;
    while i < SEQ_CODES {
        out[i] = table[i];
        i += 1;
    }
    out
}

const fn widen(table: [u8; SEQ_CODES]) -> [u32; SEQ_CODES] {
    let mut out = [0; SEQ_CODES];
    let mut i = 0;
    while i < SEQ_CODES {
        out[i] = table[i] as u32;
        i += 1;
    }
    out
}

static LL_BASE_ALL: [u32; SYMBOLS] = by_symbol(LL_BASE);
static LL_EXTRA_ALL: [u32; SYMBOLS] = by_symbol(widen(LL_EXTRA));
static ML_BASE_ALL: [u32; SYMBOLS] = by_symbol(ML_BASE);
static ML_BASE_V2_ALL: [u32; SYMBOLS] = by_symbol(ML_BASE_V2);
static ML_EXTRA_ALL: [u32; SYMBOLS] = by_symbol(widen(ML_EXTRA));

/// LSB-first bit reader over one stream. Reads past the end return zero
/// bits, matching the C readers' zero-filled accumulators. Like C, it keeps
/// a 64-bit accumulator and refills it a whole byte at a time.
pub(crate) struct Bits<'a> {
    data: &'a [u8],
    /// The next byte to load into `acc`.
    next: usize,
    acc: u64,
    /// Valid bits in `acc`; above them it holds zeros. Reads past the end
    /// only happen once every byte is loaded, and then leave it at zero.
    count: u32,
}

impl<'a> Bits<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Bits {
            data,
            next: 0,
            acc: 0,
            count: 0,
        }
    }

    /// Top the accumulator up to at least 56 bits while input remains.
    #[inline(always)]
    fn refill(&mut self) {
        if let Some(chunk) = self.data.get(self.next..self.next + 8) {
            let word = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
            let bytes = (63 - self.count) >> 3;
            let bits = bytes * 8;
            self.acc |= (word & ((1u64 << bits) - 1)) << self.count;
            self.next += bytes as usize;
            self.count += bits;
        } else {
            while self.count <= 56 && self.next < self.data.len() {
                self.acc |= u64::from(self.data[self.next]) << self.count;
                self.next += 1;
                self.count += 8;
            }
        }
    }

    /// Whether a refill would load a whole 8-byte word, leaving at least
    /// 56 bits in the accumulator.
    #[inline(always)]
    fn can_bulk(&self) -> bool {
        self.next + 8 <= self.data.len()
    }

    /// The next `n` (at most 25) bits without consuming them.
    #[inline(always)]
    fn peek(&mut self, n: u32) -> u32 {
        if self.count < n {
            self.refill();
        }
        (self.acc & ((1u64 << n) - 1)) as u32
    }

    /// Drop `n` (at most 25) bits; past the end they are zeros.
    #[inline(always)]
    fn consume(&mut self, n: u32) {
        self.acc >>= n;
        self.count = self.count.saturating_sub(n);
    }

    #[inline(always)]
    pub(crate) fn read(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.consume(n);
        v
    }

    /// Bits of the stream not yet consumed.
    #[cfg(test)]
    fn available(&self) -> usize {
        (self.data.len() - self.next) * 8 + self.count as usize
    }

    /// Whole bytes holding the bits read so far, at most the stream length.
    /// The C readers report the same count: bytes loaded minus whole bytes
    /// still unread in the accumulator.
    pub(crate) fn consumed(&self) -> usize {
        (self.next * 8 - self.count as usize).div_ceil(8)
    }
}

pub(crate) fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, rest) = input.split_at_checked(len).ok_or(Corrupt)?;
    *input = rest;
    Ok(head)
}

pub(crate) fn le(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rev()
        .fold(0, |acc, &b| acc << 8 | usize::from(b))
}

pub(crate) fn read_le(input: &mut &[u8], len: usize) -> Result<usize> {
    take(input, len).map(le)
}

// ─── tANS tables ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, Default)]
pub(crate) struct Entry {
    pub(crate) symbol: u8,
    pub(crate) nbits: u8,
    pub(crate) baseline: u16,
}

pub(crate) type Norm = [u16; SYMBOLS];
pub(crate) type AnsTable = [Entry; TABLE_SIZE];

/// `read_hdr_v2`: returns the header size, or 0 with all frequencies zero.
pub(crate) fn read_norm(s: &[u8], norm: &mut Norm) -> usize {
    *norm = [0; SYMBOLS];
    let freq = |i: usize| u16::from_le_bytes([s[i], s[i + 1]]);
    match s.first() {
        None => 0,
        Some(1) => match s.get(1) {
            Some(&sym) => {
                norm[usize::from(sym)] = TABLE_SIZE as u16;
                2
            }
            None => 0,
        },
        Some(2) => {
            let Some(&count) = s.get(1) else { return 0 };
            let size = 2 + 3 * usize::from(count);
            if size > s.len() {
                return 0;
            }
            for i in 0..usize::from(count) {
                norm[usize::from(s[2 + 3 * i])] = freq(3 + 3 * i);
            }
            size
        }
        Some(3) => {
            let Some(&max) = s.get(1) else { return 0 };
            let size = 2 + 2 * (usize::from(max) + 1);
            if size > s.len() {
                return 0;
            }
            for (i, f) in norm.iter_mut().enumerate().take(usize::from(max) + 1) {
                *f = freq(2 + 2 * i);
            }
            size
        }
        // Legacy v0.5 layout: the first byte is the largest symbol.
        Some(&max) => {
            let size = 1 + 2 * (usize::from(max) + 1);
            if size > s.len() {
                return 0;
            }
            for (i, f) in norm.iter_mut().enumerate().take(usize::from(max) + 1) {
                *f = freq(1 + 2 * i);
            }
            size
        }
    }
}

pub(crate) fn norm_sum(norm: &Norm) -> u32 {
    norm.iter().map(|&f| u32::from(f)).sum()
}

/// `build_dec_direct`. The caller has checked that the frequencies sum to
/// exactly [`TABLE_SIZE`], so every slot is assigned once.
pub(crate) fn build_ans(norm: &Norm, table: &mut AnsTable) {
    const STEP: usize = (TABLE_SIZE >> 1) + (TABLE_SIZE >> 3) + 3;
    let mut width = [0u32; SYMBOLS];
    let mut low = [0u32; SYMBOLS];
    let mut pos = 0;
    for (s, &f) in norm.iter().enumerate() {
        let f = u32::from(f);
        if f != 0 && f != TABLE_SIZE as u32 {
            let log = 31 - f.leading_zeros();
            width[s] = TABLE_LOG - log;
            low[s] = (1 << (log + 1)) - f;
        }
        for _ in 0..f {
            table[pos].symbol = s as u8;
            pos = (pos + STEP) & (TABLE_SIZE - 1);
        }
    }
    let mut seen = [0u32; SYMBOLS];
    for entry in table.iter_mut() {
        let s = usize::from(entry.symbol);
        let k = seen[s];
        seen[s] += 1;
        let nb = width[s];
        (entry.nbits, entry.baseline) = if nb == 0 {
            (0, 0)
        } else if k < low[s] {
            (nb as u8, (k << nb) as u16)
        } else {
            (
                (nb - 1) as u8,
                ((low[s] << nb) + ((k - low[s]) << (nb - 1))) as u16,
            )
        };
    }
}

/// Literal tANS header and table shared by the single and 4-way decoders.
/// Returns the header size and whether a table was built; a single-symbol
/// header fills `out` instead.
fn literal_table(src: &[u8], out: &mut [u8], table: &mut AnsTable) -> Result<(usize, bool)> {
    let mut norm = [0; SYMBOLS];
    let header = read_norm(src, &mut norm);
    if header == 0 || norm_sum(&norm) != TABLE_SIZE as u32 {
        return Err(Corrupt);
    }
    if let Some(s) = norm.iter().position(|&f| f == TABLE_SIZE as u16) {
        out.fill(s as u8);
        return Ok((header, false));
    }
    build_ans(&norm, table);
    Ok((header, true))
}

/// One tANS symbol. `check` rejects an out-of-range next state; a state
/// that is never used again may stay unchecked, as in the C 4-way tail.
fn ans_step(table: &AnsTable, state: &mut u32, bits: &mut Bits, check: bool) -> Result<u8> {
    let e = table[*state as usize];
    *state = u32::from(e.baseline) + bits.read(u32::from(e.nbits));
    if check && *state as usize >= TABLE_SIZE {
        return Err(Corrupt);
    }
    Ok(e.symbol)
}

fn initial_state(raw: &[u8]) -> Result<u32> {
    let state = u32::from(u16::from_le_bytes([raw[0], raw[1]]));
    if state as usize >= TABLE_SIZE {
        return Err(Corrupt);
    }
    Ok(state)
}

/// `lit_fmt` 2: single-stream tANS. Returns the bytes consumed.
pub(crate) fn literals_ans(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut table = [Entry::default(); TABLE_SIZE];
    let (header, built) = literal_table(src, out, &mut table)?;
    if !built {
        return Ok(header);
    }
    let mut rest = &src[header..];
    let mut state = initial_state(take(&mut rest, 2)?)?;
    let mut bits = Bits::new(rest);
    for b in out {
        *b = ans_step(&table, &mut state, &mut bits, true)?;
    }
    Ok(header + 2 + bits.consumed())
}

/// `lit_fmt` 1: four interleaved tANS states sharing one table. Returns the
/// bytes consumed: everything up to the end of the fourth stream.
pub(crate) fn literals_ans4(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut table = [Entry::default(); TABLE_SIZE];
    let (header, built) = literal_table(src, out, &mut table)?;
    if !built {
        return Ok(header);
    }
    let mut rest = &src[header..];
    let fields = take(&mut rest, 24)?;
    let mut states = [0u32; 4];
    for (i, state) in states.iter_mut().enumerate() {
        *state = initial_state(&fields[2 * i..])?;
    }
    let mut lanes: [Bits; 4] = [
        Bits::new(&[]),
        Bits::new(&[]),
        Bits::new(&[]),
        Bits::new(&[]),
    ];
    for (i, lane) in lanes.iter_mut().enumerate() {
        *lane = Bits::new(take(&mut rest, le(&fields[8 + 4 * i..12 + 4 * i]))?);
    }
    // C checks the states produced by whole groups of four; the 0-3 tail
    // states are never used again and stay unchecked.
    let checked = out.len() & !3;
    for (i, b) in out.iter_mut().enumerate() {
        *b = ans_step(&table, &mut states[i & 3], &mut lanes[i & 3], i < checked)?;
    }
    Ok(src.len() - rest.len())
}

// ─── Canonical Huffman ─────────────────────────────────────────────────────

const HUFF_BITS: u32 = 12;
const HUFF_MAX_LEN: usize = 15;

/// `build_dec_table`: a 12-bit lookup of `symbol | length << 8` (0 = longer
/// code), plus codes of 13-15 bits for an ordered linear scan. Lengths come
/// unvalidated from the wire; later symbols overwrite earlier lookup slots
/// and codes wrap at 16 bits, exactly as in C.
struct Huffman {
    fast: [u16; 1 << HUFF_BITS],
    slow: [(u16, u8, u8); SYMBOLS],
    slow_count: usize,
}

fn reverse(code: u16, len: u32) -> u16 {
    (0..len).fold(0, |rev, i| rev << 1 | (code >> i) & 1)
}

impl Huffman {
    /// Parse the nibble-packed length header and build the tables.
    fn read(src: &[u8]) -> Result<(Huffman, usize)> {
        let max = usize::from(*src.first().ok_or(Corrupt)?);
        let size = 1 + (max + 2) / 2;
        if size > src.len() {
            return Err(Corrupt);
        }
        let mut lengths = [0u8; SYMBOLS];
        for i in (0..=max).step_by(2) {
            let packed = src[1 + i / 2];
            lengths[i] = packed >> 4;
            if i < max {
                lengths[i + 1] = packed & 15;
            }
        }
        if lengths.iter().all(|&l| l == 0) {
            return Err(Corrupt);
        }

        let mut count = [0u32; HUFF_MAX_LEN + 1];
        for &l in &lengths {
            if l > 0 {
                count[usize::from(l)] += 1;
            }
        }
        let mut next = [0u16; HUFF_MAX_LEN + 1];
        let mut code = 0u16;
        for bits in 1..=HUFF_MAX_LEN {
            code = ((u32::from(code) + count[bits - 1]) << 1) as u16;
            next[bits] = code;
        }
        let mut table = Huffman {
            fast: [0; 1 << HUFF_BITS],
            slow: [(0, 0, 0); SYMBOLS],
            slow_count: 0,
        };
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let rev = reverse(next[usize::from(len)], u32::from(len));
            next[usize::from(len)] = next[usize::from(len)].wrapping_add(1);
            if u32::from(len) <= HUFF_BITS {
                let entry = sym as u16 | u16::from(len) << 8;
                for j in 0..1usize << (HUFF_BITS - u32::from(len)) {
                    table.fast[usize::from(rev) | j << len] = entry;
                }
            } else {
                table.slow[table.slow_count] = (rev, len, sym as u8);
                table.slow_count += 1;
            }
        }
        Ok((table, size))
    }

    /// One symbol from an accumulator known to hold at least 15 bits, so
    /// no refill or length check is needed (`DEC_ONE_NR` in C).
    #[inline(always)]
    fn step(&self, acc: &mut u64, count: &mut u32) -> Result<u8> {
        let entry = self.fast[(*acc & ((1 << HUFF_BITS) - 1)) as usize];
        let len = u32::from(entry >> 8 & 15);
        if len > 0 {
            *acc >>= len;
            *count -= len;
            return Ok(entry as u8);
        }
        self.slow_step(acc, count)
    }

    /// Codes longer than the 12-bit lookup, scanned in order.
    #[cold]
    #[inline(never)]
    fn slow_step(&self, acc: &mut u64, count: &mut u32) -> Result<u8> {
        for &(code, len, sym) in &self.slow[..self.slow_count] {
            let len = u32::from(len);
            if (*acc & ((1u64 << len) - 1)) as u32 == u32::from(code) {
                *acc >>= len;
                *count -= len;
                return Ok(sym);
            }
        }
        Err(Corrupt)
    }

    /// Decode one symbol whose code bits must all lie inside the stream.
    #[inline(always)]
    fn decode(&self, bits: &mut Bits) -> Result<u8> {
        let entry = self.fast[bits.peek(HUFF_BITS) as usize];
        let len = u32::from(entry >> 8 & 15);
        if len > 0 {
            // The 12-bit peek refilled whenever fewer bits were loaded, so
            // a short accumulator means the stream itself is exhausted.
            if bits.count < len {
                return Err(Corrupt);
            }
            bits.consume(len);
            return Ok(entry as u8);
        }
        for &(code, len, sym) in &self.slow[..self.slow_count] {
            let len = u32::from(len);
            if bits.peek(len) == u32::from(code) && bits.count >= len {
                bits.consume(len);
                return Ok(sym);
            }
        }
        Err(Corrupt)
    }
}

/// `lit_fmt` 3: single-stream Huffman. Returns the bytes consumed.
pub(crate) fn literals_huffman(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let (table, header) = Huffman::read(src)?;
    let mut bits = Bits::new(&src[header..]);
    for b in out {
        *b = table.decode(&mut bits)?;
    }
    Ok(header + bits.consumed())
}

/// `lit_fmt` 4: four Huffman streams, symbol `i` in stream `i % 4`. The
/// first stream takes the remaining input, so all of `src` is consumed.
pub(crate) fn literals_huffman4(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let (table, header) = Huffman::read(src)?;
    let mut rest = &src[header..];
    let sizes = take(&mut rest, 9)?;
    let (s1, s2, s3) = (le(&sizes[0..3]), le(&sizes[3..6]), le(&sizes[6..9]));
    let s0 = rest
        .len()
        .checked_sub(s1)
        .and_then(|n| n.checked_sub(s2))
        .and_then(|n| n.checked_sub(s3))
        .ok_or(Corrupt)?;
    if out.len() >= 4 && [s0, s1, s2, s3].contains(&0) {
        return Err(Corrupt);
    }
    let (a, rest) = rest.split_at(s0);
    let (b, rest) = rest.split_at(s1);
    let (c, d) = rest.split_at(s2);
    let mut lanes = [Bits::new(a), Bits::new(b), Bits::new(c), Bits::new(d)];
    // As in C: when every lane can load a whole word, one refill per lane
    // leaves at least 56 bits, enough for three symbols of at most 15 bits,
    // so each round decodes 12 symbols without per-symbol refill checks.
    // Lanes are independent, so the decoded bytes are unchanged.
    let whole = out.len() & !3;
    let mut done = 0;
    let [l0, l1, l2, l3] = &mut lanes;
    while done + 12 <= whole && l0.can_bulk() && l1.can_bulk() && l2.can_bulk() && l3.can_bulk() {
        l0.refill();
        l1.refill();
        l2.refill();
        l3.refill();
        // Keep the four accumulators in registers for the round.
        let (mut a0, mut a1, mut a2, mut a3) = (l0.acc, l1.acc, l2.acc, l3.acc);
        let (mut c0, mut c1, mut c2, mut c3) = (l0.count, l1.count, l2.count, l3.count);
        let round: &mut [u8; 12] = (&mut out[done..done + 12]).try_into().expect("12 bytes");
        for k in 0..3 {
            round[4 * k] = table.step(&mut a0, &mut c0)?;
            round[4 * k + 1] = table.step(&mut a1, &mut c1)?;
            round[4 * k + 2] = table.step(&mut a2, &mut c2)?;
            round[4 * k + 3] = table.step(&mut a3, &mut c3)?;
        }
        (l0.acc, l1.acc, l2.acc, l3.acc) = (a0, a1, a2, a3);
        (l0.count, l1.count, l2.count, l3.count) = (c0, c1, c2, c3);
        done += 12;
    }
    for (i, byte) in out.iter_mut().enumerate().skip(done) {
        *byte = table.decode(&mut lanes[i & 3])?;
    }
    Ok(src.len())
}

// ─── Sequences ─────────────────────────────────────────────────────────────

fn sequence_table(input: &mut &[u8], norm: &mut Norm) -> Result<()> {
    let size = read_le(input, 2)?;
    // The C decoder ignores a malformed header; its zero sum is rejected below.
    read_norm(take(input, size)?, norm);
    Ok(())
}

/// Decode one SEQ block. `frame` spans from the frame start to the block
/// end and `start` is the block start inside it. Returns the end position.
/// A literal run or match past the end of `frame` is
/// [`Error::Overflow`](crate::Error::Overflow), as `VVA_ERR_OVERFLOW` in C;
/// every other failure is [`Error::Corrupt`](crate::Error::Corrupt).
pub fn decode_sequences(
    mut src: &[u8],
    frame: &mut [u8],
    start: usize,
    v2: bool,
    max_offset: usize,
) -> core::result::Result<usize, crate::Error> {
    use crate::Error::{Corrupt, Overflow};
    let capacity = frame.len() - start;
    let header = take(&mut src, 9)?;
    let total_lits = le(&header[..4]);
    let literal_format = header[4];
    let encoded = take(&mut src, le(&header[5..9]))?;
    if total_lits > capacity {
        return Err(Corrupt);
    }
    let lit_start = frame.len() - total_lits;
    if total_lits > 0 {
        // C leaves its literal buffer uninitialized when the encoded section
        // is empty; reject that instead of inventing literal bytes.
        if encoded.is_empty() {
            return Err(Corrupt);
        }
        let out = &mut frame[lit_start..];
        match literal_format {
            1 => _ = literals_ans4(encoded, out)?,
            2 => _ = literals_ans(encoded, out)?,
            3 => _ = literals_huffman(encoded, out)?,
            4 => _ = literals_huffman4(encoded, out)?,
            // As in C, 0 and every unassigned value select raw literals.
            _ => out.copy_from_slice(encoded.get(..total_lits).ok_or(Corrupt)?),
        }
    }

    let match_count = read_le(&mut src, 4)?;
    if match_count > capacity {
        return Err(Corrupt);
    }
    let mut norms = [[0u16; SYMBOLS]; 3]; // ML, OF, LL
    for norm in &mut norms {
        sequence_table(&mut src, norm)?;
    }
    let [norm_ml, norm_of, norm_ll] = &norms;
    if norm_of[OFFSET_CODES..].iter().any(|&f| f != 0)
        || norm_ml[SEQ_CODES..].iter().any(|&f| f != 0)
        || norm_ll[SEQ_CODES..].iter().any(|&f| f != 0)
    {
        return Err(Corrupt);
    }
    let full = TABLE_SIZE as u32;
    if (total_lits > 0 || match_count > 0) && norm_sum(norm_ll) != full {
        return Err(Corrupt);
    }
    if match_count > 0 && (norm_sum(norm_ml) != full || norm_sum(norm_of) != full) {
        return Err(Corrupt);
    }
    let states = take(&mut src, 6)?;
    let (mut state_ml, mut state_of, mut state_ll) =
        (le(&states[0..2]), le(&states[2..4]), le(&states[4..6]));
    let stream = take(&mut src, 4).and_then(|n| take(&mut src, le(n)))?;

    if total_lits == 0 && match_count == 0 {
        return Ok(start);
    }
    let mut ll = [Entry::default(); TABLE_SIZE];
    let mut of = [Entry::default(); TABLE_SIZE];
    let mut ml = [Entry::default(); TABLE_SIZE];
    build_ans(norm_ll, &mut ll);
    if match_count > 0 {
        build_ans(norm_of, &mut of);
        build_ans(norm_ml, &mut ml);
    }
    let ml_base = if v2 { &ML_BASE_V2_ALL } else { &ML_BASE_ALL };

    let mut bits = Bits::new(stream);
    let mut op = start;
    let mut lit_pos = 0;
    let mut matches = 0;
    let mut rep = [0usize; 3];
    let max_iterations = total_lits + match_count + 16;
    let mut iterations = 0;
    let mask = TABLE_SIZE - 1;
    while lit_pos < total_lits || matches < match_count {
        iterations += 1;
        if iterations > max_iterations {
            return Err(Corrupt);
        }
        let e = ll[state_ll & mask];
        state_ll = usize::from(e.baseline) + bits.read(u32::from(e.nbits)) as usize;
        let code = usize::from(e.symbol);
        let litlen = (LL_BASE_ALL[code] + bits.read(LL_EXTRA_ALL[code])) as usize;
        if litlen > total_lits - lit_pos {
            return Err(Corrupt);
        }
        if litlen > frame.len() - op {
            return Err(Overflow);
        }
        let from = lit_start + lit_pos;
        // One 16-byte move for a short run, when it cannot reach the unread
        // literals it is copied from.
        let gap = from.checked_sub(op).unwrap_or(0);
        if litlen <= crate::WILD && gap >= crate::WILD && frame.len() - from >= crate::WILD {
            // The gap keeps the 16 destination bytes below the source.
            let (head, tail) = frame.split_at_mut(from);
            head[op..op + crate::WILD].copy_from_slice(&tail[..crate::WILD]);
        } else {
            frame.copy_within(from..from + litlen, op);
        }
        op += litlen;
        lit_pos += litlen;
        if matches >= match_count {
            continue;
        }

        let e = of[state_of & mask];
        state_of = usize::from(e.baseline) + bits.read(u32::from(e.nbits)) as usize;
        let code = usize::from(e.symbol);
        let offset = if code < 3 {
            rep[code]
        } else {
            (1usize << (code - 3)) + bits.read(code as u32 - 3) as usize
        };
        if offset != 0 && offset != rep[0] {
            rep = [offset, rep[0], rep[1]];
        }
        let e = ml[state_ml & mask];
        state_ml = usize::from(e.baseline) + bits.read(u32::from(e.nbits)) as usize;
        let code = usize::from(e.symbol);
        let length = (ml_base[code] + bits.read(ML_EXTRA_ALL[code])) as usize;
        if offset == 0 || offset > max_offset || offset > op {
            return Err(Corrupt);
        }
        if length > frame.len() - op {
            return Err(Overflow);
        }
        // Wild copies stay below the unread literals; valid input never
        // reaches them, because the output left equals the literals and
        // matches left.
        let unread = lit_start + lit_pos;
        if op + length <= unread {
            crate::copy_match(&mut frame[..unread], op, offset, length);
        } else {
            crate::copy_match(frame, op, offset, length);
        }
        op += length;
        matches += 1;
    }
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_reader_zero_fills_past_the_end() {
        let mut bits = Bits::new(&[0b1010_1100, 0xFF]);
        assert_eq!(bits.read(3), 0b100);
        assert_eq!(bits.read(9), 0b1_1111_0101);
        assert_eq!(bits.available(), 4);
        assert_eq!(bits.read(8), 0x0F);
        assert_eq!(bits.read(20), 0);
        assert_eq!(bits.available(), 0);
    }

    #[test]
    fn ans_table_assigns_every_slot_in_range() {
        let mut norm = [0u16; SYMBOLS];
        norm[0] = 3000;
        norm[7] = 1000;
        norm[200] = 96;
        let mut table = [Entry::default(); TABLE_SIZE];
        build_ans(&norm, &mut table);
        let mut seen = [0u32; SYMBOLS];
        for e in &table {
            seen[usize::from(e.symbol)] += 1;
            assert!(usize::from(e.baseline) + (1usize << e.nbits) <= TABLE_SIZE);
        }
        assert_eq!((seen[0], seen[7], seen[200]), (3000, 1000, 96));
    }

    #[test]
    fn huffman_decodes_canonical_codes_and_rejects_truncation() {
        // Lengths a=1, b=2, c=2: codes a=0, b=10, c=11 (MSB-first).
        let header = [2u8, 0x12, 0x20];
        let (table, size) = Huffman::read(&header).unwrap();
        assert_eq!(size, 3);
        // "abca" = 0 | 10 | 11 | 0: each code is read bit-reversed, LSB-first.
        let stream = [0b0001_1010u8];
        let mut bits = Bits::new(&stream);
        let decoded: [u8; 4] = core::array::from_fn(|_| table.decode(&mut bits).unwrap());
        assert_eq!(decoded, [0, 1, 2, 0]);
        let mut short = Bits::new(&[]);
        assert_eq!(table.decode(&mut short), Err(Corrupt));
    }

    #[test]
    fn norm_headers_cover_every_layout() {
        let mut norm = [0u16; SYMBOLS];
        assert_eq!(read_norm(&[1, 9], &mut norm), 2);
        assert_eq!(norm[9], 4096);
        assert_eq!(read_norm(&[2, 2, 5, 0, 8, 6, 0, 8], &mut norm), 8);
        assert_eq!((norm[5], norm[6]), (2048, 2048));
        assert_eq!(read_norm(&[3, 1, 0, 8, 0, 8], &mut norm), 6);
        assert_eq!((norm[0], norm[1]), (2048, 2048));
        assert_eq!(read_norm(&[0, 0, 16], &mut norm), 3);
        assert_eq!(norm[0], 4096);
        assert_eq!(read_norm(&[2, 3, 0], &mut norm), 0);
        assert_eq!(norm_sum(&norm), 0);
    }
}
