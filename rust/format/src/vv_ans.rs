// SPDX-License-Identifier: GPL-3.0-or-later
// VaptVupt tANS decoding from src/vv_ans.c.
use crate::{
    invalid,
    vv::{field, payload},
};
use std::io;

const TABLE_LOG: u8 = 12;
const TABLE_SIZE: usize = 1 << TABLE_LOG;
const SYMBOLS: usize = 256;
const MAX_LITERALS: usize = 1 << 20; // VV_MAX_BLOCK_SIZE

/// LSB-first reader for sequence fields, including raw extra bits.
pub(super) struct Bits<'a> {
    stream: &'a [u8],
    buffer: u64,
    available: u8,
    zero_extend: bool,
}

impl<'a> Bits<'a> {
    pub(super) fn new(stream: &'a [u8]) -> Self {
        Self {
            stream,
            buffer: 0,
            available: 0,
            zero_extend: false,
        }
    }

    pub(super) fn read(&mut self, n: u8) -> io::Result<usize> {
        if n > 32 {
            return Err(invalid("invalid VaptVupt ANS bit width"));
        }
        while self.available < n {
            let Some((&byte, rest)) = self.stream.split_first() else {
                if self.zero_extend {
                    break;
                }
                return Err(invalid("truncated VaptVupt sequence bits"));
            };
            self.buffer |= u64::from(byte) << self.available;
            self.available += 8;
            self.stream = rest;
        }
        let value = self.buffer & ((1u64 << n) - 1);
        self.buffer >>= n;
        self.available = self.available.saturating_sub(n);
        Ok(value as usize)
    }
}

// Literal streams put their states immediately after this self-delimiting header.
fn frequencies(input: &mut &[u8], alphabet: usize) -> io::Result<[u16; SYMBOLS]> {
    if !(1..=SYMBOLS).contains(&alphabet) {
        return Err(invalid("invalid VaptVupt ANS alphabet size"));
    }
    let mut freq = [0u16; SYMBOLS];
    let [tag] = field(input)?;
    match tag {
        1 => {
            let [sym] = field(input)?;
            freq[usize::from(sym)] = TABLE_SIZE as u16;
        }
        2 => {
            let [active] = field(input)?;
            for _ in 0..active {
                let [sym, lo, hi] = field(input)?;
                let slot = &mut freq[usize::from(sym)];
                let value = u16::from_le_bytes([lo, hi]);
                if *slot != 0 || value == 0 {
                    return Err(invalid("invalid VaptVupt sparse ANS frequency"));
                }
                *slot = value;
            }
        }
        _ => {
            // Tag 3 carries a maximum symbol. Other tags are the legacy
            // maximum itself, as in read_hdr_v2 (tags 1..=3 take precedence).
            let max = if tag == 3 { field::<1>(input)?[0] } else { tag };
            for slot in &mut freq[..=usize::from(max)] {
                *slot = u16::from_le_bytes(field(input)?);
            }
        }
    }
    if freq[alphabet..].iter().any(|&f| f != 0)
        || freq.iter().map(|&f| u32::from(f)).sum::<u32>() != TABLE_SIZE as u32
    {
        return Err(invalid("invalid VaptVupt ANS frequency table"));
    }
    Ok(freq)
}

#[derive(Clone, Copy, Default)]
struct Entry {
    symbol: u8,
    width: u8,
    base: u16,
}

pub(super) struct Table {
    entries: Vec<Entry>,
}

impl Table {
    /// Parse exactly one length-delimited ML, OF or LL table header.
    pub(super) fn new(mut header: &[u8], alphabet: usize) -> io::Result<Self> {
        let freq = frequencies(&mut header, alphabet)?;
        if !header.is_empty() {
            return Err(invalid("trailing VaptVupt ANS table data"));
        }
        Self::build(freq)
    }

    fn build(freq: [u16; SYMBOLS]) -> io::Result<Self> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(TABLE_SIZE)?;
        entries.resize(TABLE_SIZE, Entry::default());
        let step = (TABLE_SIZE >> 1) + (TABLE_SIZE >> 3) + 3;
        let mut pos = 0;
        for (sym, &count) in freq.iter().enumerate() {
            for _ in 0..count {
                entries[pos].symbol = sym as u8;
                pos = (pos + step) & (TABLE_SIZE - 1);
            }
        }

        // Visit occurrences in state order. For frequency f, the first
        // 2^(floor(log2(f))+1) - f occurrences take one extra bit.
        // Each baseline starts where the previous occurrence's range ended.
        let mut next = freq;
        let mut base = [0u16; SYMBOLS];
        for entry in &mut entries {
            let sym = usize::from(entry.symbol);
            if freq[sym] != TABLE_SIZE as u16 {
                entry.width = TABLE_LOG - next[sym].ilog2() as u8;
                entry.base = base[sym];
                base[sym] += 1 << entry.width;
                next[sym] += 1;
            }
        }
        Ok(Self { entries })
    }

    pub(super) fn symbol(&self, state: &mut u16, bits: &mut Bits<'_>) -> io::Result<usize> {
        let entry = self
            .entries
            .get(usize::from(*state))
            .ok_or_else(|| invalid("invalid VaptVupt ANS state"))?;
        *state = entry.base + bits.read(entry.width)? as u16;
        Ok(usize::from(entry.symbol))
    }
}

/// Decode the literal section of an S block (format 1 = four lanes, 2 = one).
pub(super) fn literals(mut encoded: &[u8], count: usize, four: bool) -> io::Result<Vec<u8>> {
    if count > MAX_LITERALS {
        return Err(invalid("VaptVupt literal count exceeds block size"));
    }
    let mut output = zeroize::Zeroizing::new(Vec::new());
    if count == 0 {
        return Ok(std::mem::take(&mut *output));
    }
    let freq = frequencies(&mut encoded, SYMBOLS)?;
    if let Some(single) = freq.iter().position(|&f| f == TABLE_SIZE as u16) {
        output.try_reserve_exact(count)?;
        output.resize(count, single as u8);
        return Ok(std::mem::take(&mut *output));
    }

    let lanes = if four { 4 } else { 1 };
    let mut states = [0u16; 4];
    for state in &mut states[..lanes] {
        *state = u16::from_le_bytes(field(&mut encoded)?);
        if usize::from(*state) >= TABLE_SIZE {
            return Err(invalid("invalid VaptVupt literal ANS state"));
        }
    }

    let mut streams: [&[u8]; 4] = [&[]; 4];
    if four {
        let lengths: [u8; 16] = field(&mut encoded)?;
        for (stream, &length) in streams.iter_mut().zip(lengths.as_chunks::<4>().0) {
            let len = u32::from_le_bytes(length) as usize;
            *stream = encoded
                .split_off(..len)
                .ok_or_else(|| invalid("truncated VaptVupt ANS lane"))?;
        }
    } else {
        streams[0] = encoded;
    }

    let table = Table::build(freq)?;
    output.try_reserve_exact(count)?;
    let mut bits = streams.map(|stream| Bits {
        // vva_decode and vva_decode4 supply implicit zeros at each lane's end.
        zero_extend: true,
        ..Bits::new(stream)
    });
    for i in 0..count {
        let lane = i % lanes;
        output.push(table.symbol(&mut states[lane], &mut bits[lane])? as u8);
    }
    Ok(std::mem::take(&mut *output))
}

fn context_header<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let size = usize::from(u16::from_le_bytes(field(input)?));
    payload(input, size)
}

/// Context zero starts the shared literal bitstream. Each decoded byte selects
/// the next context. Inherited contexts share a table but never an ANS state.
pub(super) fn context_literals(mut encoded: &[u8], count: usize) -> io::Result<Vec<u8>> {
    if count > MAX_LITERALS {
        return Err(invalid("VaptVupt literal count exceeds block size"));
    }
    if count == 0 {
        return Ok(Vec::new());
    }

    let global_header = context_header(&mut encoded)?;
    let inherited = field::<32>(&mut encoded)?;
    let mut headers = [None; SYMBOLS];
    let num_tables: u32 = inherited.iter().map(|byte| byte.count_zeros()).sum();
    for _ in 0..num_tables {
        let context = usize::from(field::<1>(&mut encoded)?[0]);
        if inherited[context / 8] & (1 << (context % 8)) != 0 || headers[context].is_some() {
            return Err(invalid("inconsistent VaptVupt ANS context ID"));
        }
        headers[context] = Some(context_header(&mut encoded)?);
    }
    let mut states = [0u16; SYMBOLS];
    for state in &mut states {
        *state = u16::from_le_bytes(field(&mut encoded)?);
        if usize::from(*state) >= TABLE_SIZE {
            return Err(invalid("invalid VaptVupt context state"));
        }
    }

    let global = Table::new(global_header, SYMBOLS)?;
    let mut tables: [Option<Table>; SYMBOLS] = std::array::from_fn(|_| None);
    for (slot, header) in tables.iter_mut().zip(headers) {
        if let Some(header) = header {
            *slot = Some(Table::new(header, SYMBOLS)?);
        }
    }
    let mut bits = Bits {
        zero_extend: true,
        ..Bits::new(encoded)
    };
    let mut context = 0;
    let mut output = zeroize::Zeroizing::new(Vec::new());
    output.try_reserve_exact(count)?;
    for _ in 0..count {
        let table = tables[context].as_ref().unwrap_or(&global);
        let symbol = table.symbol(&mut states[context], &mut bits)?;
        output.push(symbol as u8);
        context = symbol;
    }
    Ok(std::mem::take(&mut *output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contextual_headers_must_agree_with_bitmap_and_state_bounds() {
        let mut section = vec![2, 0, 1, 42]; // global singleton
        section.extend([0xff; 32]);
        section[4] = 0xfc; // contexts 0 and 1 have their own tables
        section.extend([0, 2, 0, 1, 1, 1, 2, 0, 1, 2]);
        let state_start = section.len();
        section.extend([0; 512]);
        assert_eq!(context_literals(&section, 3).unwrap(), [1, 2, 42]);
        assert!(context_literals(&section[..section.len() - 1], 1).is_err());
        section[state_start + 1] = 16;
        assert!(context_literals(&section, 1).is_err());
        section[state_start + 1] = 0;
        for invalid_id in [0, 2] {
            section[41] = invalid_id;
            assert!(context_literals(&section, 1).is_err());
        }
        assert!(context_literals(&section, MAX_LITERALS + 1).is_err());
        assert!(context_literals(&[], 0).unwrap().is_empty());
    }

    #[test]
    fn bits_cross_bytes_and_preserve_unread_bits_on_error() {
        let mut bits = Bits::new(&[0x75, 0x43, 0x21, 0xfe, 0xdc]);
        assert_eq!(bits.read(0).unwrap(), 0);
        assert_eq!(bits.read(4).unwrap(), 5);
        assert_eq!(bits.read(32).unwrap(), 0xcfe2_1437);
        assert!(bits.read(33).is_err());
        assert!(bits.read(5).is_err());
        assert_eq!(bits.read(4).unwrap(), 0xd);
        assert!(bits.read(1).is_err());
    }

    #[test]
    fn dense_and_legacy_headers_use_the_same_state_transitions() {
        // Symbol 0 occupies only state 0. Symbol 4 at state 1 has
        // occurrence rank zero, takes one bit and returns to state 0 or 1.
        for header in [
            &[3, 4, 1, 0, 0, 0, 0, 0, 0, 0, 255, 15][..],
            &[4, 1, 0, 0, 0, 0, 0, 0, 0, 255, 15],
        ] {
            let table = Table::new(header, 5).unwrap();
            let mut bits = Bits::new(&[1, 0x10]);
            let mut state = 0;
            assert_eq!(table.symbol(&mut state, &mut bits).unwrap(), 0);
            assert_eq!(state, 1);
            assert_eq!(table.symbol(&mut state, &mut bits).unwrap(), 4);
            assert_eq!(state, 1);
        }
    }

    #[test]
    fn checks_header_boundaries_totals_alphabet_and_states() {
        for header in [
            &[][..],
            &[1],
            &[1, 4],
            &[1, 0, 0],
            &[2, 1, 0, 0],
            &[2, 2, 1, 0, 8, 1, 0, 16],
            &[2, 2, 1, 0, 0, 2, 0, 16],
            &[3, 1, 0xff, 0x0f, 0, 0],
            &[3, 1, 0, 16, 1, 0],
        ] {
            assert!(Table::new(header, 4).is_err(), "{header:?}");
        }
        for alphabet in [0, 257, usize::MAX] {
            assert!(Table::new(&[1, 0], alphabet).is_err());
        }
        let table = Table::new(&[1, 3], 4).unwrap();
        let mut bits = Bits::new(&[]);
        let mut state = 4096;
        assert!(table.symbol(&mut state, &mut bits).is_err());
        state = 4095;
        assert_eq!(table.symbol(&mut state, &mut bits).unwrap(), 3);
        assert_eq!(state, 0);
    }

    #[test]
    fn decodes_c_encoder_single_and_four_lane_vectors() {
        // vva_encode and vva_encode4 on six copies of MISSISSIPPI plus M.
        let header = [2, 4, 73, 187, 5, 77, 172, 1, 80, 222, 2, 83, 187, 5];
        let one = [
            9, 0, 69, 193, 81, 21, 5, 71, 85, 20, 28, 85, 81, 112, 84, 69, 193, 81, 21, 5, 71, 5,
        ];
        let four = [
            9, 0, 4, 0, 20, 0, 16, 0, 6, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 3, 151, 129,
            13, 28, 0, 203, 192, 6, 46, 1, 129, 13, 92, 6, 6, 54, 112, 25, 216, 0,
        ];
        let mut expected = b"MISSISSIPPI".repeat(6);
        expected.push(b'M');
        for (parallel, tail) in [(false, one.as_slice()), (true, four.as_slice())] {
            let encoded = [header.as_slice(), tail].concat();
            assert_eq!(
                literals(&encoded, expected.len(), parallel).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn singleton_needs_no_states_and_output_is_bounded() {
        for four in [false, true] {
            assert_eq!(literals(&[], 0, four).unwrap(), []);
            assert_eq!(literals(&[3, 1, 0, 0, 0, 16], 3, four).unwrap(), [1; 3]);
            assert!(literals(&[1, 2], usize::MAX, four).is_err());
        }
    }

    #[test]
    fn zero_extension_is_local_to_each_literal_lane() {
        let header = [2, 2, 0, 1, 0, 1, 255, 15];
        let mut one = header.to_vec();
        one.extend([0, 0, 1]); // 12-bit read with only eight bits available
        assert_eq!(literals(&one, 3, false).unwrap(), [0, 1, 0]);

        let mut four = header.to_vec();
        four.extend([0; 8]);
        for len in [0u32, 1, 0, 0] {
            four.extend(len.to_le_bytes());
        }
        four.push(1);
        assert_eq!(
            literals(&four, 9, true).unwrap(),
            [0, 0, 0, 0, 0, 1, 0, 0, 0]
        );
        for size in 0..four.len() {
            assert!(literals(&four[..size], 9, true).is_err());
        }
        four[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(literals(&four, 9, true).is_err());
        four[28..32].fill(0);
        four[15] = 16; // Even a lane unused by the tail needs a valid state.
        assert!(literals(&four, 1, true).is_err());
        one[9] = 16;
        assert!(literals(&one, 1, false).is_err());
    }
}
