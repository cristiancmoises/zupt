// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2025-2026 Cristian Cezar Moisés
// Huffman literal wire format and canonical decoding follow src/vv_huffman.c
// and include/vv_huffman.h.

use std::io;

const MAX_CODE_LEN: usize = 15;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VaptVupt Huffman data")
}

struct Canonical {
    counts: [usize; MAX_CODE_LEN + 1],
    first_code: [usize; MAX_CODE_LEN + 1],
    first_symbol: [usize; MAX_CODE_LEN + 1],
    symbols: Vec<u8>,
}

impl Canonical {
    fn from_lengths(lengths: &[u8; 256]) -> io::Result<Self> {
        let mut counts = [0usize; MAX_CODE_LEN + 1];
        for &length in lengths {
            if length as usize > MAX_CODE_LEN {
                return Err(invalid());
            }
            if length != 0 {
                counts[length as usize] += 1;
            }
        }

        let mut first_code = [0usize; MAX_CODE_LEN + 1];
        let mut first_symbol = [0usize; MAX_CODE_LEN + 1];
        let mut code = 0usize;
        let mut symbol_offset = 0usize;
        for length in 1..=MAX_CODE_LEN {
            code = (code + counts[length - 1]) << 1;
            if code + counts[length] > (1usize << length) {
                return Err(invalid());
            }
            first_code[length] = code;
            first_symbol[length] = symbol_offset;
            symbol_offset += counts[length];
        }

        if symbol_offset == 0 {
            return Err(invalid());
        }
        let mut symbols = Vec::new();
        symbols.try_reserve_exact(symbol_offset)?;
        for length in 1..=MAX_CODE_LEN {
            for (symbol, &symbol_length) in lengths.iter().enumerate() {
                if symbol_length as usize == length {
                    symbols.push(symbol as u8);
                }
            }
        }

        Ok(Self {
            counts,
            first_code,
            first_symbol,
            symbols,
        })
    }

    fn decode(&self, bits: &mut BitReader<'_>) -> io::Result<u8> {
        let mut code = 0usize;
        for length in 1..=MAX_CODE_LEN {
            code = (code << 1) | usize::from(bits.read_bit()?);
            let first = self.first_code[length];
            if code >= first && code - first < self.counts[length] {
                return Ok(self.symbols[self.first_symbol[length] + code - first]);
            }
        }
        Err(invalid())
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit: 0 }
    }

    fn read_bit(&mut self) -> io::Result<u8> {
        let byte = self.data.get(self.bit / 8).ok_or_else(invalid)?;
        let value = (byte >> (self.bit % 8)) & 1;
        self.bit += 1;
        Ok(value)
    }
}

fn header(encoded: &[u8]) -> io::Result<(Canonical, usize)> {
    let (&max_symbol, packed) = encoded.split_first().ok_or_else(invalid)?;
    let max_symbol = max_symbol as usize;
    let header_len = 1 + (max_symbol + 2) / 2;
    if encoded.len() < header_len {
        return Err(invalid());
    }

    let mut lengths = [0u8; 256];
    for symbol in 0..=max_symbol {
        let pair = packed[symbol / 2];
        lengths[symbol] = if symbol % 2 == 0 {
            pair >> 4
        } else {
            pair & 0x0f
        };
    }
    Ok((Canonical::from_lengths(&lengths)?, header_len))
}

pub(super) fn literals(encoded: &[u8], count: usize, four: bool) -> io::Result<Vec<u8>> {
    if count > 1 << 20 {
        return Err(invalid());
    }
    if count == 0 {
        return Ok(Vec::new());
    }

    let (table, header_len) = header(encoded)?;
    let mut output = zeroize::Zeroizing::new(Vec::new());
    output.try_reserve_exact(count)?;
    output.resize(count, 0);

    if !four {
        let mut bits = BitReader::new(&encoded[header_len..]);
        for byte in output.iter_mut() {
            *byte = table.decode(&mut bits)?;
        }
        return Ok(std::mem::take(&mut *output));
    }

    let size_header_end = header_len.checked_add(9).ok_or_else(invalid)?;
    let size_header = encoded
        .get(header_len..size_header_end)
        .ok_or_else(invalid)?;
    let stream_data = encoded.get(size_header_end..).ok_or_else(invalid)?;
    let mut sizes = [0usize; 4];
    for (size, bytes) in sizes[1..].iter_mut().zip(size_header.as_chunks::<3>().0) {
        *size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]) as usize;
    }
    sizes[0] = stream_data
        .len()
        .checked_sub(sizes[1..].iter().sum())
        .ok_or_else(invalid)?;
    let mut remaining = stream_data;
    for (lane, len) in sizes.into_iter().enumerate() {
        let stream = remaining.split_off(..len).ok_or_else(invalid)?;
        let mut bits = BitReader::new(stream);
        for byte in output.iter_mut().skip(lane).step_by(4) {
            *byte = table.decode(&mut bits)?;
        }
    }
    Ok(std::mem::take(&mut *output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_single_stream_canonical_literals() {
        // Symbols 0 and 1 have one-bit codes; bits are packed LSB first.
        assert_eq!(
            literals(&[1, 0x11, 0b0000_0110], 4, false).unwrap(),
            [0, 1, 1, 0]
        );
    }

    #[test]
    fn decodes_four_round_robin_streams() {
        let encoded = [1, 0x11, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1];
        assert_eq!(literals(&encoded, 4, true).unwrap(), [0, 1, 0, 1]);
    }

    #[test]
    fn accepts_incomplete_legacy_canonical_trees() {
        // The old decoder accepts an incomplete tree when its used codes exist.
        assert_eq!(literals(&[1, 0x10, 0], 1, false).unwrap(), [0]);
    }

    #[test]
    fn rejects_truncated_headers_streams_and_four_stream_sizes() {
        assert!(literals(&[], 1, false).is_err());
        assert!(literals(&[1, 0x11], 1, false).is_err());
        assert!(literals(&[1, 0x11, 0], 1, true).is_err());
    }

    #[test]
    fn rejects_oversubscribed_code_lengths() {
        assert!(literals(&[2, 0x11, 0x10, 0], 1, false).is_err());
    }

    #[test]
    fn empty_literal_run_needs_no_header() {
        assert_eq!(literals(&[], 0, false).unwrap(), []);
        assert_eq!(literals(&[], 0, true).unwrap(), []);
    }
}
