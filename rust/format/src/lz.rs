// SPDX-License-Identifier: AGPL-3.0-or-later
// ZUPT-LZ wire format from src/zupt_lz.c, copyright 2025-2026 Cristian Cezar Moisés.
use crate::invalid;
use std::io;

fn length(input: &mut &[u8], nibble: u8) -> io::Result<usize> {
    let mut length = usize::from(nibble);
    if nibble == 15 {
        loop {
            let (&extra, rest) = input
                .split_first()
                .ok_or_else(|| invalid("truncated LZ length"))?;
            *input = rest;
            length = length
                .checked_add(usize::from(extra))
                .ok_or_else(|| invalid("LZ length overflow"))?;
            if extra != 255 {
                break;
            }
        }
    }
    Ok(length)
}

pub(super) fn decode(input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut output = zeroize::Zeroizing::new(Vec::new());
    output.try_reserve_exact(size)?;
    decode_tokens(input, None, &mut output, size, 0, 16, 3)?;
    Ok(std::mem::take(&mut *output))
}

/// Append one bounded block. VaptVupt permits matches into earlier blocks of
/// the same frame, and its minimum match and distance encoding differ from ZUPT-LZ.
pub(super) fn decode_tokens<'a>(
    mut input: &'a [u8],
    mut separate_literals: Option<&'a [u8]>,
    output: &mut Vec<u8>,
    end: usize,
    history_start: usize,
    window_log: u8,
    min_match: usize,
) -> io::Result<()> {
    while let Some((&token, rest)) = input.split_first() {
        input = rest;
        let literals = length(&mut input, token >> 4)?;
        if literals > end - output.len() {
            return Err(invalid("LZ literals exceed block size"));
        }
        // Legacy VaptVupt entropy blocks store literals outside the token stream.
        let source = separate_literals.as_mut().unwrap_or(&mut input);
        let bytes = source
            .split_off(..literals)
            .ok_or_else(|| invalid("truncated LZ literals"))?;
        output.extend_from_slice(bytes);
        if input.is_empty() {
            break;
        }

        let (offset, rest) = input
            .split_first_chunk::<2>()
            .ok_or_else(|| invalid("truncated LZ offset"))?;
        let mut distance = usize::from(u16::from_le_bytes(*offset));
        input = rest;
        if window_log > 16 {
            let (&high, rest) = input
                .split_first()
                .ok_or_else(|| invalid("truncated LZ offset"))?;
            distance |= usize::from(high) << 16;
            input = rest;
        }
        if distance == 0 || distance > output.len() - history_start || distance > (1 << window_log)
        {
            return Err(invalid("invalid LZ match distance"));
        }
        let count = length(&mut input, token & 15)?
            .checked_add(min_match)
            .ok_or_else(|| invalid("LZ match length overflow"))?;
        if count > end - output.len() {
            return Err(invalid("LZ match exceeds block size"));
        }
        // Overlapping matches may reference bytes just produced by this match.
        for _ in 0..count {
            output.push(output[output.len() - distance]);
        }
    }
    if separate_literals.is_some_and(|remaining| !remaining.is_empty()) {
        return Err(invalid("unused VaptVupt literals"));
    }
    if output.len() != end {
        return Err(invalid("LZ block size mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_match_and_final_literals() {
        assert_eq!(decode(b"\x20ab\x02\x00\x10!", 6).unwrap(), b"ababa!");
    }

    #[test]
    fn rejects_invalid_lengths_distances_and_truncation() {
        for (input, size) in [
            (&b"\x20a"[..], 2),
            (b"\xf0\xff", 270),
            (b"\x10a\x01", 4),
            (b"\x10a\x00\x00", 4),
            (b"\x10a\x02\x00", 4),
            (b"\x1fa\x01\x00\xff", 274),
            (b"\x10a\x01\x00", 3),
            (b"\x10a", 2),
            (b"\x20ab", 1),
        ] {
            assert!(decode(input, size).is_err());
        }
    }
}
