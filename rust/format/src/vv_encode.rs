// SPDX-License-Identifier: GPL-3.0-or-later
// VaptVupt frame and token format from include/vaptvupt.h.
use crate::codec_buffer::reserve_output;
use std::io;
use zeroize::{Zeroize, Zeroizing};

const BLOCK_SIZE: usize = 65536;

fn extension(out: &mut Vec<u8>, length: usize) {
    if length >= 15 {
        let extra = length - 15;
        out.resize(out.len() + extra / 255, 255);
        out.push((extra % 255) as u8);
    }
}

// Offsets and hash chains are block-local. The last three positions cannot
// start a match, leaving u16::MAX available as the end-of-chain marker.
fn encode_tokens(block: &[u8], out: &mut Vec<u8>, chain: &mut [u16], depth: usize) {
    let mut positions = [u16::MAX; 4096];
    let mut start = 0;
    let mut pos = 0;
    while pos + 4 <= block.len() {
        let word = u32::from_le_bytes(block[pos..pos + 4].try_into().unwrap());
        let slot = (word.wrapping_mul(2654435761) >> 20) as usize;
        let mut candidate = std::mem::replace(&mut positions[slot], pos as u16);
        if !chain.is_empty() {
            chain[pos] = candidate;
        }
        let mut best = 0;
        let mut length = 0;
        for _ in 0..depth {
            if candidate == u16::MAX {
                break;
            }
            let prev = usize::from(candidate);
            if block[prev + length] == block[pos + length]
                && block[prev..prev + 4] == block[pos..pos + 4]
            {
                let mut matched = 4;
                while pos + matched < block.len() && block[prev + matched] == block[pos + matched] {
                    matched += 1;
                }
                if matched > length {
                    best = prev;
                    length = matched;
                    if pos + length == block.len() {
                        break;
                    }
                }
            }
            if chain.is_empty() {
                break;
            }
            candidate = chain[prev];
        }
        if length == 0 {
            pos += 1;
            continue;
        }
        let literals = pos - start;
        let extra = length - 4;
        out.push((literals.min(15) << 4 | extra.min(15)) as u8);
        extension(out, literals);
        out.extend_from_slice(&block[start..pos]);
        out.extend_from_slice(&((pos - best) as u16).to_le_bytes());
        extension(out, extra);
        pos += length;
        start = pos;
    }
    if start < block.len() {
        let count = block.len() - start;
        out.push((count.min(15) << 4) as u8);
        extension(out, count);
        out.extend_from_slice(&block[start..]);
    }
}

/// Return a checksummed VaptVupt frame only when it saves archive space.
pub(super) fn compress(input: &[u8], checksum: u64, level: u8) -> io::Result<Option<Vec<u8>>> {
    if input.len() <= 16 + 5 + 12 {
        return Ok(None);
    }
    // Same level bands and match-search limits as the native VaptVupt modes.
    let (mode, depth) = match level {
        0..=2 => (0, 1),
        3..=7 => (1, 24),
        _ => (2, 256),
    };
    let mut chain = Zeroizing::new(Vec::new());
    if depth > 1 {
        let size = BLOCK_SIZE.min(input.len());
        chain.try_reserve_exact(size)?;
        chain.resize(size, u16::MAX);
    }
    let mut frame = Zeroizing::new(Vec::new());
    frame.try_reserve_exact(16)?;
    frame.extend_from_slice(&[0, 1, 0x56, 0x56, 1, 1, mode, 16]);
    frame.extend_from_slice(&(input.len() as u64).to_le_bytes());
    let mut tokens = Zeroizing::new(Vec::new());
    // Each match encodes at most one header byte and two offset bytes for
    // four consumed bytes. Twice the block size also budgets literal lengths.
    tokens.try_reserve_exact(2 * BLOCK_SIZE.min(input.len()) + 2)?;
    let mut blocks = input.chunks(BLOCK_SIZE).peekable();
    while let Some(block) = blocks.next() {
        let (kind, data) = if block.iter().all(|byte| *byte == block[0]) {
            (2u32, &block[..1])
        } else {
            tokens.as_mut_slice().zeroize();
            tokens.clear();
            encode_tokens(block, &mut tokens, &mut chain, depth);
            if tokens.len() + 3 < block.len() {
                (1, tokens.as_slice())
            } else {
                (0, block)
            }
        };
        let needed = 4 + usize::from(kind == 1) * 3 + data.len();
        if frame.len() + needed + 12 >= input.len() {
            return Ok(None);
        }
        reserve_output(&mut frame, needed + 12, input.len())?;
        let last = u32::from(blocks.peek().is_none());
        frame.extend_from_slice(&((block.len() as u32) << 3 | last << 2 | kind).to_le_bytes());
        if kind == 1 {
            frame.extend_from_slice(&(data.len() as u32).to_le_bytes()[..3]);
        }
        frame.extend_from_slice(data);
    }
    frame.extend_from_slice(&checksum.to_le_bytes());
    frame.extend_from_slice(&0x56564e44u32.to_le_bytes());
    // The native writer accepts a VV frame only after decoding its actual
    // wire bytes and comparing the complete block. STORE is the safe fallback.
    let verified = crate::vv::decode(&frame, input.len())
        .map(Zeroizing::new)
        .is_ok_and(|decoded| decoded.as_slice() == input);
    Ok(verified.then(|| std::mem::take(&mut *frame)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unverifiable_frame_falls_back_to_store() {
        let bytes = [42; 256];
        let checksum = crate::checksum::xxh64(&bytes);
        for level in [1, 7, 9] {
            assert!(super::compress(&bytes, checksum, level).unwrap().is_some());
            assert!(super::compress(&bytes, checksum ^ 1, level)
                .unwrap()
                .is_none());
        }
    }
}
