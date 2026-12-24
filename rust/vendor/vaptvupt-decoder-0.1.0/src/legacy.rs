// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Legacy ENTROPY tags from format v0.3-v0.7: 'H' (Huffman), 'A' (tANS),
//! 'I' (4-way tANS) and 'C' (order-1 context tANS). Follows the
//! `decode_block_*` functions in `src/vv_decoder.c` and `vva_decode_ctx` in
//! `src/vv_ans.c`. Current encoders no longer emit these tags.
//!
//! Layout: `[2B literal count] [2B section size] [coded literals]
//! [token stream without literal bytes]`.

use alloc::vec::Vec;

use crate::entropy::{
    self, build_ans, norm_sum, read_le, read_norm, take, AnsTable, Bits, Corrupt, Entry, Norm,
    SYMBOLS, TABLE_SIZE,
};
use crate::{decode_tokens, Error, Window};

impl From<Corrupt> for Error {
    fn from(_: Corrupt) -> Self {
        Error::Corrupt
    }
}

fn zeroed<T: Clone>(len: usize, value: T) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::OutOfMemory)?;
    v.resize(len, value);
    Ok(v)
}

/// Decode one legacy block into `frame[pos..]` and return its end.
pub(crate) fn decode_block(
    tag: u8,
    mut data: &[u8],
    frame: &mut [u8],
    pos: usize,
    window: Window,
) -> Result<usize, Error> {
    if data.len() < 4 {
        return Err(Error::Corrupt);
    }
    let count = read_le(&mut data, 2)?;
    let size = read_le(&mut data, 2)?;
    let section = take(&mut data, size)?;
    let mut literals = zeroed(count, 0u8)?;
    // As in C, a zero count skips the literal coder entirely.
    if count > 0 {
        match tag {
            b'H' => _ = entropy::literals_huffman(section, &mut literals)?,
            b'A' => _ = entropy::literals_ans(section, &mut literals)?,
            b'I' => _ = entropy::literals_ans4(section, &mut literals)?,
            _ => _ = literals_context(section, &mut literals)?,
        }
    }
    decode_tokens(data, Some(&literals), frame, pos, window)
}

fn read_table(section: &[u8], norm: &mut Norm) -> Result<(), Error> {
    if read_norm(section, norm) == 0 || norm_sum(norm) != TABLE_SIZE as u32 {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// `vva_decode_ctx`: each literal is coded with the table of the previous
/// literal (0 before the first one), and every context keeps its own state.
/// Returns the bytes consumed.
pub(crate) fn literals_context(section: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut src = section;
    let mut norm = [0u16; SYMBOLS];
    let size = read_le(&mut src, 2)?;
    read_table(take(&mut src, size)?, &mut norm)?;
    let inherited = take(&mut src, 32)?;

    // Table 0 is the global table; contexts without their own use it.
    let mut tables: Vec<AnsTable> = zeroed(1, [Entry::default(); TABLE_SIZE])?;
    build_ans(&norm, &mut tables[0]);
    let mut table_of = [0usize; SYMBOLS];
    for c in 0..SYMBOLS {
        if inherited[c / 8] & (1 << (c % 8)) != 0 {
            continue;
        }
        let head = take(&mut src, 3)?;
        // The stored context id may differ from `c` and may repeat; the
        // last table for an id wins, as in C.
        let id = usize::from(head[0]);
        let size = usize::from(u16::from_le_bytes([head[1], head[2]]));
        read_table(take(&mut src, size)?, &mut norm)?;
        tables.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        tables.push([Entry::default(); TABLE_SIZE]);
        let last = tables.len() - 1;
        build_ans(&norm, &mut tables[last]);
        table_of[id] = last;
    }

    let raw = take(&mut src, 2 * SYMBOLS)?;
    let mut states: [u32; SYMBOLS] =
        core::array::from_fn(|c| u32::from(u16::from_le_bytes([raw[2 * c], raw[2 * c + 1]])));
    let mut bits = Bits::new(src);
    let mut context = 0;
    for b in out {
        let state = states[context] as usize;
        if state >= TABLE_SIZE {
            return Err(Error::Corrupt);
        }
        let e = tables[table_of[context]][state];
        *b = e.symbol;
        states[context] = u32::from(e.baseline) + bits.read(u32::from(e.nbits));
        context = usize::from(e.symbol);
    }
    Ok(section.len() - src.len() + bits.consumed())
}
