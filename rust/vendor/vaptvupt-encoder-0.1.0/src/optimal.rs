// SPDX-License-Identifier: Apache-2.0
// VaptVupt Codec, Copyright 2026 Cristian Cezar Moisés. See LICENSE and NOTICE.

//! Extreme mode's whole-block optimal parser, following
//! `compress_block_optimal`, `opt_collect`, `tok_lit_hist` and the
//! `opt_*` pricing helpers in `src/vv_encoder.c`. A forward DP prices every
//! position in bits; matches are single edges, so a long match stays one
//! cheap token.

use alloc::vec::Vec;

use crate::lz::{self, emit_seq, extend, hash, ilog2, read32, Matcher};
use crate::{zeroed, Error};

const MIN_MATCH: usize = 4;
const MAX_CANDIDATES: usize = 16;
/// Take a match this long immediately and skip its interior.
const LONG_MATCH: usize = 512;
const INF: i32 = 0x3FFF_FFFF;
const LIT_MIN_BITS: i32 = 2;
/// Weight (of 8) of the measured literal cost against a flat 8 bits.
const LIT_BLEND: i32 = 6;

/// `tok_lit_hist`: literal histogram of a plain token stream and the
/// literal count, or 0 for a malformed stream. (C also counts offset codes,
/// but at the default blend they do not affect prices.)
fn literal_histogram(mut t: &[u8], offset_bytes: usize, hist: &mut [u32; 256]) -> usize {
    fn skip_ext(t: &mut &[u8]) -> Option<usize> {
        let mut sum = 0;
        loop {
            let (&b, rest) = t.split_first()?;
            *t = rest;
            sum += usize::from(b);
            if b < 255 || t.is_empty() {
                return Some(sum);
            }
        }
    }
    let mut total = 0;
    while let Some((&token, rest)) = t.split_first() {
        t = rest;
        let mut ll = usize::from(token >> 4);
        if ll == 15 {
            let Some(e) = skip_ext(&mut t) else {
                return 0;
            };
            ll += e;
        }
        let Some((run, rest)) = t.split_at_checked(ll) else {
            return 0;
        };
        for &b in run {
            hist[usize::from(b)] += 1;
        }
        total += ll;
        t = rest;
        if t.is_empty() {
            break;
        }
        let Some((_, rest)) = t.split_at_checked(offset_bytes) else {
            return 0;
        };
        t = rest;
        if token & 15 == 15 && skip_ext(&mut t).is_none() {
            return 0;
        }
    }
    total
}

/// `opt_build_lit_prices_from_hist`: rounded -log2(p) per literal,
/// blended toward 8 bits.
fn literal_prices(hist: &[u32; 256], n: usize) -> [i32; 256] {
    let mut bits = [0i32; 256];
    for (b, &h) in bits.iter_mut().zip(hist) {
        if h == 0 || n == 0 {
            *b = 14;
            continue;
        }
        let ratio8 = ((n as u64) << 8) / u64::from(h);
        let ratio8 = ratio8 as u32;
        let t = ilog2(ratio8 as usize) as i32;
        let mut cost = t - 8;
        if t >= 1 && (ratio8 >> (t - 1)) & 1 != 0 {
            cost += 1;
        }
        let cost = cost.clamp(LIT_MIN_BITS, 14);
        *b = (LIT_BLEND * cost + (8 - LIT_BLEND) * 8) / 8;
    }
    bits
}

/// `opt_match_price` with `opt_build_of_prices` at its default blend of 0,
/// which reduces every offset-code price to its prior: 2 bits for a rep
/// code and 6 for an explicit offset.
fn match_price(reps: &[u32; 3], off: u32, len: usize) -> i32 {
    let log2_off = ilog2(off as usize) as i32;
    let rep = reps.contains(&off);
    let off_cost = if rep { 8 + 2 } else { 8 + 6 + log2_off };
    let v = len - MIN_MATCH;
    let ml_extra = if v >= 15 { 8 * (v / 255 + 1) as i32 } else { 0 };
    off_cost + ml_extra
}

/// `opt_rep_push`.
fn push_rep(src: &[u32; 3], off: u32) -> [u32; 3] {
    if off == src[0] {
        *src
    } else {
        [off, src[0], src[1]]
    }
}

/// `opt_collect`: rep candidates first, then up to `MAX_CANDIDATES` chain
/// candidates with duplicate offsets merged. Stops at a long match.
fn collect(
    m: &Matcher,
    data: &[u8],
    pos: usize,
    end: usize,
    reps: &[u32; 3],
    cands: &mut Vec<(u32, usize)>,
) {
    cands.clear();
    if pos + 4 > end {
        return;
    }
    let limit = (pos as i64 - ((1i64 << m.cfg.window_log) - 1)).max(0);
    let max = (end - pos).min(m.max_match);
    for &r in reps {
        let r_usize = r as usize;
        if r == 0 || r_usize > pos {
            continue;
        }
        let l = extend(data, pos, pos - r_usize, max);
        if l >= MIN_MATCH && cands.len() < MAX_CANDIDATES {
            cands.push((r, l));
        }
        if l >= LONG_MATCH {
            return;
        }
    }
    let here = read32(data, pos);
    let mut candidate = i64::from(m.table[hash(data, pos, end)]);
    let mut depth = m.cfg.depth;
    while candidate >= limit && candidate < pos as i64 && depth > 0 && cands.len() < MAX_CANDIDATES
    {
        depth -= 1;
        let c = candidate as usize;
        if read32(data, c) == here {
            let l = 4 + extend(data, pos + 4, c + 4, max - 4);
            let off = (pos - c) as u32;
            match cands.iter_mut().find(|k| k.0 == off) {
                Some(k) => k.1 = k.1.max(l),
                None => cands.push((off, l)),
            }
            if l >= LONG_MATCH {
                return;
            }
        }
        candidate = i64::from(m.chain[c & m.mask]);
    }
}

/// `compress_block_optimal`: tokens for `data[start..start + len]` in
/// `out`, or `None` when `out` is too small by C's conservative estimate.
pub(crate) fn compress_block(
    data: &[u8],
    start: usize,
    len: usize,
    out: &mut [u8],
    m: &mut Matcher,
    min_match: usize,
) -> Result<Option<usize>, Error> {
    let end = start + len;
    let offset_bytes = if m.cfg.window_log > 16 { 3 } else { 2 };
    let n = len;
    let mut price = zeroed(n + 1, INF)?;
    let mut plen = zeroed(n + 1, 0u32)?;
    let mut poff = zeroed(n + 1, 0u32)?;
    let mut prep = zeroed(n + 1, [0u32; 3])?;
    price[0] = 0;

    // Literal prices from a FAST-style pre-parse, else the raw block.
    let mut hist = [0u32; 256];
    let mut nlit = {
        let cfg = lz::Config {
            window_log: m.cfg.window_log.min(20),
            depth: 4,
            accel: 2,
            no_rep: false,
            single_probe: false,
            hash4: false,
            hash3: false,
            v2_cap: m.max_match < 65535,
            page: false,
        };
        let mut pre = Matcher::new(cfg, len)?;
        let mut tokens = zeroed(len + len / 255 + 1024, 0u8)?;
        let parsed = lz::compress_block(
            data,
            start,
            len,
            &mut tokens,
            &mut pre,
            lz::Parse::Greedy,
            min_match,
        );
        let count = parsed.map_or(0, |csz| {
            literal_histogram(&tokens[..csz], offset_bytes, &mut hist)
        });
        crate::scrub(&mut tokens);
        count
    };
    if nlit == 0 {
        hist = [0; 256];
        for &b in &data[start..end] {
            hist[usize::from(b)] += 1;
        }
        nlit = n;
    }
    let lit_bits = literal_prices(&hist, nlit);

    let mut cands = Vec::with_capacity(MAX_CANDIDATES);
    let mut i = 0;
    while i < n {
        let ip = start + i;
        if price[i] >= INF {
            m.insert(data, ip, end);
            i += 1;
            continue;
        }
        let lp = price[i] + lit_bits[usize::from(data[ip])];
        if lp < price[i + 1] {
            price[i + 1] = lp;
            plen[i + 1] = 1;
            poff[i + 1] = 0;
            prep[i + 1] = prep[i];
        }
        if ip + min_match <= end {
            let reps = prep[i];
            collect(m, data, ip, end, &reps, &mut cands);
            let (mut best_len, mut best_off) = (0, 0);
            for &(off, l) in &cands {
                if l > best_len {
                    (best_len, best_off) = (l, off);
                }
            }
            if best_len >= LONG_MATCH {
                let used = best_len.min(n - i);
                let np = price[i] + match_price(&reps, best_off, used);
                let j = i + used;
                if np < price[j] {
                    price[j] = np;
                    plen[j] = used as u32;
                    poff[j] = best_off;
                    prep[j] = push_rep(&reps, best_off);
                }
                for q in (ip..ip + 3).chain(ip + used - 3..ip + used) {
                    if q + 5 <= end {
                        m.insert(data, q, q + 5);
                    }
                }
                i = j;
                continue;
            }
            for &(off, l) in &cands {
                let mlen = l.min(n - i);
                if mlen < min_match {
                    continue;
                }
                // Try mlen and mlen - 1, then every length from
                // min_match + 8 down.
                let mut len = mlen;
                loop {
                    let np = price[i] + match_price(&reps, off, len);
                    let j = i + len;
                    if np < price[j] {
                        price[j] = np;
                        plen[j] = len as u32;
                        poff[j] = off;
                        prep[j] = push_rep(&reps, off);
                    }
                    if len > min_match + 8 && len < mlen {
                        len = min_match + 9;
                    }
                    if len <= min_match {
                        break;
                    }
                    len -= 1;
                }
            }
        }
        m.insert(data, ip, end);
        i += 1;
    }

    // Backtrack, then emit forward.
    let mut path = Vec::new();
    let mut cur = n;
    while cur > 0 {
        let l = plen[cur].max(1) as usize;
        path.push((l, poff[cur]));
        cur -= l;
    }
    let mut op = 0;
    let (mut pos, mut lit) = (start, start);
    for &(l, off) in path.iter().rev() {
        if off == 0 {
            pos += 1;
            continue;
        }
        let ll = pos - lit;
        let needed = 1 + if ll >= 15 { ll / 255 + 2 } else { 0 } + ll + 2 + (l / 255 + 2);
        if op + needed > out.len() {
            return Ok(None);
        }
        op = emit_seq(out, op, &data[lit..pos], l, off, offset_bytes, min_match);
        m.update_rep(off);
        pos += l;
        lit = pos;
    }
    let ll = end - lit;
    let needed = 1 + if ll >= 15 { ll / 255 + 2 } else { 0 } + ll;
    if op + needed > out.len() {
        return Ok(None);
    }
    Ok(Some(emit_seq(
        out,
        op,
        &data[lit..end],
        0,
        0,
        offset_bytes,
        min_match,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_follow_the_c_rounding() {
        let mut hist = [0u32; 256];
        hist[0] = 3;
        hist[1] = 1;
        let bits = literal_prices(&hist, 4);
        // ratio 4/3 -> 0 bits -> clamp 2 -> (6*2+16)/8 = 3; ratio 4 -> 2 bits.
        assert_eq!((bits[0], bits[1], bits[2]), (3, 3, 14));
        let reps = [5, 9, 0];
        assert_eq!(match_price(&reps, 9, 4), 10);
        assert_eq!(match_price(&reps, 1024, 20), 8 + 6 + 10 + 8);
        assert_eq!(push_rep(&reps, 5), reps);
        assert_eq!(push_rep(&reps, 7), [7, 5, 9]);
    }
}
