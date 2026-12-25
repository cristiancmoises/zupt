// SPDX-License-Identifier: GPL-3.0-or-later
// VaptVupt frames from the vendored VaptVupt Codec 3.0.0 Rust encoder.
use std::io;
use vaptvupt_encoder::{Error, Filter, Mode, Options};
use zeroize::Zeroizing;

/// The level bands and options of the 5.2.10 `vvz_compress` wrapper.
fn options(level: u8) -> Options {
    let (mode, filter) = match level {
        0..=2 => (Mode::Fast, Filter::None),
        3..=7 => (Mode::Balanced, Filter::Auto),
        _ => (Mode::Extreme, Filter::Auto),
    };
    // The ZUPT block checksum and MAC cover the data, so frames carry no footer.
    Options {
        mode,
        filter,
        checksum: false,
        ..Options::default()
    }
}

/// Return a VaptVupt frame only when it saves archive space.
pub(super) fn compress(input: &[u8], level: u8) -> io::Result<Option<Vec<u8>>> {
    let Some(bound) = vaptvupt_encoder::compress_bound(input.len()) else {
        return Ok(None);
    };
    let mut frame = Zeroizing::new(Vec::new());
    frame.try_reserve_exact(bound)?;
    frame.resize(bound, 0);
    let len = match vaptvupt_encoder::compress(input, &mut frame, &options(level)) {
        Ok(len) => len,
        Err(Error::OutOfMemory) => return Err(io::ErrorKind::OutOfMemory.into()),
        // Larger than one frame can hold: STORE is the safe fallback.
        Err(Error::Overflow) => return Ok(None),
        Err(Error::Param) => return Err(io::Error::other("invalid VaptVupt options")),
    };
    if len >= input.len() {
        return Ok(None);
    }
    frame.truncate(len);
    // As in 5.2.10, a frame is accepted only after ZUPT's own decoder reads
    // its wire bytes back to the complete block. STORE is the safe fallback.
    let verified = crate::vv::decode(&frame, input.len())
        .map(Zeroizing::new)
        .is_ok_and(|decoded| decoded.as_slice() == input);
    Ok(verified.then(|| std::mem::take(&mut *frame)))
}

#[cfg(test)]
mod tests {
    use super::compress;

    // Deterministic word-like text, where entropy coding matters.
    fn text() -> Vec<u8> {
        const WORDS: [&str; 16] = [
            "archive", "backup", "the", "of", "vault", "restore", "and", "key", "data", "block",
            "a", "to", "file", "with", "secure", "frame",
        ];
        let mut state = 0x2545_f491u32;
        let mut out = Vec::new();
        while out.len() < 256 * 1024 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            out.extend_from_slice(WORDS[(state >> 16) as usize % WORDS.len()].as_bytes());
            out.push(if state.is_multiple_of(11) {
                b'\n'
            } else {
                b' '
            });
        }
        out
    }

    #[test]
    fn levels_select_the_native_modes_without_a_frame_footer() {
        let input = text();
        for (level, mode) in [(1, 0), (2, 0), (3, 1), (7, 1), (8, 2), (9, 2)] {
            let frame = compress(&input, level).unwrap().unwrap();
            assert_eq!(frame[..4], 0x5656_0100u32.to_le_bytes());
            assert_eq!(frame[5] & 1, 0, "level {level} wrote a frame checksum");
            assert_eq!(frame[6], mode, "level {level} mode hint");
            assert_eq!(crate::vv::decode(&frame, input.len()).unwrap(), input);
        }
    }

    // 5.2.11 shipped a plain-token encoder for every level. Entropy coding
    // and the optimal parse must make the higher levels clearly smaller.
    #[test]
    fn entropy_levels_compress_text_better_than_plain_tokens() {
        let input = text();
        let fast = compress(&input, 1).unwrap().unwrap().len();
        let balanced = compress(&input, 7).unwrap().unwrap().len();
        let extreme = compress(&input, 9).unwrap().unwrap().len();
        assert!(
            balanced * 10 < fast * 8,
            "balanced {balanced} vs fast {fast}"
        );
        assert!(
            extreme <= balanced,
            "extreme {extreme} vs balanced {balanced}"
        );
    }

    #[test]
    fn incompressible_and_tiny_blocks_fall_back_to_store() {
        let mut state = 7u64;
        let random: Vec<u8> = (0..65536)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        for level in [1, 7, 9] {
            assert!(compress(&random, level).unwrap().is_none());
            assert!(compress(b"abc", level).unwrap().is_none());
            assert!(compress(&[], level).unwrap().is_none());
        }
    }
}
