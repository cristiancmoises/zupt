// SPDX-License-Identifier: AGPL-3.0-or-later
// Byte prediction from src/zupt_predict.c, copyright 2025-2026 Cristian Cezar Moisés.
use super::encode::compress_with_prefix;
use std::io;
use zeroize::Zeroizing;

fn table(input: &[u8]) -> io::Result<Zeroizing<[u8; 256]>> {
    let mut counts = Zeroizing::new(Vec::new());
    counts.try_reserve_exact(256)?;
    counts.resize(256, [0u16; 256]);
    let mut previous = 0;
    for &byte in input {
        let count = &mut counts[previous][usize::from(byte)];
        *count = count.saturating_add(1);
        previous = usize::from(byte);
    }

    let mut prediction = Zeroizing::new([0; 256]);
    for (value, row) in prediction.iter_mut().zip(counts.iter()) {
        // C keeps the lowest byte on a tie, including saturated counters.
        for (byte, &count) in row.iter().enumerate() {
            if count > row[usize::from(*value)] {
                *value = byte as u8;
            }
        }
    }
    Ok(prediction)
}

fn transform<'a>(input: &'a [u8], table: &'a [u8; 256]) -> impl Iterator<Item = u8> + 'a {
    let mut previous = 0;
    input.iter().map(move |&byte| {
        let encoded = byte ^ table[previous];
        previous = usize::from(byte);
        encoded
    })
}

fn entropy(bytes: impl Iterator<Item = u8>, size: usize) -> f32 {
    let mut counts = [0u32; 256];
    for byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    counts.into_iter().filter(|&n| n != 0).fold(0.0, |h, n| {
        let p = n as f32 / size as f32;
        h - p * p.log2()
    })
}

fn prediction(input: &[u8]) -> io::Result<Option<Zeroizing<[u8; 256]>>> {
    if input.len() <= 256 {
        return Ok(None);
    }
    let sample = &input[..input.len().min(4096)];
    let original = entropy(sample.iter().copied(), sample.len());
    if original < 0.1 {
        return Ok(None);
    }
    let sampled = table(sample)?;
    let encoded = entropy(transform(sample, &sampled), sample.len());
    if (original - encoded) / original <= 0.03 {
        return Ok(None);
    }
    if sample.len() == input.len() {
        Ok(Some(sampled))
    } else {
        table(input).map(Some)
    }
}

pub(crate) fn compress(input: &[u8], level: u8) -> io::Result<Option<Vec<u8>>> {
    if let Some(table) = prediction(input)? {
        let mut prefix = Zeroizing::new([1u8; 257]);
        prefix[1..].copy_from_slice(table.as_slice());
        let mut encoded = Zeroizing::new(Vec::new());
        encoded.try_reserve_exact(input.len())?;
        encoded.extend(transform(input, &table));
        if let Some(payload) = compress_with_prefix(&encoded, level, prefix.as_slice())? {
            return Ok(Some(payload));
        }
    }
    // The table counts towards the size limit. Try ordinary LZH before STORE.
    compress_with_prefix(input, level, &[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_successor_counts_keep_the_lower_byte() {
        let mut data = [42, 9].repeat(65535);
        data.extend([42, 10].repeat(70000));
        let pred = table(&data).unwrap();
        assert_eq!(pred[0], 42);
        assert_eq!(pred[42], 9);
        assert_eq!(pred[9], 42);
        assert_eq!(pred[255], 0);
    }

    #[test]
    fn full_block_table_can_differ_from_the_sample() {
        let mut data = [1, 2].repeat(2048);
        data.extend([1, 3].repeat(8192));
        assert_eq!(prediction(&data).unwrap().unwrap()[1], 3);
        assert!(prediction(&data[..256]).unwrap().is_none());
        assert!(prediction(&data[..257]).unwrap().is_some());
        assert_eq!(compress(&data[..257], 7).unwrap().unwrap()[0], 0);
    }
}
