// SPDX-License-Identifier: AGPL-3.0-or-later
// Reference format and probe limits from src/zupt_dedup.c,
// copyright 2025-2026 Cristian Cezar Moisés.
use super::{write_data, Compression, Frames};
use crate::sha256;
use std::io::{self, Seek, Write};
use zeroize::Zeroize;

const MAX_SLOTS: usize = 2 * 1024 * 1024;
const MAX_PROBES: usize = 64;

pub(super) struct Index {
    // XXH64, SHA-256 prefix (two words), raw length, DATA offset and sequence.
    // Offset zero is free: all DATA starts after the 64-byte archive header.
    slots: Vec<[u64; 6]>,
    used: usize,
}

impl Index {
    pub(super) fn new(expected_blocks: u64) -> io::Result<Self> {
        let estimate = expected_blocks.min(MAX_SLOTS as u64) as usize;
        let capacity = (2 * estimate).next_power_of_two().clamp(4, MAX_SLOTS);
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity)?;
        slots.resize(capacity, [0; 6]);
        Ok(Self { slots, used: 0 })
    }

    fn slot(&self, key: &[u64; 4]) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let start = key[0] as usize & mask;
        (0..MAX_PROBES.min(self.slots.len()))
            .map(|i| (start + i) & mask)
            .find(|&i| self.slots[i][4] == 0 || self.slots[i][..4] == key[..])
    }

    pub(super) fn write(
        &mut self,
        frames: &mut Frames<'_, impl Write + Seek>,
        compression: Compression,
        chunk: &[u8],
        checksum: u64,
    ) -> io::Result<u64> {
        let [high, low] = sha256::prefix(chunk);
        let key = [checksum, high, low, chunk.len() as u64];
        if let Some(i) = self.slot(&key) {
            let target = self.slots[i][4];
            if target != 0 {
                let mut reference = [0; 16];
                reference[..8].copy_from_slice(&target.to_le_bytes());
                reference[8..].copy_from_slice(&self.slots[i][5].to_le_bytes());
                let len = if frames.encryption.is_some() { 16 } else { 8 };
                return frames.write(4, 0, chunk.len(), &reference[..len], checksum);
            }
            if self.used < self.slots.len() * 3 / 4 {
                let offset = frames.output.stream_position()?;
                let sequence = frames.sequence;
                let size = write_data(frames, compression, chunk, checksum)?;
                self.slots[i] = [checksum, high, low, chunk.len() as u64, offset, sequence];
                self.used += 1;
                return Ok(size);
            }
        }
        write_data(frames, compression, chunk, checksum)
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        // The fixed allocation never grows or moves stored fingerprints.
        self.slots.as_mut_slice().as_flattened_mut().zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn equal_fingerprints_still_require_matching_digests() {
        let mut index = Index::new(4).unwrap();
        let mut out = Cursor::new(vec![0; 64]);
        out.set_position(64);
        let mut frames = Frames {
            output: &mut out,
            encryption: None,
            sequence: 0,
        };
        let input = [b"abc", b"def", b"abc", b"def"];
        let mut starts = Vec::new();
        for chunk in input {
            starts.push(frames.output.position() as usize);
            index
                .write(&mut frames, Compression::Store, chunk, 42)
                .unwrap();
        }
        let wire = out.into_inner();
        assert_eq!(
            starts.iter().map(|i| wire[i + 2]).collect::<Vec<_>>(),
            [0, 0, 4, 4]
        );
        for (index, start) in starts[2..].iter().enumerate() {
            assert_eq!(
                &wire[start + 17..start + 25],
                &(starts[index] as u64).to_le_bytes()
            );
        }
    }

    #[test]
    fn full_table_keeps_old_targets_and_writes_new_data() {
        let mut index = Index::new(0).unwrap(); // Four slots, three usable.
        let mut out = Cursor::new(vec![0; 64]);
        out.set_position(64);
        let mut frames = Frames {
            output: &mut out,
            encryption: None,
            sequence: 0,
        };
        let mut kinds = Vec::new();
        for byte in [0, 1, 2, 3, 3, 0] {
            let start = frames.output.position() as usize;
            index
                .write(&mut frames, Compression::Store, &[byte], u64::from(byte))
                .unwrap();
            kinds.push(frames.output.get_ref()[start + 2]);
        }
        assert_eq!(kinds, [0, 0, 0, 0, 0, 4]);
    }
}
