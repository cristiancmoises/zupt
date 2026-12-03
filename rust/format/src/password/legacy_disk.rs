// SPDX-License-Identifier: AGPL-3.0-or-later
//! v5.2.1 stored disk dedup offsets in plaintext. Its DATA packages use their
//! physical block numbers, including reference frames in the sequence count.
use super::PasswordKeyring;
use crate::{
    index::{fixed, varint, Entry, Frame},
    invalid,
};
use std::io::{self, Read, Seek, SeekFrom};
use zeroize::Zeroizing;

const LIMIT: usize = 256 << 20;
const DATA: Frame = Frame::Data {
    allow_compression: true,
};

pub(crate) fn visit_legacy_disk(
    input: &mut (impl Read + Seek),
    entry: &Entry,
    end: u64,
    key: &PasswordKeyring,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    if key.metadata().flags != 0xc1
        || key.metadata().integrity_trailer.is_none()
        || entry.first_block != key.body_start
        || end != key.metadata().index_offset
    {
        return Err(invalid("unsupported legacy encrypted disk profile"));
    }
    let mut position = entry.first_block;
    let mut raw_left = entry.original_size;
    let mut stored_left = entry.compressed_size;
    // Each previously validated frame contributes one offset. Its index in this
    // sorted table is its physical sequence number. Never treat an archive
    // offset as sufficient evidence of a frame boundary or allocate the full
    // table up front from an untrusted index count.
    if entry.blocks as u64 > (LIMIT / size_of::<u64>()) as u64 {
        return Err(invalid("legacy disk reference map exceeds 256 MiB"));
    }
    let mut starts: Vec<u64> = Vec::new();
    for sequence in 0..entry.blocks {
        let remaining = end
            .checked_sub(position)
            .ok_or_else(|| invalid("invalid legacy disk extent"))?;
        input.seek(SeekFrom::Start(position))?;
        let mut frame = input.take(remaining);
        let tag = fixed::<3>(&mut frame)?;
        let (block, charged_size, resume) = match tag {
            [0xbb, 1, 0] => {
                let block = key.read_block(
                    frame.into_inner(),
                    position,
                    end,
                    DATA,
                    (
                        raw_left.min(LIMIT as u64) as usize,
                        stored_left.min((LIMIT + 48) as u64) as usize,
                    ),
                    u64::from(sequence),
                )?;
                let stored = block.stored as u64;
                (block, stored, input.stream_position()?)
            }
            [0xbb, 1, 4] => {
                if fixed::<4>(&mut frame)? != [0; 4] {
                    return Err(invalid("invalid legacy disk reference header"));
                }
                let raw = varint(&mut frame)?;
                if raw == 0
                    || raw > raw_left.min(LIMIT as u64)
                    || varint(&mut frame)? != 8
                    || stored_left < 8
                {
                    return Err(invalid("invalid legacy disk reference size"));
                }
                let checksum = u64::from_le_bytes(fixed(&mut frame)?);
                let target = u64::from_le_bytes(fixed(&mut frame)?);
                let input = frame.into_inner();
                let resume = input.stream_position()?;
                let previous = starts
                    .binary_search(&target)
                    .map_err(|_| invalid("unknown legacy disk reference target"))?;
                let target_end = starts.get(previous + 1).copied().unwrap_or(position);
                // DATA-only mode rejects references to another REF. The exact
                // target boundary limits even a second read of a mutable stream.
                let block = key.read_block(
                    input,
                    target,
                    target_end,
                    DATA,
                    (raw as usize, LIMIT + 48),
                    previous as u64,
                )?;
                if input.stream_position()? != target_end
                    || block.raw as u64 != raw
                    || block.checksum != checksum
                {
                    return Err(invalid("legacy disk reference does not match DATA"));
                }
                (block, 8, resume)
            }
            _ => return Err(invalid("invalid legacy disk frame type")),
        };
        let raw = block.raw;
        let data = Zeroizing::new(block.decode()?);
        if data.len() != raw {
            return Err(invalid("invalid legacy disk DATA size"));
        }
        raw_left = raw_left
            .checked_sub(raw as u64)
            .ok_or_else(|| invalid("legacy disk image exceeds declared size"))?;
        stored_left = stored_left
            .checked_sub(charged_size)
            .ok_or_else(|| invalid("legacy disk payload exceeds declared size"))?;
        starts.try_reserve(1)?;
        starts.push(position);
        consume(&data)?;
        position = resume;
    }
    if position != end || raw_left != 0 || stored_left != 0 {
        return Err(invalid("legacy disk image extent mismatch"));
    }
    // Old disk writers did not record a trustworthy chained image hash. The
    // DATA checksums and package MACs above protect individual data blocks.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::authenticate;
    use std::io::Cursor;

    #[test]
    fn historical_index_requires_explicit_access_and_refs_must_point_to_prior_data(
    ) -> io::Result<()> {
        // The repository fixture also runs through the independently built C CLI.
        let hex =
            include_str!("../../../../tests/fixtures/v5.2.1-encrypted-dedup-disk.zupt.hex").trim();
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        let bytes: Vec<u8> = pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut archive = Cursor::new(bytes);
        let key = authenticate(&mut archive, b"vaptvupt-5.2.1-fixture", 600_000)?;
        assert!(key.read_index(&mut archive).is_err());
        let limits = crate::LegacyDiskIntegrity {
            missing_content_hash: true,
            unauthenticated_index_and_refs: true,
        };
        let tested = key.test_archive(&mut archive, |_, status| assert!(status.is_ok()))?;
        assert_eq!(tested.passed, 1);
        assert_eq!(tested.legacy_disk_integrity, limits);
        assert!(!tested.legacy_without_trailer);
        let restored = crate::store::restore_with_password(&mut archive, |_| Ok(io::sink()), &key)?;
        assert_eq!(restored.files, 1);
        assert_eq!(restored.legacy_disk_integrity, limits);
        assert!(!restored.legacy_without_trailer);
        let image =
            crate::store::restore_disk_image(&mut archive, &mut io::sink(), false, Some(&key))?;
        assert_eq!(image.legacy_disk_integrity, limits);
        assert!(!image.legacy_without_trailer);
        let entries = key.read_unverified_legacy_disk_index(&mut archive)?;
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.path, "legacy-abbc.img");
        let mut values = Vec::new();
        visit_legacy_disk(
            &mut archive,
            entry,
            key.metadata().index_offset,
            &key,
            |data| {
                assert_eq!(data.len(), 65536);
                assert!(data.iter().all(|b| *b == data[0]));
                values.push(data[0]);
                Ok(())
            },
        )?;
        assert_eq!(values, b"ABBC");
        // An offset into a DATA payload, the REF itself, or a later DATA frame
        // can never designate an earlier, validated DATA block.
        for wrong in [271u64, 406, 433] {
            archive.get_mut()[425..433].copy_from_slice(&wrong.to_le_bytes());
            assert!(visit_legacy_disk(
                &mut archive,
                entry,
                key.metadata().index_offset,
                &key,
                |_| Ok(())
            )
            .is_err());
        }
        Ok(())
    }
}
