// SPDX-License-Identifier: AGPL-3.0-or-later
// Solid DATA layout from src/zupt_format.c, copyright 2025-2026 Cristian Cezar Moisés.
//! Bounded-memory reading of plaintext solid archives.
use crate::{
    checksum::Xxh64,
    index::{read_block, Entry, Frame},
    invalid, UnverifiedMetadata,
};
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

const MAX_BLOCK: usize = 256 * 1024 * 1024;
pub(super) const MAX_SOLID_SIZE: u64 = 4 * 1024 * 1024 * 1024;

pub(super) fn checked_size(entries: &[Entry]) -> io::Result<u64> {
    let mut total_size = 0u64;
    for entry in entries {
        if entry.first_block != total_size {
            return Err(invalid("solid member logical offset mismatch"));
        }
        total_size = total_size
            .checked_add(entry.original_size)
            .ok_or_else(|| invalid("solid stream size overflow"))?;
    }
    if total_size > MAX_SOLID_SIZE {
        return Err(invalid("solid stream exceeds C verifier size limit"));
    }
    Ok(total_size)
}

/// Verify the concatenated DATA stream and report each member's content hash.
/// The index is expected to have already passed structural validation.
pub(super) fn verify(
    input: &mut (impl Read + Seek),
    meta: &UnverifiedMetadata,
    entries: &[Entry],
    report: &mut impl FnMut(&str, io::Result<()>),
) -> io::Result<()> {
    stream(
        input,
        meta,
        entries,
        |_| Ok(io::sink()),
        |entry, result| {
            report(&entry.path, result);
            Ok(())
        },
    )
}

/// Split decoded blocks at logical member boundaries. A writer stays open only
/// for the current member, even when adjacent members share a compressed block.
pub(super) fn stream<W: Write>(
    input: &mut (impl Read + Seek),
    meta: &UnverifiedMetadata,
    entries: &[Entry],
    open: impl FnMut(&Entry) -> io::Result<W>,
    finish: impl FnMut(&Entry, io::Result<()>) -> io::Result<()>,
) -> io::Result<()> {
    stream_with_key(input, meta, entries, open, finish, None)
}

pub(super) fn stream_with_key<W: Write>(
    input: &mut (impl Read + Seek),
    meta: &UnverifiedMetadata,
    entries: &[Entry],
    mut open: impl FnMut(&Entry) -> io::Result<W>,
    mut finish: impl FnMut(&Entry, io::Result<()>) -> io::Result<()>,
    key: Option<&crate::password::EncryptedBlocks>,
) -> io::Result<()> {
    if meta.flags & 2 == 0 || meta.flags & (64 | 128) != 0 || (meta.flags & 1 != 0 && key.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "solid verifier requires a plaintext regular-file archive",
        ));
    }

    let total_size = checked_size(entries)?;

    let data_end = if meta.comment_offset != 0 {
        meta.comment_offset
    } else {
        meta.index_offset
    };
    let mut position = key.map_or(64, |key| key.body_start);
    if position > data_end || data_end > meta.index_offset {
        return Err(invalid("invalid solid stream metadata boundaries"));
    }

    let mut block = Zeroizing::new(Vec::new());
    let mut consumed = 0;
    let mut remaining_size = total_size;
    let mut data_blocks = 0u64;
    for entry in entries {
        let mut out = open(entry)?;
        let mut hash = Xxh64::new(0);
        let mut remaining = entry.original_size;
        while remaining != 0 {
            if consumed == block.len() {
                let raw_limit = remaining_size.min(MAX_BLOCK as u64) as usize;
                drop(block);
                let frame = Frame::Data {
                    allow_compression: true,
                };
                block = match key {
                    Some(key) => key
                        .read_block(
                            input,
                            position,
                            data_end,
                            frame,
                            (raw_limit, MAX_BLOCK + key.package_overhead()),
                            (1 << 32) | data_blocks,
                        )?
                        .decode_private()?,
                    None => Zeroizing::new(
                        read_block(input, position, data_end, frame, raw_limit, MAX_BLOCK)?.0,
                    ),
                };
                position = input.stream_position()?;
                data_blocks += 1;
                consumed = 0;
            }
            let count = remaining.min((block.len() - consumed) as u64) as usize;
            let bytes = &block[consumed..consumed + count];
            out.write_all(bytes)?;
            hash.update(bytes);
            consumed += count;
            remaining -= count as u64;
            remaining_size -= count as u64;
        }
        // The C writer uses zero as the hash of an empty member.
        let checksum = if entry.original_size == 0 {
            0
        } else {
            hash.digest()
        };
        let result = if checksum == entry.content_hash {
            out.flush()
        } else {
            Err(invalid("solid member content hash mismatch"))
        };
        finish(entry, result)?;
    }
    if position != data_end || consumed != block.len() {
        return Err(invalid("solid stream size or member boundaries mismatch"));
    }

    // The reference writer and verifier count the INDEX block along with DATA
    // and the optional COMMENT block.
    let metadata_blocks = 1u64 + u64::from(meta.comment_offset != 0);
    if meta.total_blocks < metadata_blocks || data_blocks != meta.total_blocks - metadata_blocks {
        return Err(invalid("solid archive block count mismatch"));
    }

    // Leave the stream at the end of DATA, matching the reference verifier.
    input.seek(SeekFrom::Start(data_end))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::xxh64;
    use std::io::Cursor;

    fn metadata(data_end: u64, total_blocks: u64) -> UnverifiedMetadata {
        UnverifiedMetadata {
            minor_version: 0,
            flags: 2,
            creation_time: 0,
            archive_id: [0; 16],
            encryption_header_offset: 0,
            comment_offset: 0,
            index_offset: data_end,
            total_blocks,
            archive_checksum: data_end,
            integrity_trailer: None,
        }
    }

    fn data_block(bytes: &[u8]) -> Vec<u8> {
        let mut frame = vec![0xbb, 1, 0, 0, 0, 0, 0, bytes.len() as u8, bytes.len() as u8];
        frame.extend(xxh64(bytes).to_le_bytes());
        frame.extend(bytes);
        frame
    }

    fn entry(path: &str, bytes: &[u8], first: u64) -> Entry {
        Entry {
            path: path.into(),
            original_size: bytes.len() as u64,
            compressed_size: 0,
            modified: 0,
            content_hash: xxh64(bytes),
            first_block: first,
            blocks: 0,
            attributes: 0,
        }
    }

    #[test]
    fn hashes_members_across_data_block_boundaries() {
        let mut archive = vec![0; 64];
        archive.extend(data_block(b"abc"));
        archive.extend(data_block(b"defg"));
        let end = archive.len() as u64;
        let entries = [entry("a", b"abcd", 0), entry("b", b"efg", 4)];
        let mut reports = Vec::new();
        verify(
            &mut Cursor::new(archive),
            &metadata(end, 3),
            &entries,
            &mut |path, result| reports.push((path.to_owned(), result.is_ok())),
        )
        .unwrap();
        assert_eq!(reports, [("a".into(), true), ("b".into(), true)]);
    }

    #[test]
    fn rejects_size_and_block_count_mismatches() {
        let mut archive = vec![0; 64];
        archive.extend(data_block(b"abc"));
        let end = archive.len() as u64;
        let entries = [entry("a", b"abc", 0)];
        let mut report = |_: &str, _: io::Result<()>| {};
        assert!(verify(
            &mut Cursor::new(archive.clone()),
            &metadata(end, 1),
            &entries,
            &mut report
        )
        .is_err());
        assert!(verify(
            &mut Cursor::new(archive),
            &metadata(end, 2),
            &entries,
            &mut report
        )
        .is_ok());
    }

    #[test]
    fn accepts_comment_between_data_and_index_and_counts_it() {
        let mut archive = vec![0; 64];
        archive.extend(data_block(b"abc"));
        let comment_offset = archive.len() as u64;
        let comment = data_block(b"note");
        archive.extend(comment);
        let index_offset = archive.len() as u64;
        let entry = entry("a", b"abc", 0);
        let mut meta = metadata(index_offset, 3);
        meta.comment_offset = comment_offset;
        let mut report = |_: &str, _: io::Result<()>| {};
        assert!(verify(&mut Cursor::new(archive), &meta, &[entry], &mut report).is_ok());
    }

    #[test]
    fn reports_content_hash_failure_without_unbounded_buffering() {
        let mut archive = vec![0; 64];
        archive.extend(data_block(b"abc"));
        let end = archive.len() as u64;
        let mut entry = entry("a", b"abc", 0);
        entry.content_hash ^= 1;
        let mut ok = None;
        verify(
            &mut Cursor::new(archive),
            &metadata(end, 2),
            &[entry],
            &mut |_, result| ok = Some(result.is_ok()),
        )
        .unwrap();
        assert_eq!(ok, Some(false));
    }
}
