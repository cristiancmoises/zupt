// SPDX-License-Identifier: AGPL-3.0-or-later
// DATA layout and content-hash chaining from src/zupt_format.c
// Copyright (c) 2025-2026 Cristian Cezar Moisés
//! Read members and restore file archives to caller-provided writers.
use crate::{
    checksum::seeded_xxh64,
    index::{check_restore_member_names, read_index_with_policy, Entry, Frame},
    invalid,
    verify::FlatExtents,
    UnverifiedMetadata,
};
use std::io::{self, Read, Seek, SeekFrom, Write};

mod parallel;
mod vault;
#[doc(hidden)]
pub use vault::serve_vault;

const MAX_BLOCK: usize = 256 * 1024 * 1024;
const MIN_FRAME_BYTES: u64 = 7 + 2 + 8 + 1;

/// Restore all regular members in index order and return the number flushed.
/// The index and all names are checked before the first call to `open`. Each
/// DATA block is checksummed before writing, and the complete member hash is
/// checked before flushing. Stage all outputs until this function succeeds:
/// any error can leave previously written bytes in the caller's writers.
pub fn restore_store<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
) -> io::Result<usize> {
    restore(input, open, false, 1, false, None).map(|result| result.files)
}

/// Restore supported plaintext flat, deduplicated and solid file archives.
/// As with `restore_store`, publish the staged files only after success.
pub fn restore_archive<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
) -> io::Result<usize> {
    restore_with_comment(input, open).map(|(count, _)| count)
}

/// Return the verified comment with the file count after all members restore.
pub fn restore_with_comment<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
) -> io::Result<(usize, crate::ArchiveComment)> {
    restore_with_threads(input, open, 1)
}

/// Restore flat archives using bounded concurrent decoding. Zero selects the
/// available CPUs. Publish caller-owned staged outputs only after success.
pub fn restore_with_threads<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
    threads: usize,
) -> io::Result<(usize, crate::ArchiveComment)> {
    restore_with_policy(input, open, threads, false).map(|result| (result.files, result.comment))
}

/// Restore outcome, including an explicitly accepted missing metadata trailer
/// and legacy disk integrity limitations. All checks available in the accepted
/// format remain required; a legacy disk may lack a whole-image hash.
pub struct RestoreSummary {
    pub files: usize,
    pub comment: crate::ArchiveComment,
    pub legacy_without_trailer: bool,
    pub legacy_disk_integrity: crate::LegacyDiskIntegrity,
}

/// Accept a missing integrity trailer only when the caller explicitly trusts
/// the legacy archive. A present trailer must always pass validation.
pub fn restore_with_policy<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
    threads: usize,
    allow_legacy: bool,
) -> io::Result<RestoreSummary> {
    restore(input, open, true, threads, allow_legacy, None)
}

/// Restore authenticated encrypted flat, solid or deduplicated files or disk
/// images. The keyring may come from password or native-recipient
/// authentication. Authenticate the keyring against this input first. Decoding
/// is sequential. Names, block MACs and member hashes are checked; publish
/// caller-owned staged outputs only after success. Errors can leave bytes in
/// the supplied writers. The exact v5.2.1 encrypted disk-dedup profile is
/// accepted with authenticated header/footer, but its plaintext INDEX and REF
/// relationships are unauthenticated and it has no full-image hash. The
/// `legacy_disk_integrity` field reports those limitations.
pub fn restore_with_password<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
    key: &crate::password::PasswordKeyring,
) -> io::Result<RestoreSummary> {
    restore_with_blocks(input, open, key)
}

/// Decode and authenticate encrypted file blocks. Legacy sources have no AIT.
pub fn restore_with_blocks<W: Write>(
    input: &mut (impl Read + Seek),
    open: impl FnMut(&Entry) -> io::Result<W>,
    key: &crate::password::EncryptedBlocks,
) -> io::Result<RestoreSummary> {
    restore(
        input,
        open,
        true,
        1,
        key.metadata().integrity_trailer.is_none(),
        Some(key),
    )
}

/// Restore a disk image after checking its single-entry disk index. Callers
/// must write to a private staging sink and publish only after this returns:
/// an error can occur after earlier verified blocks have been written.
/// Encrypted archives require a keyring already authenticated against `input`.
/// Archives without DISK_CONTENT_HASH require explicit compatibility mode,
/// except for the exact v5.2.1 encrypted disk-dedup profile after its
/// keyring authenticates the header and footer. That profile's plaintext
/// INDEX and REF relationships are not cryptographically authenticated and it
/// has no full-image hash; each resolved DATA package remains authenticated
/// and checksummed.
pub fn restore_disk_image(
    input: &mut (impl Read + Seek),
    sink: &mut impl Write,
    allow_legacy: bool,
    key: Option<&crate::password::PasswordKeyring>,
) -> io::Result<crate::writer::DiskImageSummary> {
    restore_disk_blocks(input, sink, allow_legacy, key.map(|key| &**key))
}

pub(crate) fn restore_disk_blocks(
    input: &mut (impl Read + Seek),
    sink: &mut impl Write,
    allow_legacy: bool,
    key: Option<&crate::password::EncryptedBlocks>,
) -> io::Result<crate::writer::DiskImageSummary> {
    let plaintext;
    let (meta, entries, comment) = if let Some(key) = key {
        if key.metadata().flags == (1 | 64 | 128) {
            (
                key.metadata(),
                key.read_unverified_legacy_disk_index(input)?,
                crate::ArchiveComment::default(),
            )
        } else {
            let (entries, comment) = key.read_index_and_comment(input)?;
            (key.metadata(), entries, comment)
        }
    } else {
        plaintext = crate::index::read_index_and_comment(input, allow_legacy)?;
        (&plaintext.metadata, plaintext.entries, plaintext.comment)
    };
    check_disk_index_extent(input, meta)?;
    if !comment.as_bytes().is_empty() || meta.comment_offset != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "disk image archive comments are unsupported",
        ));
    }
    check_disk_index(meta, &entries, key.is_some(), allow_legacy)?;
    let entry = &entries[0];
    let end = validate_disk_entry_extent(meta, entry, key)?;
    let verify_hash = meta.flags & 2048 != 0;
    restore_disk_payload(input, meta, entry, end, verify_hash, key, sink)?;
    Ok(crate::writer::DiskImageSummary {
        name: entry.path.clone(),
        size: entry.original_size,
        content_hash: entry.content_hash,
        blocks: entry.blocks,
        legacy_disk_integrity: meta.legacy_disk_integrity(),
        legacy_without_trailer: meta.integrity_trailer.is_none(),
    })
}

fn check_disk_index(
    meta: &UnverifiedMetadata,
    entries: &[Entry],
    authenticated: bool,
    allow_legacy: bool,
) -> io::Result<()> {
    let has_hash = meta.flags & 2048 != 0;
    let mut allowed = 64 | 2048 | 128 | 4 | 16;
    if authenticated {
        allowed |= 1 | 8 | 256 | 512 | 1024 | crate::password::v17::FLAG;
    }
    if meta.flags & 64 == 0
        || meta.flags & !allowed != 0
        || (!authenticated && meta.encryption_header_offset != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported disk image archive flags",
        ));
    }
    let authenticated_legacy_disk =
        authenticated && meta.flags == (1 | 64 | 128) && meta.integrity_trailer.is_some();
    if !has_hash && !allow_legacy && !authenticated_legacy_disk {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "legacy disk image lacks full-image content hash",
        ));
    }
    if authenticated {
        if meta.flags & 128 != 0 && meta.flags & 1024 == 0 {
            // The one historical C disk-dedup format is handled by its
            // bounded compatibility path. Other unauthenticated references
            // remain unsupported by the ordinary archive reader.
            if !authenticated_legacy_disk {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "legacy encrypted disk dedup references are unsupported",
                ));
            }
        }
        if meta.flags & (512 | 256) != (512 | 256)
            && meta.flags & 128 != 0
            && meta.flags & 1024 != 0
        {
            return Err(invalid(
                "authenticated disk dedup requires sequence and preface binding",
            ));
        }
    }
    if entries.len() != 1 {
        return Err(invalid("disk image archive must contain exactly one entry"));
    }
    let entry = &entries[0];
    crate::writer::validate_disk_image_name(&entry.path)
        .map_err(|_| invalid("invalid disk image basename"))?;
    if entry.original_size == 0 || entry.blocks == 0 || u64::from(entry.blocks) != meta.total_blocks
    {
        return Err(invalid("invalid disk image size or block count"));
    }
    if !matches!(entry.attributes & !0o7777, 0 | 0o100000) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "disk image index entry is not regular",
        ));
    }
    Ok(())
}

fn check_disk_index_extent(
    input: &mut (impl Read + Seek),
    meta: &UnverifiedMetadata,
) -> io::Result<()> {
    let index_end = input.stream_position()?;
    let tail = if meta.integrity_trailer.is_some() {
        64
    } else {
        32
    };
    let footer_start = input.seek(SeekFrom::End(-tail))?;
    if index_end != footer_start {
        return Err(invalid("disk image index does not end at footer"));
    }
    Ok(())
}

fn validate_disk_entry_extent(
    meta: &UnverifiedMetadata,
    entry: &Entry,
    key: Option<&crate::password::EncryptedBlocks>,
) -> io::Result<u64> {
    let extents = FlatExtents::new(meta, std::slice::from_ref(entry))?;
    let end = extents.end_for(entry)?;
    let start = key.map_or(64, |key| key.body_start);
    if entry.first_block != start || start >= end {
        return Err(invalid("invalid disk image data extent"));
    }
    let span = end - start;
    if u64::from(entry.blocks) > span / MIN_FRAME_BYTES
        || entry.compressed_size > span - u64::from(entry.blocks) * (MIN_FRAME_BYTES - 1)
    {
        return Err(invalid("disk image encoded size exceeds data extent"));
    }
    Ok(end)
}

fn restore_disk_payload(
    input: &mut (impl Read + Seek),
    meta: &UnverifiedMetadata,
    entry: &Entry,
    end: u64,
    verify_hash: bool,
    key: Option<&crate::password::EncryptedBlocks>,
    sink: &mut impl Write,
) -> io::Result<()> {
    if let Some(key) = key.filter(|_| meta.flags == (1 | 64 | 128)) {
        crate::password::visit_legacy_disk(input, entry, end, key, |bytes| sink.write_all(bytes))?;
    } else {
        let frame = if meta.flags & 128 != 0 {
            Frame::DedupData
        } else {
            Frame::Data {
                allow_compression: true,
            }
        };
        visit_with_pool_hash(
            input,
            entry,
            VisitContext {
                end,
                frame,
                pool: None,
                key: key.map(|key| (key, 0)),
                verify_hash,
            },
            |bytes| sink.write_all(bytes),
        )?;
    }
    if input.stream_position()? != meta.index_offset {
        return Err(invalid("disk image data does not end at index"));
    }
    sink.flush()
}

fn restore<W: Write>(
    input: &mut (impl Read + Seek),
    mut open: impl FnMut(&Entry) -> io::Result<W>,
    allow_compression: bool,
    threads: usize,
    allow_legacy: bool,
    key: Option<&crate::password::EncryptedBlocks>,
) -> io::Result<RestoreSummary> {
    let plaintext;
    let (meta, mut entries, comment) = if let Some(key) = key {
        if key.metadata().flags == (1 | 64 | 128) {
            (
                key.metadata(),
                key.read_unverified_legacy_disk_index(input)?,
                crate::ArchiveComment::default(),
            )
        } else {
            let (entries, comment) = key.read_index_and_comment(input)?;
            (key.metadata(), entries, comment)
        }
    } else {
        plaintext = crate::index::read_index_and_comment(input, allow_legacy)?;
        (&plaintext.metadata, plaintext.entries, plaintext.comment)
    };
    if meta.flags & 64 != 0 {
        if !allow_compression {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "disk images are unsupported by the STORE-only restore API",
            ));
        }
        check_disk_index_extent(input, meta)?;
        if !comment.as_bytes().is_empty() || meta.comment_offset != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "disk image archive comments are unsupported",
            ));
        }
        check_disk_index(meta, &entries, key.is_some(), allow_legacy)?;
        let entry = &entries[0];
        let end = validate_disk_entry_extent(meta, entry, key)?;
        let mut out = open(entry)?;
        restore_disk_payload(
            input,
            meta,
            entry,
            end,
            meta.flags & 2048 != 0,
            key,
            &mut out,
        )?;
        return Ok(RestoreSummary {
            files: 1,
            comment,
            legacy_without_trailer: meta.integrity_trailer.is_none(),
            legacy_disk_integrity: meta.legacy_disk_integrity(),
        });
    }
    check_restore_index(meta, &mut entries, allow_compression, key.is_some())?;
    let result = RestoreSummary {
        files: entries.len(),
        comment,
        legacy_without_trailer: meta.integrity_trailer.is_none(),
        legacy_disk_integrity: meta.legacy_disk_integrity(),
    };
    if meta.flags & 2 != 0 {
        crate::solid::stream_with_key(input, meta, &entries, open, |_, result| result, key)?;
        return Ok(result);
    }
    let frame = if meta.flags & 128 != 0 {
        Frame::DedupData
    } else {
        Frame::Data { allow_compression }
    };
    let pool = if key.is_none() && meta.flags & 128 == 0 {
        parallel::Pool::start(threads)
    } else {
        None
    };
    let extents = FlatExtents::new(meta, &entries)?;
    for (number, entry) in entries.iter().enumerate() {
        let end = extents.end_for(entry)?;
        let mut out = open(entry)?;
        visit_with_pool_hash(
            input,
            entry,
            VisitContext {
                end,
                frame,
                pool: pool.as_ref(),
                key: key.map(|key| (key, ((number + 1) as u64) << 32)),
                verify_hash: true,
            },
            |data| out.write_all(data),
        )?;
        out.flush()?;
    }
    Ok(result)
}

fn check_restore_index(
    meta: &UnverifiedMetadata,
    entries: &mut [Entry],
    allow_compression: bool,
    authenticated: bool,
) -> io::Result<()> {
    check_file_index(meta, entries, allow_compression, authenticated)?;
    for entry in entries {
        if entry.path.contains('\\') {
            entry.path = entry.path.replace('\\', "/");
        }
    }
    Ok(())
}

fn check_file_index(
    meta: &UnverifiedMetadata,
    entries: &[Entry],
    allow_compression: bool,
    authenticated: bool,
) -> io::Result<()> {
    // Flat plaintext files may carry the informational MULTITHREADED and FORMAT_STABLE flags.
    let mut allowed_flags = if allow_compression {
        2 | 4 | 16 | 128
    } else {
        4 | 16
    };
    if authenticated {
        allowed_flags |= 1 | 8 | 256 | 512 | 1024 | crate::password::v17::FLAG;
        if meta.flags & 128 != 0 && meta.flags & 1024 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy encrypted dedup references lack authentication",
            ));
        }
    }
    if meta.flags & !allowed_flags != 0 || (!authenticated && meta.encryption_header_offset != 0) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported archive flags for file restore",
        ));
    }
    check_restore_member_names(entries.iter().map(|entry| entry.path.as_str()))?;
    if meta.comment_offset != 0 && meta.comment_offset >= meta.index_offset {
        return Err(invalid("comment must precede the index"));
    }
    // The flat C writer counts DATA frames and the optional COMMENT.
    let mut blocks = u64::from(meta.comment_offset != 0);
    for entry in entries.iter() {
        // C normally stores permissions alone. Also accept an explicit regular-file type.
        if !matches!(entry.attributes & !0o7777, 0 | 0o100000) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "archive member is not a regular file",
            ));
        }
        blocks += u64::from(entry.blocks); // entry count and per-entry blocks are bounded by the parser
    }
    if meta.flags & 2 == 0 && blocks != meta.total_blocks {
        return Err(invalid("archive block count mismatch"));
    }
    Ok(())
}

/// Return bytes only after every DATA checksum, file size and chained content
/// hash match. `max_bytes` bounds the returned member, excluding temporary
/// index and block storage. This API supports plaintext, non-solid file archives.
pub fn read_store_entry(
    input: &mut (impl Read + Seek),
    name: &str,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    read_member(input, name, max_bytes, false)
}

/// Decode regular plaintext entries containing STORE, LZ, LZH, LZHP or VaptVupt DATA blocks
/// (RAW, RLE, LZ tokens, Huffman ('H'), ANS literals ('A'/'I'/'C') or 'S'/'T' sequences with optional x86 or AArch64 BCJ filtering).
/// Verify block checksums and the complete member hash before returning bytes.
/// The caller's byte limit applies to the decoded member.
pub fn read_entry(
    input: &mut (impl Read + Seek),
    name: &str,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    read_member(input, name, max_bytes, true)
}

fn read_member(
    input: &mut (impl Read + Seek),
    name: &str,
    max_bytes: usize,
    allow_compression: bool,
) -> io::Result<Vec<u8>> {
    let (meta, entries) = read_index_with_policy(input, false)?;
    if meta.flags & (2 | 64 | 128) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "solid, disk and deduplicated archives are unsupported",
        ));
    }
    let entry = entries
        .iter()
        .find(|e| e.path == name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "archive member not found"))?;
    let start = entry.first_block;
    let mut end = meta.index_offset;
    if meta.comment_offset >= start && meta.comment_offset != 0 {
        end = end.min(meta.comment_offset);
    }
    for other in &entries {
        if other.first_block > start {
            end = end.min(other.first_block);
        } else if other.first_block == start
            && other.blocks != 0
            && entry.blocks != 0
            && other.path != entry.path
        {
            return Err(invalid("overlapping file entries"));
        }
    }
    if u64::from(entry.blocks) > meta.total_blocks {
        return Err(invalid("file block count exceeds archive block count"));
    }
    read_payload(input, entry, end, max_bytes, allow_compression)
}

fn read_payload(
    input: &mut (impl Read + Seek),
    entry: &Entry,
    end: u64,
    max_bytes: usize,
    allow_compression: bool,
) -> io::Result<Vec<u8>> {
    let size = usize::try_from(entry.original_size)
        .ok()
        .filter(|&v| v <= max_bytes)
        .ok_or_else(|| invalid("archive member exceeds caller's size limit"))?;
    let mut output = Vec::new();
    visit_payload(
        input,
        entry,
        end,
        Frame::Data { allow_compression },
        |data| {
            let needed = output.len() + data.len();
            if needed > output.capacity() {
                let capacity = needed.max(output.capacity().saturating_mul(2)).min(size);
                output.try_reserve_exact(capacity - output.len())?;
            }
            output.extend_from_slice(data);
            Ok(())
        },
    )?;
    Ok(output)
}

pub(super) fn visit_payload(
    input: &mut (impl Read + Seek),
    entry: &Entry,
    end: u64,
    frame: Frame,
    consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    visit_with_pool_hash(
        input,
        entry,
        VisitContext {
            end,
            frame,
            pool: None,
            key: None,
            verify_hash: true,
        },
        consume,
    )
}

pub(super) fn visit_authenticated(
    input: &mut (impl Read + Seek),
    entry: &Entry,
    end: u64,
    key: &crate::password::EncryptedBlocks,
    prefix: u64,
    consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    visit_with_pool_hash(
        input,
        entry,
        VisitContext {
            end,
            frame: if key.metadata().flags & 128 != 0 {
                Frame::DedupData
            } else {
                Frame::Data {
                    allow_compression: true,
                }
            },
            pool: None,
            key: Some((key, prefix)),
            verify_hash: true,
        },
        consume,
    )
}

struct VisitContext<'a> {
    end: u64,
    frame: Frame,
    pool: Option<&'a parallel::Pool>,
    key: Option<(&'a crate::password::EncryptedBlocks, u64)>,
    verify_hash: bool,
}

fn visit_with_pool_hash(
    input: &mut (impl Read + Seek),
    entry: &Entry,
    context: VisitContext<'_>,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let VisitContext {
        end,
        frame,
        pool,
        key,
        verify_hash,
    } = context;
    let start = entry.first_block;
    if start < 64
        || start > end
        || u64::from(entry.blocks) > (end - start) / MIN_FRAME_BYTES
        || (entry.blocks == 0) != (entry.original_size == 0)
    {
        return Err(invalid("inconsistent file extent"));
    }
    if matches!(
        frame,
        Frame::Data {
            allow_compression: false
        }
    ) && entry.compressed_size != entry.original_size
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "archive member is not entirely stored",
        ));
    }
    if entry.compressed_size > (end - start) - u64::from(entry.blocks) * (MIN_FRAME_BYTES - 1) {
        return Err(invalid("encoded size exceeds file extent"));
    }
    let mut raw_left = entry.original_size;
    let mut stored_left = entry.compressed_size;
    let mut position = start;
    let mut hash = 0;
    let mut decoded_left = raw_left;
    let mut pending = 0;
    let mut bytes = 0;
    let mut consume_checked = |data: &[u8]| {
        hash = seeded_xxh64(data, hash);
        decoded_left = decoded_left
            .checked_sub(data.len() as u64)
            .ok_or_else(|| invalid("decoded size exceeds member"))?;
        consume(data)
    };
    let overhead = key.map_or(0, |(key, _)| key.package_overhead());
    for number in 0..entry.blocks {
        let limits = (
            raw_left.min(MAX_BLOCK as u64) as usize,
            stored_left.min((MAX_BLOCK + overhead) as u64) as usize,
        );
        let block = match key {
            Some((key, prefix)) => key.read_block(
                input,
                position,
                end,
                frame,
                limits,
                prefix | u64::from(number),
            )?,
            None => crate::index::read_encoded_block(
                input,
                position,
                end,
                frame,
                limits.0,
                limits.1.min(MAX_BLOCK),
            )?,
        };
        stored_left -= block.stored as u64;
        raw_left -= block.raw as u64;
        position = input.stream_position()?;
        match pool {
            Some(pool) => {
                let cost = block.raw + block.stored;
                // Drain before adding a block that exceeds the batch budget.
                // One newly read frame can coexist with this bounded batch.
                if pending > 0 && bytes + cost > 64 << 20 {
                    pool.drain(pending, &mut consume_checked)?;
                    pending = 0;
                    bytes = 0;
                }
                pool.submit(pending, block)?;
                pending += 1;
                bytes += cost;
                if pending == pool.len() {
                    pool.drain(pending, &mut consume_checked)?;
                    pending = 0;
                    bytes = 0;
                }
            }
            None if key.is_some() => consume_checked(&block.decode_private()?)?,
            None => consume_checked(&block.decode()?)?,
        }
    }
    if let Some(pool) = pool {
        pool.drain(pending, &mut consume_checked)?;
    }
    if stored_left != 0
        || raw_left != 0
        || decoded_left != 0
        || (verify_hash && hash != entry.content_hash)
    {
        return Err(invalid("member size or content hash mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn two_member_archive() -> Cursor<Vec<u8>> {
        use crate::writer::{write_store, StoreInput};
        let inputs = ["first", "notes/second"].map(|name| StoreInput {
            path: std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
            name: name.into(),
        });
        let mut archive = Cursor::new(Vec::new());
        write_store(&mut archive, &inputs, 13).unwrap();
        archive
    }

    fn disk_archive() -> Cursor<Vec<u8>> {
        use crate::writer::{write_disk_image, Compression, DiskEncryption, Layout, WriteOptions};
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let mut image = std::fs::File::open(source).unwrap();
        let mut archive = Cursor::new(Vec::new());
        write_disk_image(
            &mut archive,
            &mut image,
            "image.raw",
            WriteOptions {
                block_size: 512,
                compression: Compression::Store,
                layout: Layout::Flat,
                index_level: 7,
                comment: crate::ArchiveComment::default(),
            },
            DiskEncryption::Plain,
        )
        .unwrap();
        archive
    }

    fn insert_authenticated_gap(mut archive: Vec<u8>, position: usize) -> Vec<u8> {
        archive.insert(position, 0x5a);
        let footer = archive.len() - 64;
        let index_offset = u64::from_le_bytes(archive[footer..footer + 8].try_into().unwrap());
        archive[footer..footer + 8].copy_from_slice(&(index_offset + 1).to_le_bytes());
        archive[footer + 16..footer + 24].copy_from_slice(&(footer as u64).to_le_bytes());
        let fields: [u8; 24] = archive[footer..footer + 24].try_into().unwrap();
        let header: [u8; 64] = archive[..64].try_into().unwrap();
        let checksum = crate::checksum::metadata_xxh64(&header, &fields);
        let trailer = archive.len() - 32;
        archive[trailer..trailer + 8].copy_from_slice(&checksum.to_le_bytes());
        archive
    }

    #[test]
    fn restore_streams_each_member_to_its_own_writer() {
        let mut source = two_member_archive();
        let mut first = Vec::new();
        let mut second = Vec::new();
        let mut outputs = [("first", &mut first), ("notes/second", &mut second)].into_iter();
        let count = restore_store(&mut source, move |entry| {
            let (name, writer) = outputs.next().unwrap();
            assert_eq!(entry.path, name);
            Ok(writer)
        })
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(first, include_bytes!("../Cargo.toml").as_slice());
        assert_eq!(first, second);
    }

    #[test]
    fn ordinary_restore_and_modern_disk_results_have_clear_legacy_integrity() {
        let mut ordinary = two_member_archive();
        let ordinary = restore_with_policy(&mut ordinary, |_| Ok(io::sink()), 1, false).unwrap();
        assert_eq!(
            ordinary.legacy_disk_integrity,
            crate::LegacyDiskIntegrity::default()
        );

        let mut disk = disk_archive();
        let disk = restore_with_policy(&mut disk, |_| Ok(io::sink()), 1, false).unwrap();
        assert_eq!(
            disk.legacy_disk_integrity,
            crate::LegacyDiskIntegrity::default()
        );

        let mut disk = disk_archive();
        let tested = crate::test_archive(&mut disk, false, |_, result| result.unwrap()).unwrap();
        assert_eq!(
            tested.legacy_disk_integrity,
            crate::LegacyDiskIntegrity::default()
        );
    }

    #[test]
    fn disk_restore_rejects_valid_archives_with_gaps_around_data() {
        let archive = disk_archive().into_inner();
        let mut original = Cursor::new(archive.clone());
        let (meta, entries) = crate::index::read_index_with_policy(&mut original, false).unwrap();
        let entry = &entries[0];
        let mut data_end = entry.first_block;
        for _ in 0..entry.blocks {
            crate::index::read_encoded_block(
                &mut original,
                data_end,
                meta.index_offset,
                Frame::Data {
                    allow_compression: true,
                },
                MAX_BLOCK,
                MAX_BLOCK,
            )
            .unwrap();
            data_end = original.stream_position().unwrap();
        }
        assert_eq!(data_end, meta.index_offset);

        for (gap_at, expected) in [
            (64, "incorrect archive block type"),
            (data_end as usize, "disk image data does not end at index"),
        ] {
            let bytes = insert_authenticated_gap(archive.clone(), gap_at);
            let mut input = Cursor::new(bytes);
            let mut staged = Vec::new();
            let error = restore_disk_image(&mut input, &mut staged, false, None).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn restore_checks_names_for_all_members() {
        let (meta, mut entries) = read_index_with_policy(&mut two_member_archive(), false).unwrap();
        for name in ["notes/draft.", "FIRST"] {
            entries[1].path = name.into();
            assert_eq!(
                check_restore_index(&meta, &mut entries, false, false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn restore_normalizes_backslashes_only_after_validating_all_names() {
        let (meta, mut entries) = read_index_with_policy(&mut two_member_archive(), false).unwrap();
        entries[0].path = "folder/first.txt".into();
        entries[1].path = "folder\\second.txt".into();
        check_restore_index(&meta, &mut entries, false, false).unwrap();
        assert_eq!(entries[1].path, "folder/second.txt");

        entries[1].path = "folder\\first.txt".into();
        assert_eq!(
            check_restore_index(&meta, &mut entries, false, false)
                .unwrap_err()
                .to_string(),
            "conflicting archive paths"
        );
        assert_eq!(entries[1].path, "folder\\first.txt");
    }

    #[test]
    fn restore_propagates_write_and_flush_errors() {
        struct Sink {
            fail_write: bool,
        }
        impl Write for Sink {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                if self.fail_write {
                    Err(io::Error::other("write failed"))
                } else {
                    Ok(data.len())
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("flush failed"))
            }
        }
        let mut source = two_member_archive();
        for (fail_write, expected) in [(true, "write failed"), (false, "flush failed")] {
            let mut opened = 0;
            let error = restore_store(&mut source, |_| {
                opened += 1;
                Ok(Sink { fail_write })
            })
            .unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(opened, 1);
        }
    }

    #[test]
    fn mixed_member_enforces_encoded_and_decoded_sizes_independently() {
        let mut source = Cursor::new(include_bytes!("../tests/fixtures/mixed.zupt").as_slice());
        let (meta, mut entries) = read_index_with_policy(&mut source, false).unwrap();
        let mut entry = entries.pop().unwrap();
        let size = entry.original_size as usize;
        let encoded = entry.compressed_size;
        assert!(encoded < entry.original_size);
        let result = read_payload(&mut source, &entry, meta.index_offset, size - 1, true);
        assert!(result.unwrap_err().to_string().contains("size limit"));
        for incorrect in [encoded - 1, encoded + 1] {
            entry.compressed_size = incorrect;
            assert!(read_payload(&mut source, &entry, meta.index_offset, size, true).is_err());
        }
    }

    #[test]
    fn member_budget_and_chained_hash_are_independent_of_block_integrity() {
        let mut member = Entry {
            path: "note".into(),
            first_block: 64,
            blocks: 1,
            original_size: 3,
            compressed_size: 3,
            content_hash: 0,
            attributes: 0,
            modified: 0,
        };
        let bytes = b"abc";
        let checksum = seeded_xxh64(bytes, 0);
        let mut archive = vec![0; 64];
        archive.extend([0xbb, 1, 0, 0, 0, 0, 0, 3, 3]);
        archive.extend(checksum.to_le_bytes());
        archive.extend(bytes);
        let end = archive.len() as u64;
        let mut input = Cursor::new(archive);
        let error = read_payload(&mut input, &member, end, 2, false).unwrap_err();
        assert!(error.to_string().contains("size limit"));
        assert_eq!(input.position(), 0);
        let error = read_payload(&mut input, &member, end, 3, false).unwrap_err();
        assert!(error.to_string().contains("content hash mismatch"));
        member.content_hash = checksum;
        assert_eq!(
            read_payload(&mut input, &member, end, 3, false).unwrap(),
            bytes
        );
    }
}
