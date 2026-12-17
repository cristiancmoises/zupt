// SPDX-License-Identifier: AGPL-3.0-or-later
// Index layout from src/zupt_format.c, copyright 2025-2026 Cristian Cezar Moisés.
//! Read-only listing of plaintext archive entries. Paths are archive labels.
use crate::{checksum::xxh64, inspect_metadata, invalid, lz, lzh, vv};
use std::io::{self, Read, Seek, SeekFrom};
use zeroize::{Zeroize, Zeroizing};
use zupt_varint::decode_varint;

#[cfg(any(windows, test))]
mod windows_names;

const LIMIT: usize = 256 * 1024 * 1024;

#[derive(Debug)]
pub struct Entry {
    pub path: String,
    pub original_size: u64,
    pub compressed_size: u64,
    pub modified: u64,
    pub content_hash: u64,
    pub first_block: u64,
    pub blocks: u32,
    pub attributes: u32,
}

impl Zeroize for Entry {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.original_size.zeroize();
        self.compressed_size.zeroize();
        self.modified.zeroize();
        self.content_hash.zeroize();
        self.first_block.zeroize();
        self.blocks.zeroize();
        self.attributes.zeroize();
    }
}

pub(super) fn fixed<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    r.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn varint(r: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0; 10];
    for i in 0..bytes.len() {
        bytes[i] = fixed::<1>(r)?[0];
        if bytes[i] & 128 == 0 {
            return decode_varint(&bytes[..=i])
                .map(|v| v.0)
                .map_err(|_| invalid("invalid index varint"));
        }
    }
    Err(invalid("oversized index varint"))
}

pub fn read_index(input: &mut (impl Read + Seek)) -> io::Result<Vec<Entry>> {
    Ok(read_index_with_policy(input, false)?.1)
}

/// Explicit compatibility mode for a trusted archive without an integrity trailer.
pub fn read_trusted_legacy_index(input: &mut (impl Read + Seek)) -> io::Result<Vec<Entry>> {
    Ok(read_index_with_policy(input, true)?.1)
}

/// Read plaintext metadata and its index together, including the optional comment
/// integrity check. Only permit an absent trailer for a trusted legacy archive.
/// Member payloads are not read.
pub fn read_index_with_policy(
    input: &mut (impl Read + Seek),
    allow_legacy: bool,
) -> io::Result<(crate::UnverifiedMetadata, Vec<Entry>)> {
    let index = read_index_and_comment(input, allow_legacy)?;
    Ok((index.metadata, index.entries))
}

pub(super) struct ArchiveIndex {
    pub metadata: crate::UnverifiedMetadata,
    pub entries: Vec<Entry>,
    pub comment: crate::ArchiveComment,
}

pub(super) fn read_index_and_comment(
    input: &mut (impl Read + Seek),
    allow_legacy: bool,
) -> io::Result<ArchiveIndex> {
    let (meta, _) = inspect_metadata(input)?;
    if meta.integrity_trailer.is_none() && !allow_legacy {
        return Err(invalid("missing archive integrity trailer"));
    }
    if meta.flags & 1 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "encrypted index requires authentication",
        ));
    }
    let tail = if meta.integrity_trailer.is_some() {
        64
    } else {
        32
    };
    let end = input.seek(SeekFrom::End(-tail))?;
    if meta.flags & (512 | 1024) != 0 || (meta.flags & 2048 != 0 && meta.flags & 64 == 0) {
        return Err(invalid("inconsistent plaintext archive flags"));
    }
    let comment = if meta.comment_offset != 0 {
        // The reader accepts a full 4096-byte frame and checksums every byte.
        // The C display buffer keeps at most 4095 bytes from that frame.
        let limit = crate::ArchiveComment::MAX_BYTES + 1;
        let (bytes, _) = read_block(
            input,
            meta.comment_offset,
            end,
            Frame::Comment,
            limit,
            limit,
        )?;
        crate::ArchiveComment::from_bytes(&bytes)
    } else {
        crate::ArchiveComment::default()
    };
    let (data, _) = read_block(input, meta.index_offset, end, Frame::Index, LIMIT, LIMIT)?;
    #[cfg(feature = "trusted-legacy-reader")]
    if meta.integrity_trailer.is_none() && input.stream_position()? != end {
        return Err(invalid("legacy plaintext index does not end at footer"));
    }
    let entries = parse(&data, meta.flags & (64 | 2048) == 64)?;
    Ok(ArchiveIndex {
        metadata: meta,
        entries,
        comment,
    })
}

#[derive(Clone, Copy)]
pub(super) enum Frame {
    Data { allow_compression: bool },
    DedupData,
    Index,
    Comment,
}

pub(super) fn read_block(
    input: &mut (impl Read + Seek),
    start: u64,
    end: u64,
    frame: Frame,
    raw_limit: usize,
    stored_limit: usize,
) -> io::Result<(Vec<u8>, usize)> {
    let block = read_encoded_block(input, start, end, frame, raw_limit, stored_limit)?;
    let stored = block.stored;
    Ok((block.decode()?, stored))
}

pub(super) struct EncodedBlock {
    pub raw: usize,
    pub stored: usize,
    pub(super) codec: u16,
    pub(super) checksum: u64,
    pub(super) data: Zeroizing<Vec<u8>>,
    pub(super) frame: Frame,
}

pub(super) fn read_encoded_block(
    input: &mut (impl Read + Seek),
    start: u64,
    end: u64,
    frame: Frame,
    raw_limit: usize,
    stored_limit: usize,
) -> io::Result<EncodedBlock> {
    let kind = match frame {
        Frame::Data { .. } | Frame::DedupData => 0,
        Frame::Index => 2,
        Frame::Comment => 5,
    };
    if !(64..end).contains(&start) {
        return Err(invalid("block outside archive body"));
    }
    input.seek(SeekFrom::Start(start))?;
    let mut block = input.take(end - start);
    let tag = fixed::<3>(&mut block)?;
    if tag == [0xbb, 1, 4] && matches!(frame, Frame::DedupData) {
        if fixed::<4>(&mut block)? != [0; 4] {
            return Err(invalid("invalid dedup reference codec or flags"));
        }
        let raw = varint(&mut block)?;
        if raw == 0 || raw > raw_limit as u64 || varint(&mut block)? != 8 || stored_limit < 8 {
            return Err(invalid("invalid dedup reference size"));
        }
        let checksum = u64::from_le_bytes(fixed(&mut block)?);
        let target = u64::from_le_bytes(fixed(&mut block)?);
        let input = block.into_inner();
        let resume = input.stream_position()?;
        let (data, _) = read_block(
            input,
            target,
            start,
            Frame::Data {
                allow_compression: true,
            },
            raw as usize,
            LIMIT,
        )?;
        if data.len() != raw as usize || xxh64(&data) != checksum {
            return Err(invalid("dedup reference does not match DATA"));
        }
        input.seek(SeekFrom::Start(resume))?;
        return Ok(EncodedBlock {
            raw: raw as usize,
            stored: 8,
            codec: 0,
            checksum,
            data: Zeroizing::new(data),
            frame,
        });
    }
    if tag != [0xbb, 1, kind] {
        return Err(invalid("incorrect archive block type"));
    }
    let codec = u16::from_le_bytes(fixed(&mut block)?);
    let supported = match codec {
        0 => true,
        9 => !matches!(
            frame,
            Frame::Data {
                allow_compression: false
            }
        ),
        8 | 10 | 16 => matches!(
            frame,
            Frame::Data {
                allow_compression: true
            } | Frame::DedupData
        ),
        _ => false,
    };
    if !supported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            match frame {
                Frame::Data { .. } | Frame::DedupData => "unsupported DATA codec",
                Frame::Comment => "unsupported comment codec",
                Frame::Index => "unsupported index codec",
            },
        ));
    }
    if u16::from_le_bytes(fixed(&mut block)?) != 0 {
        return Err(invalid("unsupported block flags"));
    }
    let raw = varint(&mut block)?;
    let stored = varint(&mut block)?;
    let checksum = u64::from_le_bytes(fixed(&mut block)?);
    if raw == 0
        || raw > raw_limit as u64
        || stored == 0
        || stored > stored_limit as u64
        || stored > block.limit()
        || (codec == 0 && raw != stored)
    {
        return Err(invalid("invalid archive block size"));
    }
    let mut data = Zeroizing::new(Vec::new());
    data.try_reserve_exact(stored as usize)?;
    data.resize(stored as usize, 0);
    block.read_exact(&mut data)?;
    Ok(EncodedBlock {
        raw: raw as usize,
        stored: stored as usize,
        codec,
        checksum,
        data,
        frame,
    })
}

impl EncodedBlock {
    pub fn decode(self) -> io::Result<Vec<u8>> {
        self.decode_private()
            .map(|mut bytes| std::mem::take(&mut *bytes))
    }

    pub(super) fn decode_private(self) -> io::Result<Zeroizing<Vec<u8>>> {
        let Self {
            raw,
            codec,
            checksum,
            data,
            frame,
            ..
        } = self;
        let data = match codec {
            8 => Zeroizing::new(lz::decode(&data, raw)?),
            9 => Zeroizing::new(lzh::decode(&data, raw)?),
            10 => Zeroizing::new(lzh::decode_predicted(&data, raw)?),
            16 => Zeroizing::new(vv::decode(&data, raw)?),
            _ => data,
        };
        if xxh64(&data) != checksum {
            return Err(invalid(match frame {
                Frame::Data { .. } | Frame::DedupData => "DATA checksum mismatch",
                Frame::Comment => "comment checksum mismatch",
                Frame::Index => "index checksum mismatch",
            }));
        }
        Ok(data)
    }
}

pub(super) fn is_display_control(c: char) -> bool {
    c.is_control()
        || matches!(c as u32,0x061c|0x200b..=0x200f|0x2028..=0x202e|0x2060..=0x206f|0xfeff|0xfff9..=0xfffb)
}

pub(super) fn parse(data: &[u8], legacy_disk: bool) -> io::Result<Vec<Entry>> {
    parse_bounded(data, legacy_disk, usize::MAX)
}

pub(super) fn parse_bounded(
    mut data: &[u8],
    legacy_disk: bool,
    max_entries: usize,
) -> io::Result<Vec<Entry>> {
    let count = if legacy_disk {
        if u32::from_le_bytes(fixed(&mut data)?) != 1 {
            return Err(invalid("invalid legacy disk entry count"));
        }
        1
    } else {
        varint(&mut data)?
    };
    // Match the reference reader's 256 MiB ceiling for its 4144-byte C entries.
    if count > max_entries.min(LIMIT / 4144) as u64 || count > (data.len() / 47) as u64 {
        return Err(invalid("invalid index entry count"));
    }
    let mut entries = Zeroizing::new(Vec::new());
    entries.try_reserve_exact(count as usize)?;
    let mut keys = Zeroizing::new(Vec::new());
    keys.try_reserve_exact(count as usize)?;
    for _ in 0..count {
        let len = varint(&mut data)?;
        if !(1..4096).contains(&len) {
            return Err(invalid("invalid index path length"));
        }
        let (name, rest) = data
            .split_at_checked(len as usize)
            .ok_or_else(|| invalid("incomplete index path"))?;
        data = rest;
        let path = std::str::from_utf8(name).map_err(|_| invalid("invalid UTF-8 archive path"))?;
        if path.chars().any(is_display_control) {
            return Err(invalid("invalid archive path text"));
        }
        keys.push(path_key(name));
        entries.push(Entry {
            original_size: u64::from_le_bytes(fixed(&mut data)?),
            compressed_size: u64::from_le_bytes(fixed(&mut data)?),
            modified: u64::from_le_bytes(fixed(&mut data)?),
            content_hash: u64::from_le_bytes(fixed(&mut data)?),
            first_block: u64::from_le_bytes(fixed(&mut data)?),
            blocks: if legacy_disk {
                u32::from_le_bytes(fixed(&mut data)?)
            } else {
                u32::try_from(varint(&mut data)?)
                    .map_err(|_| invalid("invalid entry block count"))?
            },
            attributes: u32::from_le_bytes(fixed(&mut data)?),
            path: path.to_owned(),
        });
    }
    if !data.is_empty() {
        return Err(invalid("unexpected trailing index data"));
    }
    check_conflicts(&mut keys)?;
    Ok(std::mem::take(&mut *entries))
}

fn path_key(name: &[u8]) -> Vec<u8> {
    // NUL sorts before every filename byte, keeping descendants adjacent.
    let mut key = Vec::with_capacity(name.len());
    for &b in name {
        if matches!(b, b'/' | b'\\') {
            if key.last() != Some(&0) {
                key.push(0)
            }
        } else {
            key.push(b.to_ascii_lowercase())
        }
    }
    key
}

fn check_conflicts(keys: &mut [Vec<u8>]) -> io::Result<()> {
    keys.sort_unstable();
    for pair in keys.windows(2) {
        if pair[1]
            .strip_prefix(pair[0].as_slice())
            .is_some_and(|rest| rest.is_empty() || rest[0] == 0)
        {
            return Err(invalid("conflicting archive paths"));
        }
    }
    #[cfg(windows)]
    windows_names::check(keys, zupt_linux_io::ordinal::compare)?;
    Ok(())
}

// The reader can list historical names; new archives must also extract safely.
pub(crate) fn check_member_names<'a>(names: impl Iterator<Item = &'a str>) -> io::Result<()> {
    check_member_names_with_separators(names, false)
}

pub(crate) fn check_restore_member_names<'a>(
    names: impl Iterator<Item = &'a str>,
) -> io::Result<()> {
    check_member_names_with_separators(names, true)
}

fn check_member_names_with_separators<'a>(
    names: impl Iterator<Item = &'a str>,
    allow_backslash: bool,
) -> io::Result<()> {
    let mut keys = Zeroizing::new(Vec::new());
    for name in names {
        if name.len() >= 4096
            || name.contains(':')
            || (!allow_backslash && name.contains('\\'))
            || name.chars().any(is_display_control)
        {
            return Err(crate::ArchiveError::UnsafeMemberName.into());
        }
        for component in name.split(['/', '\\']) {
            let stem = Zeroizing::new(
                component
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase(),
            );
            let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || matches!(
                    stem.as_bytes(),
                    [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
                );
            if component.is_empty() || component.ends_with(['.', ' ']) || reserved {
                return Err(crate::ArchiveError::UnsafeMemberName.into());
            }
        }
        keys.push(path_key(name.as_bytes()));
    }
    check_conflicts(&mut keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zupt_varint::encode_varint;

    fn frame(raw: u64, stored: u64, payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![0; 64];
        wire.extend([0xbb, 1, 2, 0, 0, 0, 0]);
        let mut buf = [0; 10];
        for n in [raw, stored] {
            let len = encode_varint(n, &mut buf).unwrap();
            wire.extend_from_slice(&buf[..len]);
        }
        wire.extend(xxh64(payload).to_le_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    #[test]
    fn enforces_available_bytes_and_size_limits_before_payload_read() {
        for (raw, stored) in [(8, 8), (7, 8), (u64::MAX, u64::MAX)] {
            let wire = frame(raw, stored, &[42; 7]);
            let end = wire.len() as u64;
            let mut reader = Cursor::new(wire);
            let error = read_block(&mut reader, 64, end, Frame::Index, LIMIT, LIMIT).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(reader.position(), end - 7);
        }
    }

    #[test]
    fn empty_index_still_requires_an_exact_count_and_checksum() {
        assert!(parse(&[0], false).unwrap().is_empty());
        assert!(parse(&[0, 1], false).is_err());
        assert!(parse(&[1], false).is_err());
        let mut wire = frame(1, 1, &[0]);
        let end = wire.len() as u64;
        *wire.last_mut().unwrap() = 1;
        let err =
            read_block(&mut Cursor::new(wire), 64, end, Frame::Index, LIMIT, LIMIT).unwrap_err();
        assert_eq!(err.to_string(), "index checksum mismatch");
    }

    #[test]
    fn verifies_the_full_comment_before_truncating_for_display() {
        let mut wire = frame(4096, 4096, &[b'a'; 4096]);
        wire[66] = 5; // COMMENT block type
        let end = wire.len() as u64;
        let read =
            |wire: &[u8]| read_block(&mut Cursor::new(wire), 64, end, Frame::Comment, 4096, 4096);
        let (bytes, _) = read(&wire).unwrap();
        assert_eq!(
            crate::ArchiveComment::from_bytes(&bytes).as_bytes(),
            &[b'a'; 4095]
        );
        *wire.last_mut().unwrap() = b'b';
        assert_eq!(
            read(&wire).unwrap_err().to_string(),
            "comment checksum mismatch"
        );
    }

    #[test]
    fn restore_names_normalize_backslashes_and_check_separator_aliases() {
        assert!(check_restore_member_names(["safe\\nested/file.txt"].into_iter()).is_ok());
        assert_eq!(
            check_restore_member_names(
                ["safe/nested/file.txt", "safe\\nested\\file.txt"].into_iter()
            )
            .unwrap_err()
            .to_string(),
            "conflicting archive paths"
        );
        assert_eq!(
            check_member_names(["safe\\nested/file.txt"].into_iter())
                .unwrap_err()
                .to_string(),
            "unsafe archive member name"
        );
    }

    #[test]
    fn legacy_disk_uses_fixed_width_counts() {
        let mut data = 1_u32.to_le_bytes().to_vec();
        data.extend([1, b'x']);
        data.extend([0; 40]);
        data.extend(7_u32.to_le_bytes());
        data.extend(19_u32.to_le_bytes());
        let entries = parse(&data, true).unwrap();
        assert_eq!(entries[0].path, "x");
        assert_eq!(entries[0].blocks, 7);
        assert_eq!(entries[0].attributes, 19);
        assert!(parse(&data[..data.len() - 1], true).is_err());
    }
}
