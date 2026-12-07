// SPDX-License-Identifier: AGPL-3.0-or-later
// Archive info layout from src/zupt_format.c, copyright 2025-2026 Cristian Cezar Moisés.
//! Descriptive header and footer fields. These values have not been authenticated.
use crate::invalid;
use std::io::{self, Read, Seek, SeekFrom};
use zupt_varint::decode_varint;

pub struct Header {
    pub major_version: u8,
    pub minor_version: u8,
    pub flags: u32,
    pub creation_time: u64,
    pub archive_id: [u8; 16],
    pub encryption_header_offset: u64,
    pub comment_offset: u64,
}

impl Header {
    pub(super) fn decode(header: &[u8; 64]) -> Self {
        Self {
            major_version: header[6],
            minor_version: header[7],
            flags: u32::from_le_bytes(header[8..12].try_into().unwrap()),
            creation_time: u64::from_le_bytes(header[12..20].try_into().unwrap()),
            archive_id: header[20..36].try_into().unwrap(),
            encryption_header_offset: u64::from_le_bytes(header[36..44].try_into().unwrap()),
            comment_offset: u64::from_le_bytes(header[44..52].try_into().unwrap()),
        }
    }
}

pub struct ArchiveInfo {
    pub header: Header,
    pub size: u64,
    pub blocks: Option<u64>,
    pub has_trailer: bool,
    pub encryption_type: Option<u8>,
}

// On success the reader is positioned directly after the footer.
pub(super) fn find_footer(
    input: &mut (impl Read + Seek),
    size: u64,
    strict: bool,
) -> io::Result<Option<([u8; 32], bool)>> {
    for tail in [64, 32] {
        let Some(offset) = size.checked_sub(tail) else {
            continue;
        };
        if strict && offset < 64 {
            continue;
        }
        input.seek(SeekFrom::Start(offset))?;
        let mut bytes = [0; 32];
        input.read_exact(&mut bytes)?;
        if &bytes[24..28] == b"ZEND" && (!strict || bytes[28..] == 1u32.to_le_bytes()) {
            return Ok(Some((bytes, tail == 64)));
        }
    }
    Ok(None)
}

/// Read the descriptive metadata used by the C info command, even when only a
/// recognizable header survives. Neither the index nor the payload is verified.
pub fn read_info(input: &mut (impl Read + Seek)) -> io::Result<ArchiveInfo> {
    read_info_with(input, false)
}

/// As [`read_info`], but take the block count and trailer state only from a
/// footer of the supported version, as the historical SDK did. An unknown
/// footer version leaves `blocks` empty instead of trusting its layout.
pub fn read_info_strict(input: &mut (impl Read + Seek)) -> io::Result<ArchiveInfo> {
    read_info_with(input, true)
}

fn read_info_with(input: &mut (impl Read + Seek), strict_footer: bool) -> io::Result<ArchiveInfo> {
    input.rewind()?;
    let mut bytes = [0; 64];
    input.read_exact(&mut bytes).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            invalid("Not a .zupt archive (file too small)")
        } else {
            err
        }
    })?;
    if &bytes[..4] != b"ZUPT" {
        return Err(invalid("Not a .zupt archive (bad magic)"));
    }
    let header = Header::decode(&bytes);
    let size = input.seek(SeekFrom::End(0))?;
    let footer = find_footer(input, size, strict_footer)?;
    let off = header.encryption_header_offset;
    let encryption_type = if header.flags & 1 != 0 && off != 0 && size.saturating_sub(off) > 7 {
        input.seek(SeekFrom::Start(off + 7))?;
        // Two ten-byte varints, an eight-byte checksum, then the type byte.
        let mut prefix = [0; 29];
        let len = (size - off - 7).min(prefix.len() as u64) as usize;
        input.read_exact(&mut prefix[..len])?;
        encryption_type_in_prefix(&prefix[..len])
    } else {
        None
    };
    Ok(ArchiveInfo {
        header,
        size,
        encryption_type,
        has_trailer: footer.is_some_and(|(_, trailer)| trailer),
        blocks: footer.map(|(f, _)| u64::from_le_bytes(f[8..16].try_into().unwrap())),
    })
}

fn encryption_type_in_prefix(bytes: &[u8]) -> Option<u8> {
    let (_, first) = decode_varint(bytes).ok()?;
    let (_, second) = decode_varint(&bytes[first..]).ok()?;
    bytes.get(first + second + 8).copied()
}
