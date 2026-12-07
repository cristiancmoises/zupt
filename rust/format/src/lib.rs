// SPDX-License-Identifier: AGPL-3.0-or-later
// Format layout and footer selection from src/zupt_format.c
// Copyright (c) 2025-2026 Cristian Cezar Moisés
//! Read the fixed-size metadata of existing ZUPT archives. Values returned by
//! this module are unverified and must not authorize extraction or allocation.
#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom};
mod aes_ctr;
mod checksum;
mod codec_buffer;
mod comment;
mod entropy;
#[cfg(target_os = "linux")]
pub mod extract;
#[cfg(target_os = "macos")]
#[path = "extract/posix.rs"]
pub mod extract;
#[cfg(windows)]
#[path = "extract/windows.rs"]
pub mod extract;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "extract/members.rs"]
mod extract_members;
#[cfg(all(target_os = "linux", test))]
#[path = "extract/posix.rs"]
mod posix_extract;
mod sdk_crypto;
#[cfg(feature = "full-sdk-fields")]
pub mod sdk_fields;
pub use comment::ArchiveComment;
#[cfg(target_os = "linux")]
pub mod disk;
#[cfg(target_os = "macos")]
#[path = "disk/regular.rs"]
pub mod disk;
#[cfg(windows)]
#[path = "disk/windows.rs"]
pub mod disk;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "disk/device.rs"]
mod disk_device;
pub mod index;
pub mod info;
mod lz;
mod lz_encode;
mod lzh;
pub mod password;
pub mod pq;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod private_file;
#[cfg(all(target_os = "linux", test))]
#[path = "disk/regular.rs"]
mod regular_disk;
mod sha256;
mod solid;
pub mod store;
mod verify;
pub mod writer;
pub use verify::{test_archive, TestSummary};
mod vv;
mod vv_ans;
mod vv_encode;
mod vv_huffman;
mod vv_sequence;
pub use store::read_entry;

#[derive(Debug, PartialEq, Eq)]
pub enum MetadataIntegrity {
    PlaintextChecksumMatched,
    EncryptedUnverified,
    TrailerAbsent,
}

struct WireMetadata {
    header: [u8; 64],
    footer: [u8; 32],
    integrity_trailer: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UnverifiedMetadata {
    pub minor_version: u8,
    pub flags: u32,
    pub creation_time: u64,
    pub archive_id: [u8; 16],
    pub encryption_header_offset: u64,
    pub comment_offset: u64,
    pub index_offset: u64,
    pub total_blocks: u64,
    pub archive_checksum: u64,
    /// Present in the trailer-based layout. Presence alone does not verify a MAC.
    pub integrity_trailer: Option<[u8; 32]>,
}

/// Integrity limitations advertised by a legacy disk archive's header flags.
/// These are format properties; they do not claim that the archive's AIT or
/// DATA blocks have been authenticated by the caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LegacyDiskIntegrity {
    /// The archive lacks the DISK_CONTENT_HASH flag, so no whole-image chained
    /// hash is available for verification.
    pub missing_content_hash: bool,
    /// The exact v5.2.1 encrypted disk-dedup profile stores INDEX and REF
    /// relationships in plaintext without cryptographic authentication.
    pub unauthenticated_index_and_refs: bool,
}

impl LegacyDiskIntegrity {
    /// Derive disk compatibility indicators from the ZUPT global flags.
    pub const fn from_flags(flags: u32) -> Self {
        Self {
            missing_content_hash: flags & 64 != 0 && flags & 2048 == 0,
            unauthenticated_index_and_refs: flags == (1 | 64 | 128),
        }
    }
}

impl UnverifiedMetadata {
    /// Validate the header of an explicitly trusted trailerless v1.0–1.4
    /// archive. A present trailer always belongs to the normal verified reader.
    #[cfg(feature = "trusted-legacy-reader")]
    pub fn is_trusted_legacy_layout(&self) -> io::Result<bool> {
        if self.integrity_trailer.is_some() {
            return Ok(false);
        }
        let encrypted = self.flags & 1 != 0;
        let solid = self.flags & 2 != 0;
        let disk = self.flags & 64 != 0;
        let dedup = self.flags & 128 != 0;
        // MULTITHREADED and FORMAT_STABLE are informational. Only encryption
        // may select PQ_HYBRID or the historical AAD_SEQ block MAC transcript.
        let allowed = 2 | 4 | 16 | 64 | 128 | if encrypted { 1 | 8 | 256 } else { 0 };
        if self.minor_version > 4
            || self.flags & !allowed != 0
            || (!encrypted && self.encryption_header_offset != 0)
            || (solid && (disk || dedup))
            || (encrypted && dedup)
        {
            return Err(invalid("unsupported trusted legacy archive layout"));
        }
        Ok(true)
    }

    /// Return format-level legacy disk integrity indicators from the header.
    pub const fn legacy_disk_integrity(&self) -> LegacyDiskIntegrity {
        LegacyDiskIntegrity::from_flags(self.flags)
    }
}

/// Archive failures that callers may present differently from an I/O or input error.
/// The detailed message remains available to library callers.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveError {
    MalformedMetadata(&'static str),
    PlaintextChecksum,
    UnsafeMemberName,
    MetadataAuthentication,
    BlockAuthentication,
    RecipientAuthentication(&'static str),
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MalformedMetadata(detail) | Self::RecipientAuthentication(detail) => detail,
            Self::PlaintextChecksum => "ZUPT plaintext metadata checksum mismatch",
            Self::UnsafeMemberName => "unsafe archive member name",
            Self::MetadataAuthentication => "metadata authentication failed",
            Self::BlockAuthentication => "block authentication failed",
        })
    }
}

impl std::error::Error for ArchiveError {}

impl From<ArchiveError> for io::Error {
    fn from(error: ArchiveError) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Decode little-endian fields without following any offset from the archive.
pub fn read_metadata(input: &mut (impl Read + Seek)) -> io::Result<UnverifiedMetadata> {
    Ok(read_wire(input)?.decode())
}

/// Check the fixed metadata checksum when a plaintext trailer is present.
/// This unkeyed check does not authenticate an archive or verify file payloads.
pub fn inspect_metadata(
    input: &mut (impl Read + Seek),
) -> io::Result<(UnverifiedMetadata, MetadataIntegrity)> {
    let wire = read_wire(input)?;
    let status = match wire.integrity_trailer {
        None => MetadataIntegrity::TrailerAbsent,
        Some(_) if wire.header[8] & 1 != 0 => MetadataIntegrity::EncryptedUnverified,
        Some(stored) => {
            let hash =
                checksum::metadata_xxh64(&wire.header, wire.footer[..24].try_into().unwrap());
            let mut expected = [0; 32];
            expected[..8].copy_from_slice(&hash.to_le_bytes());
            if stored != expected {
                return Err(ArchiveError::PlaintextChecksum.into());
            }
            MetadataIntegrity::PlaintextChecksumMatched
        }
    };
    Ok((wire.decode(), status))
}

fn read_wire(input: &mut (impl Read + Seek)) -> io::Result<WireMetadata> {
    let size = input.seek(SeekFrom::End(0))?;
    if size < 96 {
        return Err(ArchiveError::MalformedMetadata("incomplete ZUPT header or footer").into());
    }
    input.rewind()?;
    let mut header = [0; 64];
    input.read_exact(&mut header)?;
    if &header[..6] != b"ZUPT\x1a\0" || header[6] != 1 {
        return Err(
            ArchiveError::MalformedMetadata("unsupported ZUPT signature or major version").into(),
        );
    }

    let minor = header[7];
    let flags = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let current_encrypted = minor == password::v17::MINOR;
    if minor > password::v17::MINOR
        || current_encrypted != (flags & password::v17::FLAG != 0)
        || (current_encrypted && !password::v17::valid_flags(flags))
    {
        return Err(ArchiveError::MalformedMetadata("unsupported archive version or flags").into());
    }

    // Probe the current layout first, as locate_footer_v15 does. The minor
    // version does not identify the position of the footer in legacy archives.
    if let Some((footer, has_trailer)) = info::find_footer(input, size, true)? {
        if current_encrypted && !has_trailer {
            return Err(
                ArchiveError::MalformedMetadata("missing v1.7 authentication trailer").into(),
            );
        }
        if current_encrypted && u64::from_le_bytes(footer[16..24].try_into().unwrap()) != size - 64
        {
            return Err(ArchiveError::MalformedMetadata("v1.7 footer position mismatch").into());
        }
        let integrity_trailer = if has_trailer {
            let mut trailer = [0; 32];
            input.read_exact(&mut trailer)?;
            Some(trailer)
        } else {
            None
        };
        return Ok(WireMetadata {
            header,
            footer,
            integrity_trailer,
        });
    }
    Err(ArchiveError::MalformedMetadata("unsupported or missing ZUPT footer").into())
}

impl WireMetadata {
    fn decode(&self) -> UnverifiedMetadata {
        let Self {
            header,
            footer,
            integrity_trailer,
        } = self;
        let fields = info::Header::decode(header);
        UnverifiedMetadata {
            minor_version: fields.minor_version,
            flags: fields.flags,
            creation_time: fields.creation_time,
            archive_id: fields.archive_id,
            encryption_header_offset: fields.encryption_header_offset,
            comment_offset: fields.comment_offset,
            index_offset: u64::from_le_bytes(footer[..8].try_into().unwrap()),
            total_blocks: u64::from_le_bytes(footer[8..16].try_into().unwrap()),
            archive_checksum: u64::from_le_bytes(footer[16..24].try_into().unwrap()),
            integrity_trailer: *integrity_trailer,
        }
    }
}
