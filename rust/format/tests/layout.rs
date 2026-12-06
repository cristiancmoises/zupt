// SPDX-License-Identifier: AGPL-3.0-or-later
use std::io::Cursor;
use zupt_format::{inspect_metadata, read_metadata, MetadataIntegrity};

fn archive(trailer: bool) -> Vec<u8> {
    let mut bytes = vec![0; 64];
    bytes[..8].copy_from_slice(b"ZUPT\x1a\0\x01\x04");
    bytes[8..12].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    bytes[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes[20..36].copy_from_slice(&[42; 16]);
    bytes[36..44].copy_from_slice(&123u64.to_le_bytes());
    bytes[44..52].copy_from_slice(&456u64.to_le_bytes());
    bytes.extend([0; 11]);
    for value in [64u64, 0x0102_0304_0506_0708, u64::MAX] {
        bytes.extend(value.to_le_bytes());
    }
    bytes.extend(*b"ZEND");
    bytes.extend(1u32.to_le_bytes());
    if trailer {
        bytes.extend([0x9a; 32]);
    }
    bytes
}

#[test]
fn both_footer_positions_decode_without_using_minor_version() {
    for current in [false, true] {
        let m = read_metadata(&mut Cursor::new(archive(current))).unwrap();
        assert_eq!(m.minor_version, 4);
        assert_eq!(m.flags, 0x0102_0304);
        assert_eq!(m.creation_time, u64::MAX);
        assert_eq!(m.archive_id, [42; 16]);
        assert_eq!((m.encryption_header_offset, m.comment_offset), (123, 456));
        assert_eq!(m.index_offset, 64);
        assert_eq!(m.total_blocks, 0x0102_0304_0506_0708);
        assert_eq!(m.archive_checksum, u64::MAX);
        assert_eq!(m.integrity_trailer, current.then_some([0x9a; 32]));
    }
}

#[test]
fn rejects_incomplete_metadata_and_unknown_signatures_or_versions() {
    let valid = archive(false);
    for end in 0..valid.len() {
        assert!(read_metadata(&mut Cursor::new(&valid[..end])).is_err());
    }
    for i in [0, 4, 5, 6, valid.len() - 8, valid.len() - 1] {
        let mut bytes = valid.clone();
        bytes[i] ^= 1;
        assert!(read_metadata(&mut Cursor::new(bytes)).is_err());
    }
}

#[test]
fn explicitly_reports_missing_and_unchecked_trailers() {
    for encrypted in [false, true] {
        let mut bytes = archive(false);
        bytes[8] |= u8::from(encrypted);
        let (_, status) = inspect_metadata(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(status, MetadataIntegrity::TrailerAbsent);
    }
    let mut bytes = archive(true);
    bytes[8] |= 1;
    let (_, status) = inspect_metadata(&mut Cursor::new(bytes)).unwrap();
    assert_eq!(status, MetadataIntegrity::EncryptedUnverified);
}
