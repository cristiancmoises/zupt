// SPDX-License-Identifier: AGPL-3.0-or-later
//! Desktop archive reader for the ZUPT Android app.
//!
//! The app lists, verifies and extracts archives written by the desktop
//! releases through `zupt-format`: plain archives in format 1.6 and earlier,
//! and password archives in format 1.6 or 1.7 with PBKDF2 or Argon2id.
//! Recipient archives need the desktop application and are rejected before
//! any name or content is exposed. Every operation reads the whole archive and
//! checks every entry, so a listing or an extraction never returns data from
//! an archive that fails verification.
use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;
use zupt_format::password::{authenticate_with_limits, EncryptedBlocks, KdfLimits};

#[cfg(feature = "jni")]
mod jni_api;

/// The device profile: largest archive, entry and file count accepted.
pub const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_FILES: usize = 100_000;

/// Metadata of one archive member, in archive order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub path: String,
    pub size: u64,
    pub modified: u64,
    pub attributes: u32,
    pub blocks: u32,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Errors with this kind map to UnsupportedOperationException in Java.
fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn open_keys(
    input: &mut (impl Read + Seek),
    password: Option<&[u8]>,
) -> io::Result<Option<EncryptedBlocks>> {
    let size = input.seek(SeekFrom::End(0))?;
    if size > MAX_ARCHIVE_BYTES {
        return Err(unsupported("Desktop archive exceeds the device limit"));
    }
    let info = zupt_format::info::read_info(input)?;
    if info.header.major_version != 1 {
        return Err(unsupported("Unsupported desktop archive version"));
    }
    if info.header.flags & 1 == 0 {
        input.rewind()?;
        return Ok(None);
    }
    if info.header.flags & 8 != 0 {
        return Err(unsupported(
            "Desktop recipient encryption requires the desktop Zupt application",
        ));
    }
    let password = password
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "Password required"))?;
    input.rewind()?;
    let keys = authenticate_with_limits(input, password, KdfLimits::STANDARD)?;
    input.rewind()?;
    Ok(Some(keys.into_blocks()))
}

/// Discards the bytes of members that are not being extracted.
struct Discard;

impl Write for Discard {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Members the restore writes to the caller's output.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    None,
    One(usize),
    All,
}

/// The restore opens one writer per member, one after another on this
/// thread, so every selected member shares the caller's output.
enum Output<'a, W> {
    Discard(Discard),
    Target(&'a RefCell<&'a mut W>),
}

impl<W: Write> Write for Output<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Discard(sink) => sink.write(data),
            Self::Target(target) => target.borrow_mut().write(data),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Discard(sink) => sink.flush(),
            Self::Target(target) => target.borrow_mut().flush(),
        }
    }
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(4))
}

/// Restore every member, writing the selected ones to `target` in archive
/// order and checking all others. Returns the metadata of every member.
fn restore<W: Write>(
    input: &mut (impl Read + Seek),
    password: Option<&[u8]>,
    selected: Selection,
    target: &mut W,
) -> io::Result<Vec<EntryInfo>> {
    let keys = open_keys(input, password)?;
    let mut entries = Vec::new();
    let target = RefCell::new(target);
    let open = |entry: &zupt_format::index::Entry| {
        if entries.len() >= MAX_FILES {
            return Err(unsupported("Desktop archive exceeds the device file limit"));
        }
        let index = entries.len();
        entries.push(EntryInfo {
            path: entry.path.clone(),
            size: entry.original_size,
            modified: entry.modified,
            attributes: entry.attributes,
            blocks: entry.blocks,
        });
        Ok(match selected {
            Selection::All => Output::Target(&target),
            Selection::One(chosen) if chosen == index => Output::Target(&target),
            _ => Output::Discard(Discard),
        })
    };
    match &keys {
        Some(keys) => zupt_format::store::restore_with_blocks(input, open, keys)?,
        None => zupt_format::store::restore_with_policy(input, open, threads(), false)?,
    };
    if let Selection::One(index) = selected {
        if index >= entries.len() {
            return Err(invalid("File index is out of bounds"));
        }
    }
    Ok(entries)
}

/// List the members after checking the whole archive.
pub fn list(input: &mut (impl Read + Seek), password: Option<&[u8]>) -> io::Result<Vec<EntryInfo>> {
    restore(input, password, Selection::None, &mut Discard)
}

/// Check every member and the archive integrity data.
pub fn verify(input: &mut (impl Read + Seek), password: Option<&[u8]>) -> io::Result<()> {
    let mut failure = None;
    let report = |_: &str, result: io::Result<()>| {
        if failure.is_none() {
            failure = result.err();
        }
    };
    let summary = match open_keys(input, password)? {
        Some(keys) => keys.test_archive(input, report)?,
        None => zupt_format::test_archive(input, false, report)?,
    };
    if let Some(error) = failure {
        return Err(error);
    }
    if summary.failed != 0 {
        return Err(invalid("Desktop archive verification failed"));
    }
    Ok(())
}

/// Write member `index` to `output` and return its metadata. The output only
/// holds trustworthy data if this returns Ok: every other member is checked
/// too, and a later failure is reported after earlier bytes were written.
pub fn extract(
    input: &mut (impl Read + Seek),
    password: Option<&[u8]>,
    index: usize,
    output: &mut impl Write,
) -> io::Result<EntryInfo> {
    let entries = restore(input, password, Selection::One(index), output)?;
    output.flush()?;
    Ok(entries[index].clone())
}

/// Write every member to `output`, concatenated in archive order, and return
/// their metadata; member `i` starts at the sum of the earlier sizes. As with
/// [`extract`], the output is only trustworthy if this returns Ok.
pub fn stage(
    input: &mut (impl Read + Seek),
    password: Option<&[u8]>,
    output: &mut impl Write,
) -> io::Result<Vec<EntryInfo>> {
    let entries = restore(input, password, Selection::All, output)?;
    output.flush()?;
    Ok(entries)
}

/// Header flags without a password: bit 0 encrypted, bit 1 recipient-encrypted.
pub fn probe(input: &mut (impl Read + Seek)) -> io::Result<u32> {
    let info = zupt_format::info::read_info(input)?;
    if info.header.major_version != 1 {
        return Err(unsupported("Unsupported desktop archive version"));
    }
    let flags = info.header.flags;
    Ok(u32::from(flags & 1 != 0) | (u32::from(flags & 1 != 0 && flags & 8 != 0) << 1))
}

/// Serialize a listing for Java's DataInputStream: a 32-bit count, then per
/// member a 32-bit UTF-8 path length, the path, 64-bit size and modification
/// time in nanoseconds, 32-bit attributes and 32-bit block count, all big-endian.
pub fn encode_listing(entries: &[EntryInfo]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let count = u32::try_from(entries.len()).map_err(|_| invalid("too many members"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        let path = entry.path.as_bytes();
        let length = u32::try_from(path.len()).map_err(|_| invalid("member path too long"))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&entry.size.to_be_bytes());
        out.extend_from_slice(&entry.modified.to_be_bytes());
        out.extend_from_slice(&entry.attributes.to_be_bytes());
        out.extend_from_slice(&entry.blocks.to_be_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zupt_format::password::PasswordKdf;
    use zupt_format::pq::{Mode, RecipientKey};
    use zupt_format::writer::{
        write_single_reader, write_with_options, Compression, DiskEncryption, Layout, StoreInput,
        WriteOptions,
    };

    const NAME: &str = "ação/日本.bin";
    const PASSWORD: &[u8] = b"Public Android test password";

    fn archive(data: &[u8], compression: Compression, protection: DiskEncryption<'_>) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        let options = WriteOptions {
            compression,
            block_size: 65536,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        };
        write_single_reader(
            &mut out,
            NAME,
            data.len() as u64,
            &mut &data[..],
            options,
            1,
            protection,
        )
        .unwrap();
        out.into_inner()
    }

    fn sample() -> Vec<u8> {
        (0..200_000u32)
            .map(|i| {
                if (70_000..140_000).contains(&i) {
                    42
                } else {
                    (i % 251) as u8
                }
            })
            .collect()
    }

    const CODECS: [Compression; 5] = [
        Compression::Store,
        Compression::Lz { level: 7 },
        Compression::Lzh { level: 7 },
        Compression::Lzhp { level: 7 },
        Compression::VaptVupt,
    ];

    #[test]
    fn reads_plain_archives_with_every_codec_and_password_archives_with_both_kdfs() {
        let data = sample();
        // Key derivation is slow in debug builds, so each KDF runs with one codec.
        let mut cases: Vec<_> = CODECS
            .into_iter()
            .map(|c| (c, DiskEncryption::Plain))
            .collect();
        cases.push((
            Compression::VaptVupt,
            DiskEncryption::Password(PASSWORD, PasswordKdf::Pbkdf2),
        ));
        cases.push((
            Compression::Lzhp { level: 7 },
            DiskEncryption::Password(PASSWORD, PasswordKdf::Argon2id),
        ));
        {
            for (codec, protection) in cases {
                let encrypted = !matches!(protection, DiskEncryption::Plain);
                let bytes = archive(&data, codec, protection);
                let password = encrypted.then_some(PASSWORD);
                let listed = list(&mut Cursor::new(&bytes), password).unwrap();
                assert_eq!(listed.len(), 1);
                assert_eq!(
                    (listed[0].path.as_str(), listed[0].size),
                    (NAME, data.len() as u64)
                );
                verify(&mut Cursor::new(&bytes), password).unwrap();
                let mut out = Vec::new();
                let entry = extract(&mut Cursor::new(&bytes), password, 0, &mut out).unwrap();
                assert_eq!(entry, listed[0]);
                assert_eq!(out, data);
                if encrypted {
                    assert_eq!(bytes[7], 7, "format 1.7 for encrypted archives");
                    let error = list(&mut Cursor::new(&bytes), None).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    assert!(list(&mut Cursor::new(&bytes), Some(b"wrong password")).is_err());
                }
            }
        }
    }

    #[test]
    fn stage_writes_every_member_in_order_and_listing_encodes_them() {
        let dir = std::env::temp_dir().join(format!("zupt-android-stage-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let members: [(&str, Vec<u8>); 3] = [
            ("a/first.bin", sample()),
            ("empty", Vec::new()),
            ("último.txt", b"third member".to_vec()),
        ];
        let inputs: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(i, (name, data))| {
                let path = dir.join(format!("{i}"));
                std::fs::write(&path, data).unwrap();
                StoreInput {
                    path,
                    name: name.to_string(),
                }
            })
            .collect();
        let mut out = Cursor::new(Vec::new());
        let options = WriteOptions {
            compression: Compression::VaptVupt,
            block_size: 65536,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        };
        write_with_options(&mut out, &inputs, None, options).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let bytes = out.into_inner();
        let mut staged = Vec::new();
        let entries = stage(&mut Cursor::new(&bytes), None, &mut staged).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(names, ["a/first.bin", "empty", "último.txt"]);
        let expected: Vec<u8> = members
            .iter()
            .flat_map(|(_, d)| d.iter().copied())
            .collect();
        assert_eq!(staged, expected);
        assert_eq!(entries[0].blocks, 4);
        assert_eq!(entries[1].size, 0);
        let mut one = Vec::new();
        extract(&mut Cursor::new(&bytes), None, 2, &mut one).unwrap();
        assert_eq!(one, b"third member");
        let listing = encode_listing(&entries).unwrap();
        assert_eq!(&listing[..4], &3u32.to_be_bytes());
        let first = 4 + 4 + "a/first.bin".len();
        assert_eq!(
            &listing[first..first + 8],
            &(sample().len() as u64).to_be_bytes()
        );
    }

    #[test]
    fn rejects_recipient_archives_before_reading_names() {
        let private = RecipientKey::generate(Mode::Hybrid1024).unwrap();
        let public = RecipientKey::read(
            &private.public_bytes().unwrap()[..],
            Mode::Hybrid1024,
            false,
        )
        .unwrap();
        let bytes = archive(
            b"secret",
            Compression::Store,
            DiskEncryption::Recipient(&public),
        );
        let error = list(&mut Cursor::new(&bytes), Some(PASSWORD)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn corruption_fails_every_operation_and_index_is_bounded() {
        let data = sample();
        let mut bytes = archive(&data, Compression::VaptVupt, DiskEncryption::Plain);
        assert!(extract(&mut Cursor::new(&bytes), None, 1, &mut Vec::new()).is_err());
        // Corrupt the magic of a VaptVupt frame near the middle. An arbitrary
        // offset can land on a byte the decoder ignores, such as a frame's
        // mode hint, which leaves the restored data unchanged.
        let frames: Vec<usize> = bytes
            .windows(4)
            .enumerate()
            .filter(|(_, window)| *window == [0, 1, 0x56, 0x56])
            .map(|(offset, _)| offset)
            .collect();
        assert!(frames.len() > 1);
        bytes[frames[frames.len() / 2] + 2] ^= 0x40;
        assert!(list(&mut Cursor::new(&bytes), None).is_err());
        assert!(verify(&mut Cursor::new(&bytes), None).is_err());
        assert!(extract(&mut Cursor::new(&bytes), None, 0, &mut Vec::new()).is_err());
    }
}
