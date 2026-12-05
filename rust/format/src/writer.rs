// SPDX-License-Identifier: AGPL-3.0-or-later
// Wire layout from src/zupt_format.c, copyright 2025-2026 Cristian Cezar Moisés.
//! Plaintext and password-encrypted archives with STORE, ZUPT-LZ, LZHP or VaptVupt data and a STORE or LZH index.

mod dedup;
mod frame;
mod parallel;

use crate::checksum::{metadata_xxh64, seeded_xxh64, xxh64, Xxh64};
use crate::{index::check_member_names, invalid};
use frame::Frames;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", windows))]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};
use zupt_varint::encode_varint;

pub(crate) const MAX_FRAME: usize = 256 * 1024 * 1024;
// C parse_index budgets 256 MiB for decoded 4144-byte entries.
pub const MAX_STORE_ENTRIES: usize = MAX_FRAME / 4144;

pub struct StoreInput {
    pub path: PathBuf,
    pub name: String,
}

/// A command-line input rooted at an open directory. Its relative path is
/// reopened component-by-component with nofollow checks for every member.
#[cfg(any(target_os = "macos", windows))]
#[doc(hidden)]
pub struct PinnedStoreInput {
    pub name: String,
    pub root: Arc<File>,
    pub relative: PathBuf,
    #[cfg(windows)]
    pub identity: zupt_linux_io::FileIdentity,
}

/// Input bindings used by the command-line writer adapters.
#[doc(hidden)]
pub enum InputSet<'a> {
    Paths(&'a [StoreInput]),
    #[cfg(any(target_os = "macos", windows))]
    Pinned(&'a [PinnedStoreInput]),
}

fn bad_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn header(encrypted: bool) -> io::Result<[u8; 64]> {
    let mut bytes = [0; 64];
    bytes[..8].copy_from_slice(b"ZUPT\x1a\0\x01\x06");
    if encrypted {
        bytes[7] = crate::password::v17::MINOR;
        bytes[8..12].copy_from_slice(&crate::password::v17::FLAG.to_le_bytes());
    }
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("archive creation time precedes Unix epoch"))?
        .as_secs();
    let created = seconds
        .checked_mul(1_000_000_000)
        .ok_or_else(|| invalid("archive creation time overflow"))?;
    bytes[12..20].copy_from_slice(&created.to_le_bytes());
    let id = &mut bytes[20..36];
    crate::entropy::open()?.read_exact(id)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(bytes)
}

fn regular(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    meta.is_file()
}

fn same_file(before: &Metadata, after: &Metadata) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Ok(false);
        }
    }
    #[cfg(windows)]
    {
        // Stable Rust 1.93 does not expose Windows volume/file-index identity;
        // creation time strengthens this metadata fingerprint but is not an
        // inode-equivalent guarantee for the pre-open path check.
        if before.created()? != after.created()? {
            return Ok(false);
        }
    }
    Ok(regular(after) && before.len() == after.len() && before.modified()? == after.modified()?)
}

fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let before = fs::symlink_metadata(path)?;
    if !regular(&before) {
        return Err(bad_input("STORE input must be a regular file"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // Reject a swapped final symlink and avoid blocking if a FIFO replaces the
    // path between the metadata check and open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Do not follow a final reparse point, and deny concurrent write or
        // delete opens on the opened object while this read handle is active.
        options
            .share_mode(0x0000_0001) // FILE_SHARE_READ
            .custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened)? {
        return Err(invalid("STORE input changed while opening"));
    }
    Ok((file, opened))
}

#[cfg(unix)]
fn archive_mtime(meta: &Metadata) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    // C converts signed st_mtim.tv_sec to u64 before multiplying.
    Ok((meta.mtime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(meta.mtime_nsec() as u64))
}

#[cfg(not(unix))]
fn archive_mtime(meta: &Metadata) -> io::Result<u64> {
    let elapsed = meta
        .modified()?
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("input mtime precedes Unix epoch"))?;
    elapsed
        .as_nanos()
        .try_into()
        .map_err(|_| invalid("input mtime overflow"))
}

fn varint(value: u64, buffer: &mut [u8; 10]) -> &[u8] {
    let len = encode_varint(value, buffer).expect("ten bytes fit every u64");
    &buffer[..len]
}

fn write_frame(
    out: &mut impl Write,
    kind: u8,
    codec: u8,
    raw_len: usize,
    payload: &[u8],
    checksum: u64,
) -> io::Result<()> {
    write_frame_flags(out, [0xbb, 1, kind], codec, 0, raw_len, payload, checksum)
}

fn write_frame_flags(
    out: &mut impl Write,
    marker: [u8; 3],
    codec: u8,
    flags: u8,
    raw_len: usize,
    payload: &[u8],
    checksum: u64,
) -> io::Result<()> {
    out.write_all(&marker)?;
    out.write_all(&[codec, 0, flags, 0])?;
    let mut buffer = [0; 10];
    out.write_all(varint(raw_len as u64, &mut buffer))?;
    out.write_all(varint(payload.len() as u64, &mut buffer))?;
    out.write_all(&checksum.to_le_bytes())?;
    out.write_all(payload)
}

/// Write a complete archive to an empty seekable output. On error the caller
/// owns disposal of any partial output. DATA frames contain at most `block_size` bytes.
pub fn write_store(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    block_size: usize,
) -> io::Result<()> {
    write_store_with_metadata(out, inputs, block_size, None)
}

/// When metadata from directory collection is supplied, check the opened file
/// against its collected identity, size and modification time before reading.
pub fn write_store_with_metadata(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    block_size: usize,
    collected: Option<&[Metadata]>,
) -> io::Result<()> {
    write_archive(out, inputs, block_size, collected, Compression::Store)
}

#[derive(Clone, Copy)]
pub enum Compression {
    Store,
    Lz { level: u8 },
    Lzh { level: u8 },
    Lzhp { level: u8 },
    VaptVupt,
    VaptVuptLevel { level: u8 },
}

impl Compression {
    pub fn name(self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Lz { .. } => "ZUPT-LZ",
            Self::Lzh { .. } => "ZUPT-LZH",
            Self::Lzhp { .. } => "ZUPT-LZHP",
            Self::VaptVupt | Self::VaptVuptLevel { .. } => "VaptVupt",
        }
    }
}

fn write_data(
    frames: &mut Frames<'_, impl Write + Seek>,
    compression: Compression,
    chunk: &[u8],
    checksum: u64,
) -> io::Result<u64> {
    let (codec, encoded) = encode_data(compression, chunk, checksum)?;
    let encoded = encoded.map(Zeroizing::new);
    let payload = encoded.as_ref().map_or(chunk, |bytes| bytes.as_slice());
    frames.write(0, codec, chunk.len(), payload, checksum)
}

fn encode_data(
    compression: Compression,
    chunk: &[u8],
    checksum: u64,
) -> io::Result<(u8, Option<Vec<u8>>)> {
    let (codec, encoded) = match compression {
        Compression::Store => (0, None),
        Compression::Lz { level } => (8, crate::lz_encode::compress(chunk, level)?),
        Compression::Lzh { level } => (9, crate::lzh::encode::compress(chunk, level)?),
        Compression::Lzhp { level } => (10, crate::lzh::predict::compress(chunk, level)?),
        Compression::VaptVupt => (16, crate::vv_encode::compress(chunk, checksum, 7)?),
        Compression::VaptVuptLevel { level } => {
            (16, crate::vv_encode::compress(chunk, checksum, level)?)
        }
    };
    Ok((if encoded.is_some() { codec } else { 0 }, encoded))
}

struct MemberData {
    offset: u64,
    blocks: u32,
    stored_size: u64,
    hash: u64,
}

impl MemberData {
    fn flat(offset: u64, size: u64, block_size: usize) -> io::Result<Self> {
        Ok(Self {
            offset,
            blocks: u32::try_from(size.div_ceil(block_size as u64))
                .map_err(|_| bad_input("too many blocks in file"))?,
            stored_size: 0,
            hash: 0,
        })
    }
}

fn flat_member(
    frames: &mut Frames<'_, impl Write + Seek>,
    file: &mut dyn Read,
    size: u64,
    data: &mut Vec<u8>,
    block_size: usize,
    compression: Compression,
    mut dedup: Option<&mut dedup::Index>,
) -> io::Result<MemberData> {
    let mut entry = MemberData::flat(frames.output.stream_position()?, size, block_size)?;
    let needed = size.min(block_size as u64) as usize;
    if needed > data.len() {
        // Clear the old allocation before reserve can move it.
        data.zeroize();
        data.try_reserve_exact(needed)?;
        data.resize(needed, 0);
    }
    let mut remaining = size;
    while remaining != 0 {
        let len = remaining.min(block_size as u64) as usize;
        let chunk = &mut data[..len];
        file.read_exact(chunk)?;
        let checksum = xxh64(chunk);
        entry.hash = if entry.hash == 0 {
            checksum
        } else {
            seeded_xxh64(chunk, entry.hash)
        };
        entry.stored_size += match dedup.as_deref_mut() {
            Some(index) => index.write(frames, compression, chunk, checksum)?,
            None => write_data(frames, compression, chunk, checksum)?,
        };
        remaining -= len as u64;
    }
    Ok(entry)
}

struct SolidStream {
    pending: Zeroizing<Vec<u8>>,
    size: u64,
    blocks: u64,
}

impl SolidStream {
    fn new(block_size: usize) -> io::Result<Self> {
        let mut pending = Zeroizing::new(Vec::new());
        // Allocate the complete block before any member plaintext enters it.
        pending.try_reserve_exact(block_size)?;
        Ok(Self {
            pending,
            size: 0,
            blocks: 0,
        })
    }
    fn flush_block(
        &mut self,
        frames: &mut Frames<'_, impl Write + Seek>,
        compression: Compression,
    ) -> io::Result<()> {
        if !self.pending.is_empty() {
            write_data(frames, compression, &self.pending, xxh64(&self.pending))?;
            self.blocks += 1;
            self.pending.zeroize();
        }
        Ok(())
    }

    fn member(
        &mut self,
        frames: &mut Frames<'_, impl Write + Seek>,
        file: &mut dyn Read,
        size: u64,
        block_size: usize,
        compression: Compression,
    ) -> io::Result<MemberData> {
        let offset = self.size;
        if size > crate::solid::MAX_SOLID_SIZE - offset {
            return Err(bad_input("solid stream exceeds reader size limit"));
        }
        let mut remaining = size;
        let mut hash = Xxh64::new(0);
        while remaining != 0 {
            let len = remaining.min((block_size - self.pending.len()) as u64) as usize;
            let start = self.pending.len();
            self.pending.try_reserve(len)?;
            self.pending.resize(start + len, 0);
            let bytes = &mut self.pending[start..];
            file.read_exact(bytes)?;
            hash.update(bytes);
            if self.pending.len() == block_size {
                self.flush_block(frames, compression)?;
            }
            remaining -= len as u64;
        }
        self.size += size;
        Ok(MemberData {
            offset,
            blocks: 0,
            stored_size: 0,
            hash: if size == 0 { 0 } else { hash.digest() },
        })
    }
}

pub fn write_archive(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    block_size: usize,
    collected: Option<&[Metadata]>,
    compression: Compression,
) -> io::Result<()> {
    write_with_layout(
        out,
        inputs,
        block_size,
        collected,
        compression,
        Layout::Flat,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Flat,
    Dedup,
    Solid,
}

/// Stream a plaintext archive to an empty output. Solid members share DATA
/// frames and use logical byte offsets into their concatenated contents.
pub fn write_with_layout(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    block_size: usize,
    collected: Option<&[Metadata]>,
    compression: Compression,
    layout: Layout,
) -> io::Result<()> {
    let level = match compression {
        Compression::Lz { level }
        | Compression::Lzh { level }
        | Compression::Lzhp { level }
        | Compression::VaptVuptLevel { level } => level,
        _ => 7,
    };
    write_with_index_level(
        out,
        inputs,
        block_size,
        collected,
        compression,
        layout,
        level,
    )
}

pub fn write_with_index_level(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    block_size: usize,
    collected: Option<&[Metadata]>,
    compression: Compression,
    layout: Layout,
    index_level: u8,
) -> io::Result<()> {
    write_with_options(
        out,
        inputs,
        collected,
        WriteOptions {
            block_size,
            compression,
            layout,
            index_level,
            comment: crate::ArchiveComment::default(),
        },
    )
}

pub struct WriteOptions {
    pub block_size: usize,
    pub compression: Compression,
    pub layout: Layout,
    pub index_level: u8,
    pub comment: crate::ArchiveComment,
}

/// Credentials for writing a disk image or a single streamed archive member.
pub enum DiskEncryption<'a> {
    Plain,
    Password(&'a [u8], crate::password::PasswordKdf),
    Recipient(&'a crate::pq::RecipientKey),
}

impl DiskEncryption<'_> {
    fn prepare(self) -> io::Result<Option<crate::password::Encryption>> {
        match self {
            Self::Plain => Ok(None),
            Self::Password(password, kdf) => {
                crate::password::Encryption::new(password, kdf).map(Some)
            }
            Self::Recipient(key) => crate::password::Encryption::recipient(key).map(Some),
        }
    }
}

/// Verified index facts for a disk image. The hash is the chained per-block
/// XXH64 value stored in the index. `legacy_disk_integrity` reports whether
/// whole-image verification or legacy reference/index authentication is absent.
#[derive(Debug, Clone)]
pub struct DiskImageSummary {
    pub name: String,
    pub size: u64,
    pub content_hash: u64,
    pub blocks: u32,
    pub legacy_disk_integrity: crate::LegacyDiskIntegrity,
    pub legacy_without_trailer: bool,
}

/// Validate the portable basename used for a raw disk image in the index.
pub fn validate_disk_image_name(name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() >= 4096
        || name == "."
        || name == ".."
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || bytes.iter().any(|&byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(bad_input("invalid disk image basename"));
    }
    let stem = name.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|prefix| {
            upper.strip_prefix(prefix).is_some_and(|suffix| {
                suffix.len() == 1 && matches!(suffix.as_bytes()[0], b'1'..=b'9')
            })
        });
    if reserved {
        return Err(bad_input("reserved disk image basename"));
    }
    Ok(())
}

/// Use the source leaf when portable, otherwise the C-compatible fallback.
pub fn disk_image_label(source: &str) -> String {
    let leaf = source.rsplit(['/', '\\']).next().unwrap_or("");
    if validate_disk_image_name(leaf).is_ok() {
        leaf.to_owned()
    } else {
        "disk-image.raw".to_owned()
    }
}

fn disk_input_size(_image: &File, metadata: &Metadata) -> io::Result<u64> {
    if regular(metadata) {
        return Ok(metadata.len());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_block_device() {
            return zupt_linux_io::block_device_capacity(_image);
        }
    }
    Err(bad_input(
        "disk image source must be a regular file or supported block device",
    ))
}

/// Stream one nonempty raw image into a disk-image archive. The output must be
/// empty and seekable. On failure, the caller discards the partial archive.
pub fn write_disk_image(
    out: &mut (impl Write + Seek),
    image: &mut File,
    name: &str,
    options: WriteOptions,
    encryption: DiskEncryption<'_>,
) -> io::Result<DiskImageSummary> {
    let before = image.metadata()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::FileTypeExt;
        if before.file_type().is_char_device() || before.file_type().is_block_device() {
            let geometry = zupt_linux_io::posix::disk_device_geometry(image)?;
            image.rewind()?;
            let mut aligned = crate::disk_device::SectorReader::new(image, geometry.0, geometry.1)?;
            return write_disk_image_with_size(
                out,
                &mut aligned,
                name,
                geometry.0,
                options,
                encryption,
                |source| {
                    if zupt_linux_io::posix::disk_device_geometry(source.input)? != geometry {
                        return Err(invalid("disk device geometry changed while streaming"));
                    }
                    Ok(())
                },
            );
        }
    }
    let size = disk_input_size(image, &before)?;
    image.rewind()?;
    write_disk_image_with_size(out, image, name, size, options, encryption, |image| {
        if regular(&before) {
            match image.read_exact(&mut [0u8; 1]) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(e) => return Err(e),
                Ok(()) => return Err(invalid("disk image grew while streaming")),
            }
            if !same_file(&before, &image.metadata()?)? {
                return Err(invalid("disk image changed while streaming"));
            }
        } else if disk_input_size(image, &image.metadata()?)? != size {
            return Err(invalid("disk device capacity changed while streaming"));
        }
        Ok(())
    })
}

/// Read exactly the established device capacity and recheck the held source
/// before writing the archive index. Device reads need not report EOF.
pub(crate) fn write_disk_image_with_size<R: Read>(
    out: &mut (impl Write + Seek),
    image: &mut R,
    name: &str,
    size: u64,
    options: WriteOptions,
    encryption: DiskEncryption<'_>,
    verify: impl FnOnce(&mut R) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    validate_disk_image_name(name)?;
    let WriteOptions {
        block_size,
        compression,
        layout,
        index_level,
        comment,
    } = options;
    if !(1..=MAX_FRAME).contains(&block_size) {
        return Err(bad_input("invalid disk image block size"));
    }
    if layout == Layout::Solid || !comment.as_bytes().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "disk images require flat or deduplicated layout without a comment",
        ));
    }
    if out.seek(SeekFrom::End(0))? != 0 {
        return Err(bad_input("disk image output must be empty"));
    }
    if size == 0 {
        return Err(bad_input("disk image source is empty"));
    }
    let block_count = size.div_ceil(block_size as u64);
    let _ = u32::try_from(block_count).map_err(|_| bad_input("too many disk image blocks"))?;
    let encryption = encryption.prepare()?;
    let mut header = header(encryption.is_some())?;
    let mut flags = u32::from_le_bytes(header[8..12].try_into().unwrap()) | 64 | 2048;
    let mut dedup = if layout == Layout::Dedup {
        flags |= 128;
        Some(dedup::Index::new(block_count)?)
    } else {
        None
    };
    if let Some(encryption) = &encryption {
        flags |= 1
            | 256
            | 512
            | if encryption.is_recipient() { 8 } else { 0 }
            | if layout == Layout::Dedup { 1024 } else { 0 };
        header[36..44].copy_from_slice(&64u64.to_le_bytes());
    }
    header[8..12].copy_from_slice(&flags.to_le_bytes());
    out.write_all(&header)?;
    if let Some(encryption) = &encryption {
        let envelope = encryption.envelope();
        write_frame_flags(
            out,
            [0xbb, crate::password::v17::FRAME, 3],
            0,
            0,
            envelope.len(),
            envelope,
            xxh64(envelope),
        )?;
    }
    // Disk C uses one archive-wide logical block counter starting at zero.
    let mut frames = Frames {
        output: out,
        encryption,
        sequence: 0,
    };
    let mut data = Zeroizing::new(Vec::new());
    let entry = flat_member(
        &mut frames,
        image,
        size,
        &mut data,
        block_size,
        compression,
        dedup.as_mut(),
    )?;
    verify(image)?;
    let mut index = Zeroizing::new(Vec::new());
    let mut scalar = [0; 10];
    index.extend_from_slice(varint(1, &mut scalar));
    let name_bytes = name.as_bytes();
    index.extend_from_slice(varint(name_bytes.len() as u64, &mut scalar));
    index.extend_from_slice(name_bytes);
    let archived_at = u64::from_le_bytes(header[12..20].try_into().unwrap());
    for field in [
        size,
        entry.stored_size,
        archived_at,
        entry.hash,
        entry.offset,
    ] {
        index.extend_from_slice(&field.to_le_bytes());
    }
    index.extend_from_slice(varint(u64::from(entry.blocks), &mut scalar));
    index.extend_from_slice(&0u32.to_le_bytes());
    let index_offset = frames.output.stream_position()?;
    let encoded = crate::lzh::encode::compress(&index, index_level)?.map(Zeroizing::new);
    let (codec, payload) = match encoded.as_ref() {
        Some(bytes) => (9, bytes.as_slice()),
        None => (0, index.as_slice()),
    };
    frames.write(2, codec, index.len(), payload, xxh64(&index))?;
    let mut fields = [0u8; 24];
    fields[..8].copy_from_slice(&index_offset.to_le_bytes());
    fields[8..16].copy_from_slice(&u64::from(entry.blocks).to_le_bytes());
    fields[16..].copy_from_slice(&frames.output.stream_position()?.to_le_bytes());
    frames.output.write_all(&fields)?;
    frames.output.write_all(b"ZEND\x01\0\0\0")?;
    let trailer = if let Some(encryption) = &frames.encryption {
        encryption.metadata_tag(&header, &fields)?
    } else {
        let mut trailer = [0; 32];
        trailer[..8].copy_from_slice(&metadata_xxh64(&header, &fields).to_le_bytes());
        trailer
    };
    frames.output.write_all(&trailer)?;
    Ok(DiskImageSummary {
        name: name.to_owned(),
        size,
        content_hash: entry.hash,
        blocks: entry.blocks,
        legacy_disk_integrity: crate::LegacyDiskIntegrity::default(),
        legacy_without_trailer: false,
    })
}

pub fn write_with_options(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    collected: Option<&[Metadata]>,
    options: WriteOptions,
) -> io::Result<()> {
    write_with_threads(out, inputs, collected, options, 1)
}

/// Write flat DATA frames concurrently, retaining input order. Zero selects
/// the available CPUs. Solid and deduplicated archives use their serial writers.
pub fn write_with_threads(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    collected: Option<&[Metadata]>,
    options: WriteOptions,
    threads: usize,
) -> io::Result<()> {
    write(out, inputs, collected, options, threads, None)
}

/// Write a password-encrypted archive using fresh OS salts and per-frame nonces.
/// Encryption is sequential. The caller must discard partial output on error
/// and publish only after successful completion and durable flushing.
pub fn write_with_password(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    collected: Option<&[Metadata]>,
    options: WriteOptions,
    password: &[u8],
    kdf: crate::password::PasswordKdf,
) -> io::Result<()> {
    let encryption = crate::password::Encryption::new(password, kdf)?;
    write(out, inputs, collected, options, 1, Some(encryption))
}

/// Write a native hybrid or PQ-only archive with fresh encapsulation and nonces.
/// As for password writing, publication and partial-output disposal belong to the caller.
pub fn write_with_recipient(
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    collected: Option<&[Metadata]>,
    options: WriteOptions,
    recipient: &crate::pq::RecipientKey,
) -> io::Result<()> {
    write(
        out,
        inputs,
        collected,
        options,
        1,
        Some(crate::password::Encryption::recipient(recipient)?),
    )
}

enum OpenInput<'a> {
    Path {
        path: &'a Path,
        file: File,
        initial: Metadata,
    },
    #[cfg(any(target_os = "macos", windows))]
    Pinned {
        root: &'a File,
        relative: &'a Path,
        file: File,
        initial: Metadata,
        #[cfg(windows)]
        identity: zupt_linux_io::FileIdentity,
    },
    Reader {
        input: &'a mut dyn Read,
        size: u64,
        modified: u64,
    },
}

trait InputSource {
    fn name(&self) -> &str;
    fn open(&self) -> io::Result<OpenInput<'_>>;
}

impl InputSource for StoreInput {
    fn name(&self) -> &str {
        &self.name
    }

    fn open(&self) -> io::Result<OpenInput<'_>> {
        let (file, initial) = open_regular(&self.path)?;
        Ok(OpenInput::Path {
            path: &self.path,
            file,
            initial,
        })
    }
}

#[cfg(any(target_os = "macos", windows))]
impl InputSource for PinnedStoreInput {
    fn name(&self) -> &str {
        &self.name
    }

    fn open(&self) -> io::Result<OpenInput<'_>> {
        #[cfg(target_os = "macos")]
        let file = zupt_linux_io::posix::open_regular_beneath(&self.root, &self.relative)?;
        #[cfg(windows)]
        let file = zupt_linux_io::open_regular_beneath(&self.root, &self.relative)?;
        #[cfg(windows)]
        if zupt_linux_io::file_identity(&file)? != self.identity {
            return Err(invalid("STORE input changed since directory collection"));
        }
        let initial = file.metadata()?;
        Ok(OpenInput::Pinned {
            root: &self.root,
            relative: &self.relative,
            file,
            initial,
            #[cfg(windows)]
            identity: self.identity,
        })
    }
}

impl OpenInput<'_> {
    fn metadata(&self) -> &Metadata {
        match self {
            Self::Path { initial, .. } => initial,
            #[cfg(any(target_os = "macos", windows))]
            Self::Pinned { initial, .. } => initial,
            Self::Reader { .. } => unreachable!("reader inputs have no collected metadata"),
        }
    }

    fn data(&mut self) -> io::Result<(&mut dyn Read, u64, u64)> {
        match self {
            Self::Path { file, initial, .. } => Ok((file, initial.len(), archive_mtime(initial)?)),
            #[cfg(any(target_os = "macos", windows))]
            Self::Pinned { file, initial, .. } => {
                Ok((file, initial.len(), archive_mtime(initial)?))
            }
            Self::Reader {
                input,
                size,
                modified,
            } => Ok((*input, *size, *modified)),
        }
    }

    fn check_identity(&self) -> io::Result<()> {
        if let Self::Path {
            path,
            file,
            initial,
        } = self
        {
            if !same_file(initial, &file.metadata()?)?
                || !same_file(initial, &fs::symlink_metadata(path)?)?
            {
                return Err(invalid("STORE input changed while streaming"));
            }
        }
        #[cfg(any(target_os = "macos", windows))]
        if let Self::Pinned {
            root,
            relative,
            file,
            initial,
            #[cfg(windows)]
            identity,
        } = self
        {
            #[cfg(target_os = "macos")]
            let current = zupt_linux_io::posix::open_regular_beneath(root, relative)?;
            #[cfg(windows)]
            let current = zupt_linux_io::open_regular_beneath(root, relative)?;
            #[cfg(target_os = "macos")]
            if !same_file(initial, &file.metadata()?)? || !same_file(initial, &current.metadata()?)?
            {
                return Err(invalid("STORE input changed while streaming"));
            }
            #[cfg(windows)]
            if !same_file(initial, &file.metadata()?)?
                || !same_file(initial, &current.metadata()?)?
                || zupt_linux_io::file_identity(file)? != *identity
                || zupt_linux_io::file_identity(&current)? != *identity
            {
                return Err(invalid("STORE input changed while streaming"));
            }
        }
        Ok(())
    }
}

/// Write one archive member from a borrowed, length-delimited reader. Its
/// timestamp is the time of compression. The reader must end at exactly
/// `size` bytes. Callers discard partial output if any read or write fails.
pub fn write_single_reader(
    out: &mut (impl Write + Seek),
    name: &str,
    size: u64,
    reader: &mut dyn Read,
    options: WriteOptions,
    threads: usize,
    encryption: DiskEncryption<'_>,
) -> io::Result<()> {
    let modified = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("input mtime precedes Unix epoch"))?
        .as_nanos()
        .try_into()
        .map_err(|_| invalid("input mtime overflow"))?;
    let mut member = Some(OpenInput::Reader {
        input: reader,
        size,
        modified,
    });
    write_members(
        out,
        std::iter::once(name),
        options,
        threads,
        encryption.prepare()?,
        |block| size.div_ceil(block as u64),
        |_| Ok(member.take().expect("single member opened once")),
    )
}

fn write<T: InputSource>(
    out: &mut (impl Write + Seek),
    inputs: &[T],
    collected: Option<&[Metadata]>,
    options: WriteOptions,
    threads: usize,
    encryption: Option<crate::password::Encryption>,
) -> io::Result<()> {
    if collected.is_some_and(|snapshot| snapshot.len() != inputs.len()) {
        return Err(bad_input("incomplete STORE input metadata"));
    }
    write_members(
        out,
        inputs.iter().map(InputSource::name),
        options,
        threads,
        encryption,
        |block| {
            collected.map_or(u64::MAX, |files| {
                files
                    .iter()
                    .map(|file| file.len().div_ceil(block as u64))
                    .fold(0, u64::saturating_add)
            })
        },
        |i| {
            let opened = inputs[i].open()?;
            if let Some(snapshot) = collected {
                if !same_file(&snapshot[i], opened.metadata())? {
                    return Err(invalid("STORE input changed since directory collection"));
                }
            }
            Ok(opened)
        },
    )
}

#[doc(hidden)]
pub fn write_with_inputs(
    out: &mut (impl Write + Seek),
    inputs: InputSet<'_>,
    collected: Option<&[Metadata]>,
    options: WriteOptions,
    threads: usize,
    encryption: DiskEncryption<'_>,
) -> io::Result<()> {
    let encryption = encryption.prepare()?;
    match inputs {
        InputSet::Paths(inputs) => write(out, inputs, collected, options, threads, encryption),
        #[cfg(any(target_os = "macos", windows))]
        InputSet::Pinned(inputs) => write(out, inputs, collected, options, threads, encryption),
    }
}

fn write_members<'name, 'input>(
    out: &mut (impl Write + Seek),
    names: impl ExactSizeIterator<Item = &'name str> + Clone,
    options: WriteOptions,
    threads: usize,
    encryption: Option<crate::password::Encryption>,
    estimate_blocks: impl FnOnce(usize) -> u64,
    mut open: impl FnMut(usize) -> io::Result<OpenInput<'input>>,
) -> io::Result<()> {
    let WriteOptions {
        block_size,
        compression,
        layout,
        index_level,
        comment,
    } = options;
    if !(1..=MAX_FRAME).contains(&block_size) {
        return Err(bad_input("invalid STORE block size"));
    }
    if names.len() > MAX_STORE_ENTRIES {
        return Err(bad_input("too many STORE entries"));
    }
    // One path-length varint (at most two bytes), five u64s, a u32 block
    // count varint (at most five bytes), and fixed u32 attributes per entry.
    let mut capacity = 10;
    for name in names.clone() {
        if !(1..4096).contains(&name.len()) {
            return Err(bad_input("invalid index path length"));
        }
        capacity += name.len() + 2 + 40 + 5 + 4;
    }
    check_member_names(names.clone())?;
    if out.seek(SeekFrom::End(0))? != 0 {
        return Err(bad_input("STORE output must be empty"));
    }
    let mut index = Zeroizing::new(Vec::new());
    index.try_reserve_exact(capacity.min(MAX_FRAME))?;
    let mut scalar = [0; 10];
    index.extend_from_slice(varint(names.len() as u64, &mut scalar));
    let mut header = header(encryption.is_some())?;
    let mut dedup = if layout == Layout::Dedup {
        header[8] = 128;
        let estimate = estimate_blocks(block_size);
        Some(dedup::Index::new(estimate)?)
    } else {
        None
    };
    let mut solid = if layout == Layout::Solid {
        Some(SolidStream::new(block_size.max(512 * 1024))?)
    } else {
        None
    };
    // The C solid writer falls back to STORE when ZUPT-LZ is requested.
    let compression = match (layout, compression) {
        (Layout::Solid, Compression::Lz { .. }) => Compression::Store,
        _ => compression,
    };
    let block_size = if solid.is_some() {
        header[8] = 2;
        block_size.max(512 * 1024)
    } else {
        block_size
    };
    let pool = if encryption.is_none() && layout == Layout::Flat {
        parallel::Pool::start(threads, compression, block_size)
    } else {
        None
    };
    if pool.is_some() {
        header[8] |= 4; // ZUPT_FLAG_MULTITHREADED
    }
    if let Some(encryption) = &encryption {
        let flags = u32::from_le_bytes(header[8..12].try_into().unwrap())
            | 1
            | 256
            | 512
            | if encryption.is_recipient() { 8 } else { 0 }
            | if layout == Layout::Dedup { 1024 } else { 0 };
        header[8..12].copy_from_slice(&flags.to_le_bytes());
        header[36..44].copy_from_slice(&64u64.to_le_bytes());
    }
    out.write_all(&header)?;
    if let Some(encryption) = &encryption {
        let envelope = encryption.envelope();
        write_frame_flags(
            out,
            [0xbb, crate::password::v17::FRAME, 3],
            0,
            0,
            envelope.len(),
            envelope,
            xxh64(envelope),
        )?;
    }
    let mut frames = Frames {
        output: out,
        encryption,
        sequence: 1 << 32,
    };
    let mut data = Zeroizing::new(Vec::new());
    let mut total_blocks = 0u64;
    for (i, name) in names.enumerate() {
        let mut member = open(i)?;
        let (file, size, modified) = member.data()?;
        if layout != Layout::Solid {
            frames.sequence = ((i + 1) as u64) << 32;
        }
        let entry = match (&mut solid, &pool) {
            (_, Some(pool)) => pool.member(frames.output, file, size, block_size)?,
            (Some(stream), None) => {
                stream.member(&mut frames, file, size, block_size, compression)?
            }
            (None, None) => flat_member(
                &mut frames,
                file,
                size,
                &mut data,
                block_size,
                compression,
                dedup.as_mut(),
            )?,
        };
        match file.read_exact(&mut [0u8; 1]) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e),
            Ok(()) => return Err(invalid("STORE input grew while streaming")),
        }
        member.check_identity()?;

        let name = name.as_bytes();
        let mut count_buf = [0; 10];
        let name_len = varint(name.len() as u64, &mut scalar);
        let block_count = varint(u64::from(entry.blocks), &mut count_buf);
        if index.len() + name_len.len() + name.len() + 44 + block_count.len() > MAX_FRAME {
            return Err(bad_input("index exceeds frame size limit"));
        }
        index.extend_from_slice(name_len);
        index.extend_from_slice(name);
        for field in [size, entry.stored_size, modified, entry.hash, entry.offset] {
            index.extend_from_slice(&field.to_le_bytes());
        }
        index.extend_from_slice(block_count);
        let attributes: u32 = if layout == Layout::Solid { 0 } else { 0o644 };
        index.extend_from_slice(&attributes.to_le_bytes());
        total_blocks += u64::from(entry.blocks);
    }
    if let Some(mut stream) = solid {
        stream.flush_block(&mut frames, compression)?;
        total_blocks = stream.blocks + 1; // Solid footers also count the index frame.
    }
    let comment = comment.as_bytes();
    if !comment.is_empty() {
        let offset = frames.output.stream_position()?;
        frames.write(5, 0, comment.len(), comment, xxh64(comment))?;
        let resume = frames.output.stream_position()?;
        header[44..52].copy_from_slice(&offset.to_le_bytes());
        frames.output.seek(SeekFrom::Start(44))?;
        frames.output.write_all(&header[44..52])?;
        frames.output.seek(SeekFrom::Start(resume))?;
        total_blocks += 1;
    }
    let index_offset = frames.output.stream_position()?;
    let encoded = crate::lzh::encode::compress(&index, index_level)?.map(Zeroizing::new);
    let (codec, payload) = match encoded.as_ref() {
        Some(bytes) => (9, bytes.as_slice()),
        None => (0, index.as_slice()),
    };
    frames.write(2, codec, index.len(), payload, xxh64(&index))?;
    // C's archive_checksum field stores the offset of the footer itself.
    let mut fields = [0; 24];
    fields[..8].copy_from_slice(&index_offset.to_le_bytes());
    fields[8..16].copy_from_slice(&total_blocks.to_le_bytes());
    fields[16..].copy_from_slice(&frames.output.stream_position()?.to_le_bytes());
    frames.output.write_all(&fields)?;
    frames.output.write_all(b"ZEND\x01\0\0\0")?;
    let trailer = if let Some(encryption) = &frames.encryption {
        encryption.metadata_tag(&header, &fields)?
    } else {
        let mut trailer = [0; 32];
        trailer[..8].copy_from_slice(&metadata_xxh64(&header, &fields).to_le_bytes());
        trailer
    };
    frames.output.write_all(&trailer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[cfg(unix)]
    #[test]
    fn regular_input_open_accepts_files_and_rejects_symlinks_and_fifos() -> io::Result<()> {
        use std::{
            os::unix::fs::{symlink, DirBuilderExt},
            process::Command,
        };

        let mut nonce = [0; 16];
        crate::entropy::open()?.read_exact(&mut nonce)?;
        let root =
            std::env::temp_dir().join(format!("zupt-regular-{:032x}", u128::from_be_bytes(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let regular_path = root.join("regular");
        fs::write(&regular_path, b"ordinary input")?;
        let (mut file, metadata) = open_regular(&regular_path)?;
        assert_eq!(metadata.len(), 14);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"ordinary input");

        let link = root.join("link");
        symlink("regular", &link)?;
        assert!(open_regular(&link).is_err());

        let fifo = root.join("fifo");
        assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
        assert!(open_regular(&fifo).is_err());
        fs::remove_dir_all(root)
    }

    #[cfg(windows)]
    #[test]
    fn regular_input_open_denies_conflicting_writes_until_close() -> io::Result<()> {
        let mut nonce = [0; 16];
        crate::entropy::open()?.read_exact(&mut nonce)?;
        let path =
            std::env::temp_dir().join(format!("zupt-input-{:032x}", u128::from_be_bytes(nonce)));
        File::create_new(&path)?.write_all(b"ordinary input")?;
        let (reader, _) = open_regular(&path)?;
        let error = OpenOptions::new()
            .write(true)
            .open(&path)
            .expect_err("a live archive reader must deny a conflicting write handle");
        assert_eq!(error.raw_os_error(), Some(32)); // ERROR_SHARING_VIOLATION
        drop(reader);
        OpenOptions::new().write(true).open(&path)?;
        fs::remove_file(path)
    }

    #[test]
    fn rejects_input_that_no_longer_matches_directory_snapshot() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let original = fs::metadata(fixtures.join("mixed.zupt")).unwrap();
        let changed = StoreInput {
            path: fixtures.join("ctx-literals.bin"),
            name: "entry.bin".into(),
        };
        let mut out = Cursor::new(Vec::new());
        let err =
            write_store_with_metadata(&mut out, &[changed], 65536, Some(&[original])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(out.get_ref().len(), 64); // Only the header precedes the first member.
    }
}
