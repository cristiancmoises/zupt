// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full validation and capacity checks before writing to a raw device.
use crate::{password::EncryptedBlocks, store::restore_disk_blocks, writer::DiskImageSummary};
use std::{
    fs::File,
    io::{self, Write},
};
use zeroize::Zeroizing;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

// Match the format's existing maximum data-frame allocation.

fn sector_bytes(sector: u32) -> io::Result<usize> {
    let size = sector as usize;
    if size == 0 || size > crate::writer::MAX_FRAME {
        return Err(invalid("unsupported device sector size"));
    }
    Ok(size)
}

/// Darwin character devices require the start and end of each read to be
/// logical-sector aligned even when the requested archive frame is smaller.
#[cfg(any(target_os = "macos", test))]
pub(crate) struct SectorReader<R> {
    pub(crate) input: R,
    buffer: Zeroizing<Vec<u8>>,
    offset: usize,
    valid: usize,
    remaining: u64,
}

#[cfg(any(target_os = "macos", test))]
impl<R: io::Read> SectorReader<R> {
    pub(crate) fn new(input: R, capacity: u64, sector: u32) -> io::Result<Self> {
        let sector = sector_bytes(sector)?;
        if !capacity.is_multiple_of(sector as u64) {
            return Err(invalid("invalid device geometry"));
        }
        let batch = sector * (65536 / sector).max(1);
        let mut buffer = Zeroizing::new(Vec::new());
        buffer.try_reserve_exact(batch)?;
        buffer.resize(batch, 0);
        Ok(Self {
            input,
            buffer,
            offset: 0,
            valid: 0,
            remaining: capacity,
        })
    }
}

#[cfg(any(target_os = "macos", test))]
impl<R: io::Read> io::Read for SectorReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.offset == self.valid {
            if self.remaining == 0 {
                return Ok(0);
            }
            let length = self.remaining.min(self.buffer.len() as u64) as usize;
            if let Err(error) = self.input.read_exact(&mut self.buffer[..length]) {
                // The underlying device may have advanced before the error.
                // Never expose a partial or stale batch if the caller retries.
                self.remaining = 0;
                return Err(error);
            }
            self.valid = length;
            self.remaining -= length as u64;
            self.offset = 0;
        }
        let count = out.len().min(self.valid - self.offset);
        out[..count].copy_from_slice(&self.buffer[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

struct SectorWriter<'a, W> {
    file: &'a mut W,
    sector: usize,
    pending: Zeroizing<Vec<u8>>,
}

impl<W: Write> Write for SectorWriter<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let length = bytes.len();
        if !self.pending.is_empty() {
            let count = (self.sector - self.pending.len()).min(bytes.len());
            self.pending.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.pending.len() == self.sector {
                self.file.write_all(&self.pending)?;
                self.pending.clear();
            }
        }
        let prefix = bytes.len() - bytes.len() % self.sector;
        self.file.write_all(&bytes[..prefix])?;
        self.pending.extend_from_slice(&bytes[prefix..]);
        Ok(length)
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            return Err(invalid("incomplete final device sector"));
        }
        self.file.flush()
    }
}

fn check_capacity(size: u64, capacity: u64, sector: u32) -> io::Result<usize> {
    let sector = sector_bytes(sector)?;
    if capacity == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot determine restore device capacity safely",
        ));
    }
    if size > capacity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "disk image exceeds restore device capacity",
        ));
    }
    if !size.is_multiple_of(sector as u64) {
        return Err(invalid(
            "disk image does not end on a raw device sector boundary",
        ));
    }
    Ok(sector)
}

pub(crate) fn restore_device(
    input: &mut File,
    allow_legacy: bool,
    key: Option<&EncryptedBlocks>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
    open: impl FnOnce() -> io::Result<(File, u64, u32)>,
) -> io::Result<DiskImageSummary> {
    restore_device_with_sync(input, allow_legacy, key, before_publish, open, sync_device)
}

fn restore_device_with_sync(
    input: &mut File,
    allow_legacy: bool,
    key: Option<&EncryptedBlocks>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
    open: impl FnOnce() -> io::Result<(File, u64, u32)>,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    let verified = restore_disk_blocks(input, &mut io::sink(), allow_legacy, key)?;
    before_publish(verified.size)?;
    let (mut device, capacity, sector) = open()?;
    let sector = check_capacity(verified.size, capacity, sector)?;
    let mut pending = Zeroizing::new(Vec::new());
    if sector > 1 {
        pending.try_reserve_exact(sector)?;
    }
    let mut output = SectorWriter {
        file: &mut device,
        sector,
        pending,
    };
    // Both passes consume the same private snapshot. The target is touched
    // only after every block, reference, index and available hash is verified.
    let result = restore_disk_blocks(input, &mut output, allow_legacy, key).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "device restore did not finish; the device may contain a partial image: {error}"
            ),
        )
    })?;
    sync(&device).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("device data write completed, but cache synchronization failed; durability is unconfirmed: {error}"),
        )
    })?;
    Ok(result)
}

fn sync_device(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        zupt_linux_io::posix::disk_device_synchronize_cache(file)
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_file::PrivateFile;
    use crate::writer::{
        write_disk_image_with_size, Compression, DiskEncryption, Layout, WriteOptions,
    };
    use std::io::{Cursor, Read, Seek};

    struct SectorInput(Cursor<Vec<u8>>);
    impl Read for SectorInput {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            assert!(self.0.position().is_multiple_of(8));
            assert!(bytes.len().is_multiple_of(8));
            self.0.read(bytes)
        }
    }

    struct SectorOutput(Vec<u8>);
    impl Write for SectorOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert!(bytes.len().is_multiple_of(8));
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn options() -> WriteOptions {
        WriteOptions {
            block_size: 11,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        }
    }

    #[test]
    fn raw_image_writer_and_restore_bridge_sector_and_archive_boundaries() -> io::Result<()> {
        let input: Vec<_> = (0u8..=255).cycle().take(65536 + 24).collect();
        let size = input.len() as u64;
        let mut raw = SectorReader::new(SectorInput(Cursor::new(input.clone())), size, 8)?;
        let mut archive = Cursor::new(Vec::new());
        let summary = write_disk_image_with_size(
            &mut archive,
            &mut raw,
            "raw",
            size,
            options(),
            DiskEncryption::Plain,
            |held| {
                assert_eq!(held.input.0.position(), size);
                Ok(())
            },
        )?;
        assert_eq!(summary.size, size);
        archive.rewind()?;
        let mut target = SectorOutput(Vec::new());
        let mut writer = SectorWriter {
            file: &mut target,
            sector: 8,
            pending: Zeroizing::new(Vec::new()),
        };
        restore_disk_blocks(&mut archive, &mut writer, false, None)?;
        assert_eq!(target.0, input);
        assert!(check_capacity(size - 1, size, 8).is_err());
        assert!(check_capacity(size, size - 1, 8).is_err());
        assert!(check_capacity(size, 0, 8).is_err());
        Ok(())
    }

    #[test]
    fn cache_sync_failure_is_distinct_after_the_complete_image_was_written() -> io::Result<()> {
        let expected: Vec<_> = (0u8..=255).cycle().take(24).collect();
        let directory = File::open(std::env::temp_dir())?;
        let mut archive = PrivateFile::scratch(&directory)?;
        write_disk_image_with_size(
            &mut archive,
            &mut Cursor::new(expected.clone()),
            "raw",
            expected.len() as u64,
            options(),
            DiskEncryption::Plain,
            |_| Ok(()),
        )?;
        archive.rewind()?;

        let file = PrivateFile::scratch(&directory)?;
        let mut held = file.try_clone()?;
        let mut sync_called = false;
        let result = restore_device_with_sync(
            &mut archive,
            false,
            None,
            |_| Ok(()),
            || Ok((file, expected.len() as u64, 1)),
            |file| {
                sync_called = true;
                assert_eq!(file.metadata()?.len(), expected.len() as u64);
                Err(io::Error::from_raw_os_error(libc::ENOTTY))
            },
        );
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("injected cache synchronization failure must be returned"),
        };
        assert!(sync_called);
        assert!(error.to_string().contains("cache synchronization failed"));
        assert!(error.to_string().contains("durability is unconfirmed"));
        held.rewind()?;
        let mut actual = Vec::new();
        held.read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn device_capacity_is_rechecked_before_finalizing_the_archive() -> io::Result<()> {
        let mut archive = Cursor::new(Vec::new());
        let mut reader = Cursor::new([0u8; 24]);
        let result = write_disk_image_with_size(
            &mut archive,
            &mut reader,
            "raw",
            24,
            options(),
            DiskEncryption::Plain,
            |_| Err(invalid("device capacity changed")),
        );
        assert!(result.is_err());
        archive.rewind()?;
        assert!(crate::read_metadata(&mut archive).is_err());

        let mut archive = Cursor::new(Vec::new());
        let result = write_disk_image_with_size(
            &mut archive,
            &mut Cursor::new([0u8; 8]),
            "raw",
            24,
            options(),
            DiskEncryption::Plain,
            |_| panic!("short device source reached final verification"),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }
}
