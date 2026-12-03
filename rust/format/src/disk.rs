// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux disk backup and restore with complete validation before device writes.
use crate::{
    extract::Stage,
    password::PasswordKeyring,
    store::restore_disk_image,
    writer::{disk_image_label, write_disk_image, DiskEncryption, DiskImageSummary, WriteOptions},
};
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufWriter, Read, Write},
    os::{
        fd::AsRawFd,
        unix::ffi::OsStrExt,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn pinned(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn check_identity(metadata: &Metadata, credential: Option<&Metadata>) -> io::Result<()> {
    if credential
        .is_some_and(|other| (other.dev(), other.ino()) == (metadata.dev(), metadata.ino()))
    {
        return Err(invalid(
            "disk input or output and credential refer to the same file",
        ));
    }
    Ok(())
}

fn open_input(path: &Path, allow_device: bool, credential: Option<&Metadata>) -> io::Result<File> {
    // O_PATH opens the inode for inspection without opening a device driver,
    // reading a FIFO or following a leaf symlink. Reopen only that same inode.
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = handle.metadata()?;
    check_identity(&metadata, credential)?;
    if !(metadata.is_file() || allow_device && metadata.file_type().is_block_device()) {
        return Err(invalid(
            "disk input must be a regular file or a supported block device",
        ));
    }
    File::open(pinned(&handle))
}

/// Choose which existing output entries may be atomically replaced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputPolicy {
    CreateNew,
    ReplaceRegular,
    ReplaceArchiveEntry,
}

enum Prior {
    // The descriptor prevents inode reuse between verification and publication.
    Regular {
        file: File,
        length: u64,
        ctime: (i64, i64),
    },
    ArchiveEntry(File),
    Device(Metadata),
}

struct Output {
    // Stage cleanup resolves its outer path through the pinned parent fd.
    fallback: Option<Stage>,
    parent: File,
    leaf: CString,
    prior: Option<Prior>,
}

impl Output {
    fn new(
        path: &Path,
        policy: OutputPolicy,
        input: Option<&Metadata>,
        credential: Option<&Metadata>,
        allow_device: bool,
    ) -> io::Result<Self> {
        let leaf = path
            .file_name()
            .ok_or_else(|| invalid("invalid disk output name"))?;
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(leaf.as_encoded_bytes())
        {
            return Err(invalid("invalid disk output name"));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let handle = crate::extract::open_existing_directory(parent)?;
        let parent = File::open(pinned(&handle))?;
        let path = pinned(&parent).join(leaf);
        let prior = match fs::symlink_metadata(&path) {
            Ok(meta) if allow_device && meta.file_type().is_block_device() => {
                check_identity(&meta, credential)?;
                Some(Prior::Device(meta))
            }
            Ok(meta) if allow_device && meta.file_type().is_char_device() => {
                return Err(invalid("cannot determine restore device capacity safely"));
            }
            Ok(meta)
                if policy == OutputPolicy::ReplaceRegular
                    && meta.is_file()
                    && meta.nlink() == 1 =>
            {
                check_identity(&meta, credential)?;
                if input.is_some_and(|other| (other.dev(), other.ino()) == (meta.dev(), meta.ino()))
                {
                    return Err(invalid("disk input and output refer to the same file"));
                }
                let pin = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(&path)?;
                let opened = pin.metadata()?;
                if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                    return Err(invalid("disk output changed while opening"));
                }
                Some(Prior::Regular {
                    file: pin,
                    length: meta.len(),
                    ctime: (meta.ctime(), meta.ctime_nsec()),
                })
            }
            Ok(meta)
                if policy == OutputPolicy::ReplaceArchiveEntry
                    && (meta.is_file() || meta.file_type().is_symlink()) =>
            {
                let target = if meta.file_type().is_symlink() {
                    match fs::metadata(&path) {
                        Ok(target) => target,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => meta.clone(),
                        Err(error) => return Err(error),
                    }
                } else {
                    meta.clone()
                };
                check_identity(&target, credential)?;
                if input
                    .is_some_and(|other| (other.dev(), other.ino()) == (target.dev(), target.ino()))
                {
                    return Err(invalid("disk input and output refer to the same file"));
                }
                let pin = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(&path)?;
                let opened = pin.metadata()?;
                if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                    return Err(invalid("disk output changed while opening"));
                }
                Some(Prior::ArchiveEntry(pin))
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "disk output already exists or is unsafe to replace",
                ))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        Ok(Self {
            parent,
            leaf: CString::new(leaf.as_encoded_bytes())?,
            fallback: None,
            prior,
        })
    }

    fn path(&self) -> PathBuf {
        pinned(&self.parent).join(OsStr::from_bytes(self.leaf.to_bytes()))
    }

    fn scratch(&mut self, name: &str) -> io::Result<File> {
        scratch(&self.parent, &mut self.fallback, self.leaf.as_bytes(), name)
    }

    fn publish(&self, file: &File) -> io::Result<()> {
        file.sync_all()?;
        // Resolve the source by its open descriptor, even in the named fallback.
        // linkat creates a new name or fails atomically if any entry exists.
        match &self.prior {
            None => zupt_linux_io::link_file_new(file, &self.parent, &self.leaf)?,
            Some(Prior::Regular {
                file: original,
                length,
                ctime,
            }) => {
                let stage = Stage::new(&self.parent, self.leaf.to_bytes())?;
                let directory = File::open(stage.tree())?;
                zupt_linux_io::link_file_new(file, &directory, c"replacement")?;
                let path = self.path();
                let now = fs::symlink_metadata(&path)?;
                let held = original.metadata()?;
                if !now.is_file()
                    || now.nlink() != 1
                    || (now.dev(), now.ino()) != (held.dev(), held.ino())
                    || now.len() != *length
                    || (now.ctime(), now.ctime_nsec()) != *ctime
                {
                    return Err(invalid("disk output changed before publication"));
                }
                fs::rename(stage.tree().join("replacement"), path)?;
            }
            Some(Prior::ArchiveEntry(original)) => {
                let stage = Stage::new(&self.parent, self.leaf.to_bytes())?;
                let directory = File::open(stage.tree())?;
                zupt_linux_io::link_file_new(file, &directory, c"replacement")?;
                let path = self.path();
                let now = fs::symlink_metadata(&path)?;
                let held = original.metadata()?;
                if (now.dev(), now.ino()) != (held.dev(), held.ino())
                    || now.file_type().is_symlink() != held.file_type().is_symlink()
                {
                    return Err(invalid("disk output changed before publication"));
                }
                fs::rename(stage.tree().join("replacement"), path)?;
            }
            Some(Prior::Device(_)) => return Err(invalid("unexpected device file publication")),
        }
        let _ = self.parent.sync_all();
        Ok(())
    }
}

fn snapshot(input: &mut File, mut copy: File) -> io::Result<File> {
    // Archive verification and replay seek multiple times. Retain one private
    // copy so an in-place edit cannot exchange verified bytes for other bytes.
    let before = input.metadata()?;
    let n = io::copy(&mut input.take(before.len()), &mut copy)?;
    let after = input.metadata()?;
    if n != before.len()
        || after.len() != before.len()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        return Err(invalid("archive changed while copying restore snapshot"));
    }
    copy.flush()?;
    File::open(pinned(&copy))
}

fn scratch(
    parent: &File,
    fallback: &mut Option<Stage>,
    reserved: &[u8],
    name: &str,
) -> io::Result<File> {
    // Anonymous inodes need no post-crash cleanup. For filesystems lacking
    // O_TMPFILE, use extraction's private, owner-checked staging directory.
    match OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE)
        .open(pinned(parent))
    {
        Ok(file) => return Ok(file),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EINVAL | libc::EISDIR | libc::ENOSYS)
            ) => {}
        Err(e) => return Err(e),
    }
    named_scratch(parent, fallback, reserved, name)
}

fn named_scratch(
    parent: &File,
    fallback: &mut Option<Stage>,
    reserved: &[u8],
    name: &str,
) -> io::Result<File> {
    if fallback.is_none() {
        *fallback = Some(Stage::new(parent, reserved)?);
    }
    let path = fallback
        .as_ref()
        .expect("initialized staging directory")
        .tree()
        .join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    if name == "snapshot" {
        fs::remove_file(path)?;
    }
    Ok(file)
}

/// Archive a regular image or block device under the selected output policy. Supply the
/// identity of an on-disk credential, when available, to reject input aliases.
/// The callback receives the input size and can cancel before publication.
pub fn backup(
    source: &Path,
    archive: &Path,
    options: WriteOptions,
    encryption: DiskEncryption<'_>,
    credential: Option<&Metadata>,
    policy: OutputPolicy,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut input = open_input(source, true, credential)?;
    let mut destination =
        Output::new(archive, policy, Some(&input.metadata()?), credential, false)?;
    let name = source
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .unwrap_or("disk-image.raw");
    let mut output = BufWriter::new(destination.scratch("payload")?);
    let result = write_disk_image(
        &mut output,
        &mut input,
        &disk_image_label(name),
        options,
        encryption,
    )?;
    output.flush()?;
    before_publish(result.size)?;
    destination.publish(output.get_ref())
}

fn open_target(path: &Path, expected: &Metadata) -> io::Result<(File, u64)> {
    let pinned_target = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let current = pinned_target.metadata()?;
    if !current.file_type().is_block_device()
        || (current.dev(), current.ino(), current.rdev())
            != (expected.dev(), expected.ino(), expected.rdev())
    {
        return Err(invalid("restore device changed during archive validation"));
    }
    // No truncate. An exclusive block-device open also rejects devices in use.
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_EXCL | libc::O_SYNC)
        .open(pinned(&pinned_target))?;
    let capacity = zupt_linux_io::block_device_capacity(&file)?;
    Ok((file, capacity))
}

fn restore_device(
    input: &mut File,
    allow_legacy: bool,
    key: Option<&PasswordKeyring>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
    open: impl FnOnce() -> io::Result<(File, u64)>,
) -> io::Result<DiskImageSummary> {
    let verified = restore_disk_image(input, &mut io::sink(), allow_legacy, key)?;
    before_publish(verified.size)?;
    let (mut device, capacity) = open()?;
    if capacity == 0 {
        return Err(invalid("cannot determine restore device capacity safely"));
    }
    if verified.size > capacity {
        return Err(invalid("disk image exceeds restore device capacity"));
    }
    // Both passes consume the same private snapshot. The target is touched
    // only after every block, reference, index and available hash is verified.
    restore_disk_image(input, &mut device, allow_legacy, key)
        .and_then(|result| {
            device.sync_all()?;
            Ok(result)
        })
        .map_err(|error| {
            io::Error::new(error.kind(), format!("device restore did not finish; the device may contain a partial image: {error}"))
        })
}

/// Restore to a regular image or an existing Linux block device. The
/// unlock callback authenticates the private archive snapshot. The final
/// callback receives the verified byte count before a regular output is
/// installed or a device is opened for writing.
pub fn restore(
    archive: &Path,
    target: &Path,
    allow_legacy: bool,
    credential: Option<&Metadata>,
    policy: OutputPolicy,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<PasswordKeyring>>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    let mut source = open_input(archive, false, credential)?;
    let mut destination = Output::new(target, policy, Some(&source.metadata()?), credential, true)?;
    let temporary = std::env::var_os("ZUPT_TMPDIR").filter(|value| !value.is_empty());
    let mut fallback = None;
    let copy = if temporary.is_some() || matches!(&destination.prior, Some(Prior::Device(_))) {
        let directory = File::open(temporary.map_or_else(std::env::temp_dir, PathBuf::from))?;
        scratch(&directory, &mut fallback, b"", "snapshot")?
    } else {
        destination.scratch("snapshot")?
    };
    let mut archive = snapshot(&mut source, copy)?;
    let key = unlock_disk(&mut archive, unlock)?;
    if let Some(Prior::Device(device)) = &destination.prior {
        return restore_device(
            &mut archive,
            allow_legacy,
            key.as_ref(),
            before_publish,
            || open_target(&destination.path(), device),
        );
    }
    let mut output = BufWriter::new(destination.scratch("payload")?);
    let result = restore_disk_image(&mut archive, &mut output, allow_legacy, key.as_ref())?;
    output.flush()?;
    before_publish(result.size)?;
    destination.publish(output.get_ref())?;
    Ok(result)
}

fn unlock_disk(
    input: &mut File,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<PasswordKeyring>>,
) -> io::Result<Option<PasswordKeyring>> {
    if crate::read_metadata(input)?.flags & 64 == 0 {
        return Err(invalid("archive does not contain a disk image"));
    }
    unlock(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_request_matches_native_linux_headers() -> io::Result<()> {
        // Compile an assertion against the platform ABI. No ioctl is issued.
        use std::process::{Command, Stdio};
        let mut cc = Command::new(std::env::var_os("CC").unwrap_or_else(|| "cc".into()))
            .args(["-std=c11", "-fsyntax-only", "-x", "c", "-"])
            .stdin(Stdio::piped())
            .spawn()?;
        writeln!(
            cc.stdin.take().expect("piped compiler input"),
            "#include <stddef.h>\n#include <sys/ioctl.h>\n#include <linux/fs.h>\n_Static_assert((unsigned int)BLKGETSIZE64 == {}u, \"Rust ioctl request differs from native Linux ABI\");",
            zupt_linux_io::BLKGETSIZE64_REQUEST as u32
        )?;
        assert!(cc.wait()?.success());
        Ok(())
    }

    #[test]
    fn restore_checks_complete_archive_and_capacity_before_writing() -> io::Result<()> {
        use crate::writer::{Compression, Layout};
        let scratch = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let source = fs::canonicalize(scratch.tree())?.join("source");
        let path = fs::canonicalize(scratch.tree())?.join("archive");
        let target = fs::canonicalize(scratch.tree())?.join("target");
        let raw = b"validated image block, including final bytes";
        fs::write(&source, raw)?;
        fs::write(&target, vec![0xaa; raw.len() + 3])?;
        let options = || WriteOptions {
            block_size: 16,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        };
        let cancel = |size| {
            assert_eq!(size, raw.len() as u64);
            Err(io::Error::from(io::ErrorKind::Interrupted))
        };
        let result = backup(
            &source,
            &path,
            options(),
            DiskEncryption::Plain,
            None,
            OutputPolicy::CreateNew,
            cancel,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(!path.exists());
        backup(
            &source,
            &path,
            options(),
            DiskEncryption::Plain,
            None,
            OutputPolicy::CreateNew,
            |_| Ok(()),
        )?;
        let absent = fs::canonicalize(scratch.tree())?.join("cancelled");
        let result = restore(
            &path,
            &absent,
            false,
            None,
            OutputPolicy::CreateNew,
            |_| Ok(None),
            cancel,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(!absent.exists());
        let result = restore_device(&mut File::open(&path)?, false, None, cancel, || {
            panic!("cancelled device was opened")
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        for capacity in [0, raw.len() as u64 - 1] {
            let mut archive = File::open(&path)?;
            let result = restore_device(
                &mut archive,
                false,
                None,
                |_| Ok(()),
                || Ok((OpenOptions::new().write(true).open(&target)?, capacity)),
            );
            assert!(result.is_err());
            assert_eq!(fs::read(&target)?, vec![0xaa; raw.len() + 3]);
        }

        let mut archive = File::open(&path)?;
        let result = restore_device(
            &mut archive,
            false,
            None,
            |_| Ok(()),
            || {
                Ok((
                    OpenOptions::new().write(true).open(&target)?,
                    raw.len() as u64 + 3,
                ))
            },
        )?;
        assert_eq!(result.size, raw.len() as u64);
        let mut expected = raw.to_vec();
        expected.extend_from_slice(&[0xaa; 3]);
        assert_eq!(fs::read(&target)?, expected);

        let mut damaged = fs::read(&path)?;
        // Alter the last STORE payload after two valid blocks.
        let tail = &raw[32..];
        let position = damaged
            .windows(tail.len())
            .position(|w| w == tail)
            .expect("final data payload");
        damaged[position] ^= 1;
        fs::write(&path, damaged)?;
        let mut archive = File::open(path)?;
        let result = restore_device(
            &mut archive,
            false,
            None,
            |_| Ok(()),
            || panic!("device opened before complete validation"),
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&target)?, expected);
        Ok(())
    }

    #[test]
    fn sdk_replaces_only_the_original_single_link_regular_output() -> io::Result<()> {
        use crate::writer::{Compression, Layout};
        use std::os::unix::fs::symlink;
        let private = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let root = fs::canonicalize(private.tree())?;
        let source = root.join("image");
        let archive = root.join("archive");
        let target = root.join("restored");
        fs::write(&source, b"image payload")?;
        fs::write(&archive, b"previous archive")?;
        fs::write(&target, b"previous image")?;
        let options = || WriteOptions {
            block_size: 16,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        };
        let policy = OutputPolicy::ReplaceRegular;
        let cancel = |_| Err(io::Error::from(io::ErrorKind::Interrupted));
        assert!(backup(
            &source,
            &archive,
            options(),
            DiskEncryption::Plain,
            None,
            policy,
            cancel
        )
        .is_err());
        assert_eq!(fs::read(&archive)?, b"previous archive");
        assert!(backup(
            &source,
            &source,
            options(),
            DiskEncryption::Plain,
            None,
            policy,
            |_| Ok(())
        )
        .is_err());
        assert_eq!(fs::read(&source)?, b"image payload");
        backup(
            &source,
            &archive,
            options(),
            DiskEncryption::Plain,
            None,
            policy,
            |_| Ok(()),
        )?;
        let restore_target = |path: &Path| {
            restore(
                &archive,
                path,
                false,
                None,
                policy,
                |_| Ok(None),
                |_| Ok(()),
            )
        };
        assert!(restore_target(&archive).is_err());
        let cred = fs::metadata(&target)?;
        assert!(restore(
            &archive,
            &target,
            false,
            Some(&cred),
            policy,
            |_| Ok(None),
            |_| Ok(())
        )
        .is_err());
        let hard = root.join("hard");
        fs::hard_link(&target, &hard)?;
        assert!(restore_target(&hard).is_err());
        fs::remove_file(hard)?;
        let link = root.join("link");
        symlink(&target, &link)?;
        assert!(restore_target(&link).is_err());
        assert!(fs::symlink_metadata(&link)?.is_symlink());
        let ancestor = root.join("linked-parent");
        symlink(&root, &ancestor)?;
        assert!(restore_target(&ancestor.join("restored")).is_err());
        assert_eq!(fs::read(&target)?, b"previous image");

        let result = restore(
            &archive,
            &target,
            false,
            None,
            policy,
            |_| Ok(None),
            |_| {
                fs::rename(&target, root.join("original"))?;
                fs::write(&target, b"concurrent owner")
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(root.join("original"))?, b"previous image");
        assert_eq!(fs::read(&target)?, b"concurrent owner");
        let inode = fs::metadata(&target)?.ino();
        restore_target(&target)?;
        assert_ne!(fs::metadata(&target)?.ino(), inode);
        assert_eq!(fs::read(&target)?, b"image payload");
        Ok(())
    }

    #[test]
    fn named_fallback_cleans_up_after_publish_and_failure() -> io::Result<()> {
        let root = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        for name in ["published", "competing"] {
            let path = fs::canonicalize(root.tree())?.join(name);
            let mut output = Output::new(&path, OutputPolicy::CreateNew, None, None, false)?;
            let mut snapshot = named_scratch(
                &output.parent,
                &mut output.fallback,
                output.leaf.as_bytes(),
                "snapshot",
            )?;
            snapshot.write_all(b"private archive")?;
            assert_eq!(snapshot.metadata()?.nlink(), 0);
            let mut stage = named_scratch(
                &output.parent,
                &mut output.fallback,
                output.leaf.as_bytes(),
                "payload",
            )?;
            stage.write_all(b"image")?;
            if name == "competing" {
                fs::write(&path, b"prior")?;
                assert_eq!(
                    output.publish(&stage).unwrap_err().kind(),
                    io::ErrorKind::AlreadyExists
                );
            } else {
                output.publish(&stage)?;
            }
            drop(output);
            let expected: &[u8] = if name == "competing" {
                b"prior"
            } else {
                b"image"
            };
            assert_eq!(fs::read(&path)?, expected);
            assert_eq!(
                fs::read_dir(root.tree())?.count(),
                if name == "competing" { 2 } else { 1 }
            );
        }
        Ok(())
    }

    #[test]
    fn late_destination_is_preserved() -> io::Result<()> {
        let root = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let path = fs::canonicalize(root.tree())?.join("late");
        let mut output = Output::new(&path, OutputPolicy::CreateNew, None, None, false)?;
        let mut stage = output.scratch("payload")?;
        stage.write_all(b"disk bytes")?;
        fs::write(&path, b"late destination")?;
        assert_eq!(
            output.publish(&stage).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(path)?, b"late destination");
        Ok(())
    }
}
