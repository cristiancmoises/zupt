// SPDX-License-Identifier: AGPL-3.0-or-later
//! macOS disk images, with staged regular outputs and verified raw-device restores.
use crate::{
    password::{EncryptedBlocks, PasswordKeyring},
    store::restore_disk_blocks,
    writer::{disk_image_label, write_disk_image, DiskEncryption, DiskImageSummary, WriteOptions},
};
use std::{
    ffi::{CString, OsStr},
    fs::{File, Metadata},
    io::{self, BufWriter, Read, Seek, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zupt_linux_io::posix;

/// Choose which existing output entries may be atomically replaced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputPolicy {
    CreateNew,
    ReplaceRegular,
    ReplaceArchiveEntry,
}

struct Input {
    file: File,
    parent: File,
    leaf: CString,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(any(target_os = "macos", test))]
fn restore_device_geometry(
    query: impl FnOnce() -> io::Result<(u64, u32)>,
) -> io::Result<(u64, u32)> {
    query().map_err(|_| invalid("cannot determine restore device capacity safely"))
}

fn split_path(path: &Path) -> io::Result<(PathBuf, CString)> {
    let leaf = path
        .file_name()
        .ok_or_else(|| invalid("invalid disk image path"))?;
    let bytes = leaf.as_encoded_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(invalid("invalid disk image path"));
    }
    if !path.as_os_str().as_encoded_bytes().ends_with(bytes) {
        return Err(invalid("invalid disk image path"));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((parent.to_path_buf(), CString::new(bytes)?))
}

fn open_input(
    path: &Path,
    credential: Option<&Metadata>,
    _allow_device: bool,
) -> io::Result<Input> {
    let (parent_path, leaf) = split_path(path)?;
    let parent = crate::private_file::open_selected_directory(&parent_path)?;
    #[cfg(target_os = "macos")]
    let file = {
        let entry = posix::stat(&parent, &leaf)?;
        if _allow_device && matches!(entry.st_mode & libc::S_IFMT, libc::S_IFBLK | libc::S_IFCHR) {
            posix::open_disk_device(&parent, &leaf, &entry, false)?
        } else {
            posix::open_regular(&parent, &leaf)?
        }
    };
    #[cfg(not(target_os = "macos"))]
    let file = posix::open_regular(&parent, &leaf)?;
    let metadata = file.metadata()?;
    if credential.is_some_and(|other| same_identity(other, &metadata)) {
        return Err(invalid("disk input and credential refer to the same file"));
    }
    Ok(Input { file, parent, leaf })
}

fn same_identity(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn same_stat(stat: &libc::stat, metadata: &Metadata) -> bool {
    stat.st_dev == metadata.dev() as libc::dev_t && stat.st_ino == metadata.ino() as libc::ino_t
}

fn identity_in_use(
    stat: &libc::stat,
    input: Option<&Metadata>,
    credential: Option<&Metadata>,
) -> bool {
    input.is_some_and(|metadata| same_stat(stat, metadata))
        || credential.is_some_and(|metadata| same_stat(stat, metadata))
}

fn verify_input_path(input: &Input, before: &Metadata) -> io::Result<()> {
    let current = posix::stat(&input.parent, &input.leaf)?;
    if !same_stat(&current, before)
        || (current.st_mode & libc::S_IFMT) != (before.mode() as libc::mode_t & libc::S_IFMT)
        || current.st_rdev != before.rdev() as libc::dev_t
    {
        return Err(invalid("disk input changed while it was being read"));
    }
    let after = input.file.metadata()?;
    if !same_identity(before, &after)
        || after.len() != before.len()
        || (after.ctime(), after.ctime_nsec()) != (before.ctime(), before.ctime_nsec())
    {
        return Err(invalid("disk input changed while it was being read"));
    }
    Ok(())
}

enum Prior {
    #[cfg(target_os = "macos")]
    Device(libc::stat),
    Regular {
        pin: File,
        length: u64,
        ctime: (i64, i64),
    },
    ArchiveEntry {
        pin: File,
        symlink: bool,
    },
}

struct Output {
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
        _allow_device: bool,
    ) -> io::Result<Self> {
        let (parent_path, leaf) = split_path(path)?;
        let parent = crate::private_file::open_selected_directory(&parent_path)?;
        let prior = match posix::stat(&parent, &leaf) {
            #[cfg(target_os = "macos")]
            Ok(entry)
                if _allow_device
                    && matches!(entry.st_mode & libc::S_IFMT, libc::S_IFBLK | libc::S_IFCHR) =>
            {
                if identity_in_use(&entry, input, credential) {
                    return Err(invalid(
                        "disk input, output, or credential refer to the same file",
                    ));
                }
                Some(Prior::Device(entry))
            }
            Ok(entry)
                if policy == OutputPolicy::ReplaceRegular
                    && entry.st_mode & libc::S_IFMT == libc::S_IFREG
                    && entry.st_nlink == 1 =>
            {
                if identity_in_use(&entry, input, credential) {
                    return Err(invalid(
                        "disk input, output, or credential refer to the same file",
                    ));
                }
                let pin = posix::pin_entry(&parent, &leaf)?;
                let opened = pin.metadata()?;
                if !same_stat(&entry, &opened) {
                    return Err(invalid("disk output changed while opening"));
                }
                Some(Prior::Regular {
                    pin,
                    length: opened.len(),
                    ctime: (opened.ctime(), opened.ctime_nsec()),
                })
            }
            Ok(entry)
                if policy == OutputPolicy::ReplaceArchiveEntry
                    && matches!(entry.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK) =>
            {
                let target = if entry.st_mode & libc::S_IFMT == libc::S_IFLNK {
                    match posix::stat_follow(&parent, &leaf) {
                        Ok(target) => target,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => entry,
                        Err(error) => return Err(error),
                    }
                } else {
                    entry
                };
                if identity_in_use(&target, input, credential) {
                    return Err(invalid(
                        "disk input, output, or credential refer to the same file",
                    ));
                }
                let pin = posix::pin_entry(&parent, &leaf)?;
                let opened = pin.metadata()?;
                if !same_stat(&entry, &opened) {
                    return Err(invalid("disk output changed while opening"));
                }
                Some(Prior::ArchiveEntry {
                    pin,
                    symlink: entry.st_mode & libc::S_IFMT == libc::S_IFLNK,
                })
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "disk output already exists or is unsafe to replace",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            parent,
            leaf,
            prior,
        })
    }

    fn staged_file(&self) -> io::Result<crate::private_file::PrivateFile> {
        crate::private_file::PrivateFile::new(&self.parent, self.leaf.as_bytes())
    }

    fn publish(&self, staged: crate::private_file::PrivateFile) -> io::Result<()> {
        match &self.prior {
            #[cfg(target_os = "macos")]
            Some(Prior::Device(_)) => Err(invalid("a device cannot be replaced by a staged file")),
            None => staged.publish_new(&self.parent, &self.leaf),
            Some(Prior::Regular { pin, length, ctime }) => {
                staged.publish_replace(&self.parent, &self.leaf, || {
                    let entry = posix::stat(&self.parent, &self.leaf)?;
                    let held = pin.metadata()?;
                    if !same_stat(&entry, &held)
                        || entry.st_mode & libc::S_IFMT != libc::S_IFREG
                        || entry.st_nlink != 1
                        || held.len() != *length
                        || (held.ctime(), held.ctime_nsec()) != *ctime
                    {
                        return Err(invalid("disk output changed before publication"));
                    }
                    Ok(())
                })
            }
            Some(Prior::ArchiveEntry { pin, symlink }) => {
                staged.publish_replace(&self.parent, &self.leaf, || {
                    let entry = posix::stat(&self.parent, &self.leaf)?;
                    let held = pin.metadata()?;
                    if !same_stat(&entry, &held)
                        || (entry.st_mode & libc::S_IFMT == libc::S_IFLNK) != *symlink
                    {
                        return Err(invalid("disk output changed before publication"));
                    }
                    Ok(())
                })
            }
        }
    }
}

/// Archive a regular image. Device files are intentionally unsupported by this
/// portable backend; callers must use a platform-qualified device backend.
pub fn backup(
    source: &Path,
    archive: &Path,
    options: WriteOptions,
    encryption: DiskEncryption<'_>,
    credential: Option<&Metadata>,
    policy: OutputPolicy,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut input = open_input(source, credential, true)?;
    let input_metadata = input.file.metadata()?;
    let output = Output::new(archive, policy, Some(&input_metadata), credential, false)?;
    let mut staged = output.staged_file()?;
    let name = source
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("disk-image.raw");
    let mut writer = BufWriter::new(staged.file_mut());
    let summary = write_disk_image(
        &mut writer,
        &mut input.file,
        &disk_image_label(name),
        options,
        encryption,
    )?;
    writer.flush()?;
    drop(writer);
    verify_input_path(&input, &input_metadata)?;
    before_publish(summary.size)?;
    output.publish(staged)
}

fn snapshot(input: &mut Input, mut copy: File) -> io::Result<File> {
    let before = input.file.metadata()?;
    let copied = io::copy(&mut (&mut input.file).take(before.len()), &mut copy)?;
    verify_input_path(input, &before)?;
    if copied != before.len() {
        return Err(invalid("archive changed while copying restore snapshot"));
    }
    copy.flush()?;
    copy.rewind()?;
    Ok(copy)
}

fn unlock_disk(
    input: &mut File,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<EncryptedBlocks>>,
) -> io::Result<Option<EncryptedBlocks>> {
    if crate::read_metadata(input)?.flags & 64 == 0 {
        return Err(invalid("archive does not contain a disk image"));
    }
    unlock(input)
}

/// Restore a fully validated archive to a staged regular file, then publish it
/// according to `policy`. Existing raw devices require full archive preflight.
pub fn restore(
    archive_path: &Path,
    target: &Path,
    allow_legacy: bool,
    credential: Option<&Metadata>,
    policy: OutputPolicy,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<PasswordKeyring>>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    restore_with_blocks(
        archive_path,
        target,
        allow_legacy,
        credential,
        policy,
        |input| unlock(input).map(|key| key.map(PasswordKeyring::into_blocks)),
        before_publish,
    )
}

/// Restore from verified encrypted blocks, or a caller-trusted legacy source.
pub fn restore_with_blocks(
    archive_path: &Path,
    target: &Path,
    allow_legacy: bool,
    credential: Option<&Metadata>,
    policy: OutputPolicy,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<EncryptedBlocks>>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    let mut source = open_input(archive_path, credential, false)?;
    let source_metadata = source.file.metadata()?;
    let output = Output::new(target, policy, Some(&source_metadata), credential, true)?;
    // Prefer staging on the selected output filesystem. An explicit temp
    // directory is a caller-selected path; pin it before creating the scratch.
    let temporary = std::env::var_os("ZUPT_TMPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let temporary = temporary
        .or_else(|| matches!(&output.prior, Some(Prior::Device(_))).then(std::env::temp_dir));
    let temp_parent = temporary
        .as_deref()
        .map(crate::private_file::open_selected_directory)
        .transpose()?;
    let scratch =
        crate::private_file::PrivateFile::scratch(temp_parent.as_ref().unwrap_or(&output.parent))?;
    let mut snapshot = snapshot(&mut source, scratch)?;
    let key = unlock_disk(&mut snapshot, unlock)?;
    #[cfg(target_os = "macos")]
    if let Some(Prior::Device(expected)) = &output.prior {
        return crate::disk_device::restore_device(
            &mut snapshot,
            allow_legacy,
            key.as_ref(),
            before_publish,
            || {
                let device = posix::open_disk_device(&output.parent, &output.leaf, expected, true)?;
                let geometry = restore_device_geometry(|| posix::disk_device_geometry(&device))?;
                let alignment = if expected.st_mode & libc::S_IFMT == libc::S_IFCHR {
                    geometry.1
                } else {
                    1
                };
                Ok((device, geometry.0, alignment))
            },
        );
    }
    let mut staged = output.staged_file()?;
    let mut writer = BufWriter::new(staged.file_mut());
    let summary = restore_disk_blocks(&mut snapshot, &mut writer, allow_legacy, key.as_ref())?;
    writer.flush()?;
    drop(writer);
    before_publish(summary.size)?;
    output.publish(staged)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{Compression, Layout};
    use std::{
        fs,
        io::{Seek, SeekFrom},
        os::unix::fs::symlink,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            let parent = fs::canonicalize(std::env::temp_dir())?;
            for _ in 0..32 {
                let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
                let path = parent.join(format!("zupt-disk-{}-{id}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create disk test fixture",
            ))
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn unknown_device_geometry_uses_the_safe_capacity_diagnostic() {
        let error = restore_device_geometry(|| Err(io::Error::from(io::ErrorKind::Unsupported)))
            .expect_err("unknown device capacity must fail closed");
        assert_eq!(
            error.to_string(),
            "cannot determine restore device capacity safely"
        );
        assert_eq!(
            restore_device_geometry(|| Ok((4096, 512))).unwrap(),
            (4096, 512)
        );
    }

    fn options() -> WriteOptions {
        WriteOptions {
            block_size: 16,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        }
    }

    fn make_archive(source: &Path, archive: &Path) -> io::Result<()> {
        backup(
            source,
            archive,
            options(),
            DiskEncryption::Plain,
            None,
            OutputPolicy::CreateNew,
            |_| Ok(()),
        )
    }

    #[test]
    fn regular_image_backup_restore_and_replace_roundtrip() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("source.img");
        let archive = fixture.path("image.zupt");
        let target = fixture.path("restored.img");
        let expected: Vec<u8> = (0..251).map(|byte| byte as u8).collect();
        fs::write(&source, &expected)?;

        make_archive(&source, &archive)?;
        let summary = restore(
            &archive,
            &target,
            false,
            None,
            OutputPolicy::CreateNew,
            |_| Ok(None),
            |_| Ok(()),
        )?;
        assert_eq!(summary.size, expected.len() as u64);
        assert_eq!(fs::read(&target)?, expected);

        fs::write(&target, b"old image")?;
        restore(
            &archive,
            &target,
            false,
            None,
            OutputPolicy::ReplaceRegular,
            |_| Ok(None),
            |_| Ok(()),
        )?;
        assert_eq!(fs::read(target)?, expected);
        Ok(())
    }

    #[test]
    fn selected_parent_alias_is_pinned_before_backup_and_restore() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let selected = fixture.path("selected");
        let other = fixture.path("other");
        let alias = fixture.path("alias");
        fs::create_dir(&selected)?;
        fs::create_dir(&other)?;
        fs::write(selected.join("source.img"), b"selected image")?;
        fs::write(other.join("source.img"), b"unrelated image")?;
        fs::write(other.join("restored.img"), b"preserve this file")?;
        symlink(&selected, &alias)?;

        let redirect = |path: &Path| -> io::Result<()> {
            let next = fixture.path("next");
            symlink(path, &next)?;
            fs::rename(next, &alias)
        };
        backup(
            &alias.join("source.img"),
            &alias.join("archive"),
            options(),
            DiskEncryption::Plain,
            None,
            OutputPolicy::CreateNew,
            |_| redirect(&other),
        )?;
        assert!(selected.join("archive").is_file());
        assert!(!other.join("archive").exists());
        redirect(&selected)?;
        restore(
            &alias.join("archive"),
            &alias.join("restored.img"),
            false,
            None,
            OutputPolicy::CreateNew,
            |_| Ok(None),
            |_| redirect(&other),
        )?;
        assert_eq!(fs::read(selected.join("restored.img"))?, b"selected image");
        assert_eq!(fs::read(other.join("restored.img"))?, b"preserve this file");
        Ok(())
    }

    #[test]
    fn source_and_credential_aliases_are_rejected_for_links() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("source.img");
        let archive = fixture.path("image.zupt");
        fs::write(&source, b"source data")?;
        make_archive(&source, &archive)?;
        let credential = fs::metadata(&source)?;

        let hard = fixture.path("hard-link.img");
        fs::hard_link(&source, &hard)?;
        assert!(restore(
            &archive,
            &hard,
            false,
            Some(&credential),
            OutputPolicy::ReplaceArchiveEntry,
            |_| Ok(None),
            |_| Ok(()),
        )
        .is_err());

        let link = fixture.path("symbolic-link.img");
        symlink(&source, &link)?;
        assert!(restore(
            &archive,
            &link,
            false,
            Some(&credential),
            OutputPolicy::ReplaceArchiveEntry,
            |_| Ok(None),
            |_| Ok(()),
        )
        .is_err());
        assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert_eq!(fs::read(source)?, b"source data");
        Ok(())
    }

    #[test]
    fn cancellation_and_corruption_preserve_existing_image() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("source.img");
        let archive = fixture.path("image.zupt");
        let damaged = fixture.path("damaged.zupt");
        let target = fixture.path("target.img");
        fs::write(&source, b"validated disk bytes")?;
        make_archive(&source, &archive)?;
        fs::write(&target, b"keep this image")?;

        let canceled = restore(
            &archive,
            &target,
            false,
            None,
            OutputPolicy::ReplaceRegular,
            |_| Ok(None),
            |_| Err(io::Error::from(io::ErrorKind::Interrupted)),
        );
        assert_eq!(canceled.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(&target)?, b"keep this image");

        fs::copy(&archive, &damaged)?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&damaged)?;
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        file.seek(SeekFrom::End(-1))?;
        file.write_all(&[last[0] ^ 0x80])?;
        file.sync_all()?;
        let invalid = restore(
            &damaged,
            &target,
            false,
            None,
            OutputPolicy::ReplaceRegular,
            |_| Ok(None),
            |_| Ok(()),
        );
        assert!(invalid.is_err());
        assert_eq!(fs::read(&target)?, b"keep this image");
        Ok(())
    }

    #[test]
    fn replacement_is_revalidated_after_callback() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("source.img");
        let archive = fixture.path("archive.zupt");
        fs::write(&source, b"valid disk bytes")?;
        fs::write(&archive, b"original archive output")?;
        let result = backup(
            &source,
            &archive,
            options(),
            DiskEncryption::Plain,
            None,
            OutputPolicy::ReplaceRegular,
            |_| {
                fs::write(&archive, b"changed by callback while staging")?;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(archive)?, b"changed by callback while staging");
        Ok(())
    }
}
