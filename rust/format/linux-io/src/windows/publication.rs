// SPDX-License-Identifier: AGPL-3.0-or-later
//! Handle-relative Windows file operations used for staged publication.

use super::private_file;
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    path::{Component, Path, PathBuf, Prefix},
};

type Handle = *mut c_void;

const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
const FILE_BASIC_INFO_CLASS: i32 = 0;
const FILE_STANDARD_INFO_CLASS: i32 = 1;
const FILE_ID_INFO_CLASS: i32 = 18;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_TYPE_DISK: u32 = 1;

struct StagedFile(Option<File>, bool);

impl StagedFile {
    fn new(file: File) -> Self {
        Self(Some(file), false)
    }

    fn file(&self) -> &File {
        self.0.as_ref().expect("staged handle is live")
    }

    fn publish(&mut self) {
        self.1 = true;
    }

    fn close(mut self) -> io::Result<()> {
        private_file::close_file(self.0.take().expect("staged handle is live"))
    }

    fn cleanup(mut self) -> io::Result<()> {
        let file = self.0.take().expect("staged handle is live");
        let deleted = private_file::delete_by_handle(&file);
        let closed = private_file::close_file(file);
        deleted.and(closed)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.1 {
            if let Some(file) = self.0.as_ref() {
                let _ = private_file::delete_by_handle(file);
            }
        }
    }
}

#[repr(C)]
struct FileAttributeTagInfo {
    attributes: u32,
    _reparse_tag: u32,
}

#[repr(C)]
struct FileStandardInfo {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
}

#[repr(C)]
struct FileIdInfo {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

#[repr(C)]
struct FileBasicInfo {
    _creation_time: i64,
    _last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    _file_attributes: u32,
}

#[link(name = "kernel32")]
#[expect(unsafe_code, reason = "Windows handle metadata and path APIs")]
unsafe extern "system" {
    #[link_name = "GetFileInformationByHandleEx"]
    fn get_file_information_by_handle_ex(
        handle: Handle,
        information_class: i32,
        information: *mut c_void,
        size: u32,
    ) -> i32;
    #[link_name = "GetFileType"]
    fn get_file_type(handle: Handle) -> u32;
}

/// Volume serial plus the filesystem's 128-bit file identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FileIdentity {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

/// Identity and mutable metadata captured from a single-link regular target.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Replacement {
    identity: FileIdentity,
    length: u64,
    change_time: i64,
    last_write_time: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishMode {
    /// Fail if the destination leaf already exists.
    CreateNew,
    /// Replace only the regular, single-link file with this pinned identity.
    Replace(Replacement),
}

/// A pinned parent directory and one validated destination leaf.
pub struct FileDestination {
    parent: File,
    leaf: std::ffi::OsString,
}

impl FileDestination {
    /// Resolve the parent once, rejecting reparse points in every path component.
    pub fn new(path: &Path) -> io::Result<Self> {
        let (parent, leaf) = walk_parent(path)?;
        private_file::validate_path_component(&leaf)?;
        Ok(Self { parent, leaf })
    }

    /// Open the existing regular single-link destination, if present.
    pub fn existing(&self) -> io::Result<Option<File>> {
        match private_file::open_child_file(&self.parent, &self.leaf) {
            Ok(file) => {
                replacement_state(&file)?;
                Ok(Some(file))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Stage and publish using this already pinned parent and destination leaf.
    pub fn publish<T>(
        &self,
        mode: PublishMode,
        write: impl FnOnce(&mut File) -> io::Result<T>,
    ) -> io::Result<T> {
        publish_at(&self.parent, &self.leaf, mode, write)
    }
}

fn validate_original_path(path: &Path) -> io::Result<()> {
    let mut has_prefix = false;
    let mut has_root = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                has_prefix = true;
                match prefix.kind() {
                    Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                    Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => {
                        private_file::validate_path_component(host)?;
                        private_file::validate_path_component(share)?;
                    }
                    Prefix::DeviceNS(_) | Prefix::Verbatim(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Windows device namespace paths are unsupported",
                        ));
                    }
                }
            }
            Component::RootDir => has_root = true,
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "parent components are not accepted in Windows paths",
                ));
            }
            Component::Normal(name) => {
                private_file::validate_path_component(name)?;
            }
            Component::CurDir => {}
        }
    }
    if has_prefix && !has_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "drive-relative Windows paths are ambiguous",
        ));
    }
    if has_root && !has_prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "root-relative Windows paths are ambiguous",
        ));
    }
    Ok(())
}

fn split_path(path: &Path) -> io::Result<(Option<PathBuf>, Vec<std::ffi::OsString>)> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Windows path",
        ));
    }
    validate_original_path(path)?;
    let mut prefix_root = None;
    let mut parts = Vec::new();
    let mut saw_root = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                let root = match prefix.kind() {
                    Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                        let letter = char::from(letter);
                        format!(r"\\?\{}:\", letter)
                    }
                    Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => {
                        private_file::validate_path_component(host)?;
                        private_file::validate_path_component(share)?;
                        let host = host.to_string_lossy();
                        let share = share.to_string_lossy();
                        if host.is_empty()
                            || share.is_empty()
                            || host.chars().any(|c| matches!(c, '\\' | '/' | ':'))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid UNC root",
                            ));
                        }
                        format!(r"\\?\UNC\{}\{}\", host, share)
                    }
                    Prefix::DeviceNS(_) | Prefix::Verbatim(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Windows device namespace paths are unsupported",
                        ));
                    }
                };
                prefix_root = Some(PathBuf::from(root));
            }
            Component::RootDir => saw_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Windows path escapes its root",
                    ));
                }
            }
            Component::Normal(name) => {
                parts.push(name.to_os_string());
            }
        }
    }
    if let Some(root) = prefix_root {
        if !saw_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows path is not rooted",
            ));
        }
        Ok((Some(root), parts))
    } else if !saw_root {
        Ok((None, parts))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "root-relative Windows paths are ambiguous",
        ))
    }
}

fn path_ends_with_leaf(path: &Path, leaf: &OsStr) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .ends_with(leaf.as_encoded_bytes())
}

fn walk_parent(path: &Path) -> io::Result<(File, std::ffi::OsString)> {
    let (root, mut parts) = split_path(path)?;
    let leaf = parts.pop().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file path must include a leaf name",
        )
    })?;
    if !path_ends_with_leaf(path, &leaf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file path must end with its explicit leaf name",
        ));
    }
    let mut parent = match root {
        Some(root) => private_file::open_directory_root(&root)?,
        None => private_file::open_directory_root(Path::new("."))?,
    };
    for component in parts {
        parent = private_file::open_child_directory(&parent, &component)?;
    }
    Ok((parent, leaf))
}

/// Walk an absolute, drive or UNC directory path without following any reparse point.
pub fn open_existing_directory(path: &Path) -> io::Result<File> {
    let (root, parts) = split_path(path)?;
    let mut directory = match root {
        Some(root) => private_file::open_directory_root(&root)?,
        None => private_file::open_directory_root(Path::new("."))?,
    };
    for component in parts {
        directory = private_file::open_child_directory(&directory, &component)?;
    }
    Ok(directory)
}

/// Open one existing child directory without following a reparse point.
pub fn open_child_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    private_file::open_child_directory(parent, name)
}

/// Open one existing regular child without following reparse points.
pub fn open_child_file(parent: &File, name: &OsStr) -> io::Result<File> {
    private_file::open_child_file(parent, name)
}

/// Create an owner-DACL directory beneath a pinned parent, exclusively.
pub fn create_private_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    private_file::create_private_directory(parent, name)
}

/// Create an owner-DACL regular file beneath a pinned parent, exclusively.
pub fn create_private_file(parent: &File, name: &OsStr) -> io::Result<File> {
    private_file::create_private_file(parent, name)
}

/// Open a child with DELETE access and without delete sharing, pinning its name.
pub fn open_movable_child(parent: &File, name: &OsStr, directory: bool) -> io::Result<File> {
    private_file::open_movable_child(parent, name, directory)
}

/// Mark the pinned child for deletion.
pub fn delete_by_handle(file: &File) -> io::Result<()> {
    private_file::delete_by_handle(file)
}

/// Atomically move a pinned child to a new, unused leaf in `parent`.
pub fn rename_child_new(source: &File, parent: &File, name: &OsStr) -> io::Result<()> {
    private_file::rename_child_new(source, parent, name)
}

/// Return the volume and 128-bit identity reported for an open handle.
pub fn file_identity(file: &File) -> io::Result<FileIdentity> {
    let mut info = FileIdInfo {
        volume_serial_number: 0,
        file_id: [0; 16],
    };
    // SAFETY: `info` is the FILE_ID_INFO layout and the handle is owned by `file`.
    #[expect(unsafe_code, reason = "query the identity of a pinned Windows handle")]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            file.as_raw_handle() as Handle,
            FILE_ID_INFO_CLASS,
            (&mut info as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileIdentity {
        volume_serial_number: info.volume_serial_number,
        file_id: info.file_id,
    })
}

/// Capture a strict replacement state from an open regular, non-reparse,
/// single-link file handle.
pub fn replacement_state(file: &File) -> io::Result<Replacement> {
    let standard = validate_regular(file)?;
    if standard.number_of_links != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replacement target must have exactly one link",
        ));
    }
    let mut basic = FileBasicInfo {
        _creation_time: 0,
        _last_access_time: 0,
        last_write_time: 0,
        change_time: 0,
        _file_attributes: 0,
    };
    // SAFETY: `basic` is the documented FILE_BASIC_INFO output layout.
    #[expect(
        unsafe_code,
        reason = "capture replacement change and last-write times"
    )]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            file.as_raw_handle() as Handle,
            FILE_BASIC_INFO_CLASS,
            (&mut basic as *mut FileBasicInfo).cast(),
            std::mem::size_of::<FileBasicInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Replacement {
        identity: file_identity(file)?,
        length: standard.end_of_file as u64,
        change_time: basic.change_time,
        last_write_time: basic.last_write_time,
    })
}

fn validate_regular(file: &File) -> io::Result<FileStandardInfo> {
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        _reparse_tag: 0,
    };
    // SAFETY: `tag` is the output structure for class 9.
    #[expect(
        unsafe_code,
        reason = "validate a regular file using its pinned handle"
    )]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            file.as_raw_handle() as Handle,
            FILE_ATTRIBUTE_TAG_INFO_CLASS,
            (&mut tag as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if tag.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a plain regular file",
        ));
    }
    #[expect(unsafe_code, reason = "reject non-disk Windows handles")]
    let kind = unsafe { get_file_type(file.as_raw_handle() as Handle) };
    if kind != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a disk file",
        ));
    }
    let mut standard = FileStandardInfo {
        allocation_size: 0,
        end_of_file: 0,
        number_of_links: 0,
        delete_pending: 0,
        directory: 0,
    };
    // SAFETY: `standard` is the documented FILE_STANDARD_INFO layout.
    #[expect(unsafe_code, reason = "read regular-file link count")]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            file.as_raw_handle() as Handle,
            FILE_STANDARD_INFO_CLASS,
            (&mut standard as *mut FileStandardInfo).cast(),
            std::mem::size_of::<FileStandardInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if standard.allocation_size < 0
        || standard.end_of_file < 0
        || standard.delete_pending != 0
        || standard.directory != 0
        || standard.number_of_links == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file is pending deletion or has invalid metadata",
        ));
    }
    Ok(standard)
}

/// Open a regular file without following a reparse point; hard-linked inputs are allowed.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let (parent, leaf) = walk_parent(path)?;
    let file = private_file::open_child_file(&parent, &leaf)?;
    validate_regular(&file)?;
    Ok(file)
}

/// Close a consumed file handle and report CloseHandle errors.
pub fn close_file(file: File) -> io::Result<()> {
    private_file::close_file(file)
}

/// Atomically publish a private staged regular file beneath a pinned parent.
pub fn publish_regular_file<T>(
    path: &Path,
    mode: PublishMode,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    FileDestination::new(path)?.publish(mode, write)
}

fn publish_at<T>(
    parent: &File,
    leaf: &OsStr,
    mode: PublishMode,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let mut nonce = [0u8; 16];
    super::fill_random(&mut nonce)?;
    let staging_name = std::ffi::OsString::from(format!(
        ".zupt-publish-{:032x}.tmp",
        u128::from_ne_bytes(nonce)
    ));
    let mut stage = StagedFile::new(private_file::create_private_file(parent, &staging_name)?);
    let result = (|| {
        let mut writer = stage.file().try_clone()?;
        let value = write(&mut writer)?;
        writer.sync_all()?;
        private_file::close_file(writer)?;
        validate_regular(stage.file())?;
        match mode {
            PublishMode::CreateNew => {
                private_file::rename_child(stage.file(), parent, leaf, false)?;
                stage.publish();
            }
            PublishMode::Replace(expected) => {
                let current = private_file::open_child_file(parent, leaf)?;
                if replacement_state(&current)? != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "replacement target changed or is not a single-link regular file",
                    ));
                }
                if file_identity(stage.file())?.volume_serial_number
                    != expected.identity.volume_serial_number
                {
                    return Err(io::Error::new(
                        io::ErrorKind::CrossesDevices,
                        "staging and replacement files are on different volumes",
                    ));
                }
                // Windows has no identity-conditional rename. This compares the
                // complete pinned-entry state immediately before the operation;
                // any principal able to replace this directory entry can still
                // race the final check-to-rename interval.
                private_file::close_file(current)?;
                private_file::rename_child(stage.file(), parent, leaf, true)?;
                stage.publish();
            }
        }
        Ok(value)
    })();
    match result {
        Ok(value) => {
            stage.close()?;
            Ok(value)
        }
        Err(error) => {
            if let Err(cleanup_error) = stage.cleanup() {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; failed to clean up private staging file: {cleanup_error}"),
                ));
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn fixture_dir() -> io::Result<PathBuf> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("zupt-publish-test-{nonce:032x}"));
        std::fs::create_dir(&path)?;
        Ok(path)
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            Ok(Self(fixture_dir()?))
        }

        fn path(&self, leaf: &str) -> PathBuf {
            self.0.join(leaf)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct RelativePublished {
        leaf: std::ffi::OsString,
        identity: FileIdentity,
    }

    impl Drop for RelativePublished {
        fn drop(&mut self) {
            let Ok(parent) = open_existing_directory(Path::new(".")) else {
                return;
            };
            let Ok(file) = open_movable_child(&parent, &self.leaf, false) else {
                return;
            };
            if file_identity(&file).ok() == Some(self.identity) {
                let _ = delete_by_handle(&file);
            }
        }
    }

    #[test]
    fn no_replace_publication_keeps_the_file_after_all_stage_handles_close() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("archive.zupt");
        publish_regular_file(&target, PublishMode::CreateNew, |file| {
            file.write_all(b"published bytes")?;
            Ok(())
        })?;
        let mut bytes = Vec::new();
        File::open(&target)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"published bytes");
        Ok(())
    }

    #[test]
    fn normal_relative_publication_is_anchored_at_the_pinned_current_directory() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let leaf = fixture
            .0
            .file_name()
            .expect("unique fixture leaf")
            .to_os_string();
        let relative = PathBuf::from(leaf);
        publish_regular_file(&relative, PublishMode::CreateNew, |file| {
            file.write_all(b"relative path")?;
            Ok(())
        })?;
        let identity = {
            let file = open_regular(&relative)?;
            file_identity(&file)?
        };
        let _published = RelativePublished { leaf, identity };
        assert_eq!(std::fs::read(&relative)?, b"relative path");
        Ok(())
    }

    #[test]
    fn writer_failure_removes_only_its_private_stage() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let unrelated = fixture.path("keep.txt");
        std::fs::write(&unrelated, b"keep")?;
        let target = fixture.path("never-published.zupt");
        let result = publish_regular_file(&target, PublishMode::CreateNew, |_file| {
            Err(io::Error::other("intentional writer failure"))
        });
        assert!(result.is_err());
        assert!(!target.exists());
        assert_eq!(std::fs::read(unrelated)?, b"keep");
        assert!(std::fs::read_dir(&fixture.0)?.all(|entry| {
            entry
                .map(|entry| {
                    !entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".zupt-publish-")
                })
                .unwrap_or(false)
        }));
        Ok(())
    }

    #[test]
    fn replacement_requires_the_expected_single_link_identity() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("key.pub");
        std::fs::write(&target, b"old key")?;
        let old = open_regular(&target)?;
        let state = replacement_state(&old)?;
        drop(old);
        publish_regular_file(&target, PublishMode::Replace(state), |file| {
            file.write_all(b"new key")?;
            Ok(())
        })?;
        assert_eq!(std::fs::read(&target)?, b"new key");

        let result = publish_regular_file(&target, PublishMode::Replace(state), |_file| Ok(()));
        assert!(
            result.is_err(),
            "a stale identity must not replace a new file"
        );
        assert_eq!(std::fs::read(&target)?, b"new key");
        Ok(())
    }

    #[test]
    fn replacement_rejects_a_hard_link_target() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("target.key");
        let alias = fixture.path("alias.key");
        std::fs::write(&target, b"shared key")?;
        std::fs::hard_link(&target, &alias)?;
        let destination = FileDestination::new(&target)?;
        assert!(destination.existing().is_err());
        let result = destination.publish(PublishMode::CreateNew, |file| {
            file.write_all(b"replacement")?;
            Ok(())
        });
        assert!(
            result.is_err(),
            "replacement must reject multiply linked files"
        );
        assert_eq!(std::fs::read(&target)?, b"shared key");
        assert_eq!(std::fs::read(&alias)?, b"shared key");
        Ok(())
    }

    #[test]
    fn modified_same_identity_target_is_preserved_and_rejected() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("changed.key");
        std::fs::write(&target, b"old")?;
        let destination = FileDestination::new(&target)?;
        let prior = replacement_state(&destination.existing()?.expect("existing target"))?;
        let result = destination.publish(PublishMode::Replace(prior), |file| {
            file.write_all(b"new staged key")?;
            std::fs::write(&target, b"external update with changed size")?;
            Ok(())
        });
        assert!(
            result.is_err(),
            "changed replacement state must be rejected"
        );
        assert_eq!(
            std::fs::read(&target)?,
            b"external update with changed size"
        );
        let current = destination.existing()?.expect("updated target remains");
        let after = replacement_state(&current)?;
        assert_eq!(after.identity, prior.identity);
        assert_ne!(after.length, prior.length);
        assert_ne!(after, prior);
        Ok(())
    }

    #[test]
    fn regular_input_handle_blocks_writes_and_deletion_until_closed() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("input.bin");
        std::fs::write(&target, b"stable input")?;
        let input = open_regular(&target)?;
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .is_err());
        assert!(std::fs::remove_file(&target).is_err());
        drop(input);
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .is_ok());
        Ok(())
    }

    #[test]
    fn path_validation_rejects_ambiguous_names_before_win32_normalization() {
        for name in [
            "C:relative",
            "\\root-relative",
            "dir\\..\\file",
            "file:stream",
            "CON.txt",
            "trailing.",
        ] {
            assert!(
                validate_original_path(Path::new(name)).is_err(),
                "unsafe path should be rejected: {name}"
            );
        }
        assert!(validate_original_path(Path::new("relative\\key.pub")).is_ok());
        assert!(validate_original_path(Path::new(r"C:\keys\key.pub")).is_ok());
        assert!(validate_original_path(Path::new(r"\\?\C:\keys\key.pub")).is_ok());
        assert!(validate_original_path(Path::new(r"\\server\share\keys\key.pub")).is_ok());
        assert!(split_path(Path::new(r"\\server\share\keys\key.pub")).is_ok());
        assert!(!path_ends_with_leaf(
            Path::new("file\\"),
            OsStr::new("file")
        ));
        assert!(!path_ends_with_leaf(
            Path::new("file\\."),
            OsStr::new("file")
        ));
        assert!(path_ends_with_leaf(
            Path::new("folder\\file"),
            OsStr::new("file")
        ));
    }
}
