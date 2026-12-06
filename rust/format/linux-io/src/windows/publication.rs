// SPDX-License-Identifier: AGPL-3.0-or-later
//! Handle-relative Windows file operations used for staged publication.

mod selected_key;

use super::private_file;
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
};

type Handle = *mut c_void;

const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
const FILE_BASIC_INFO_CLASS: i32 = 0;
const FILE_STANDARD_INFO_CLASS: i32 = 1;
const FILE_ID_INFO_CLASS: i32 = 18;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xa000_000c;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;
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
    reparse_tag: u32,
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
    #[link_name = "GetDriveTypeW"]
    fn get_drive_type_w(root_path: *const u16) -> u32;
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

/// Pinned identity and metadata for a regular file, hard link, or ordinary
/// file symlink directory entry. The referent is exposed only as an identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryReplacement {
    entry_identity: FileIdentity,
    referent_identity: Option<FileIdentity>,
    length: u64,
    number_of_links: u32,
    change_time: i64,
    last_write_time: i64,
    attributes: u32,
    reparse_tag: u32,
    reparse_data: Option<Vec<u8>>,
}

impl EntryReplacement {
    pub fn entry_identity(&self) -> FileIdentity {
        self.entry_identity
    }

    /// Identity of the selected regular file or safely resolved symlink target.
    /// `None` identifies a validated, dangling local file symlink.
    pub fn referent_identity(&self) -> Option<FileIdentity> {
        self.referent_identity
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublishMode {
    /// Fail if the destination leaf already exists.
    CreateNew,
    /// Replace only the regular, single-link file with this pinned identity.
    Replace(Replacement),
    /// Replace this exact regular file, hard link, or ordinary file symlink entry.
    ReplaceEntry(EntryReplacement),
}

/// A pinned parent directory and one validated destination leaf.
pub struct FileDestination {
    parent: File,
    leaf: std::ffi::OsString,
}

impl FileDestination {
    /// Resolve the parent once, rejecting reparse points in every path component.
    pub fn new(path: &Path) -> io::Result<Self> {
        let (parent, leaf) = walk_parent(path, PathUse::LocalOutput)?;
        let resolved_parent = private_file::path_from_handle(&parent)?;
        local_drive_root(&resolved_parent)?;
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

    /// Snapshot an existing output directory entry without following its name.
    pub fn existing_entry(&self) -> io::Result<Option<EntryReplacement>> {
        match private_file::open_child_entry(&self.parent, &self.leaf) {
            Ok(file) => {
                let snapshot = entry_replacement_state(&self.parent, &file);
                let closed = private_file::close_file(file);
                match snapshot {
                    Ok(snapshot) => {
                        closed?;
                        Ok(Some(snapshot))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn parent_directory(&self) -> &File {
        &self.parent
    }

    pub fn leaf_name(&self) -> &OsStr {
        &self.leaf
    }

    /// Resolve a sibling leaf through this same pinned parent directory.
    pub fn sibling(&self, leaf: &OsStr) -> io::Result<Self> {
        private_file::validate_path_component(leaf)?;
        Ok(Self {
            parent: self.parent.try_clone()?,
            leaf: leaf.to_os_string(),
        })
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathUse {
    LocalOutput,
    RegularInput,
    KeyGeneration,
}

fn validate_original_path(path: &Path, usage: PathUse) -> io::Result<()> {
    let mut has_prefix = false;
    let mut has_root = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                has_prefix = true;
                match prefix.kind() {
                    Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                    Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share)
                        if usage == PathUse::RegularInput =>
                    {
                        private_file::validate_path_component(host)?;
                        private_file::validate_path_component(share)?;
                    }
                    Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Windows network paths are unsupported",
                        ));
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
            Component::ParentDir if usage == PathUse::KeyGeneration => {}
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

fn split_path(
    path: &Path,
    usage: PathUse,
) -> io::Result<(Option<PathBuf>, Vec<std::ffi::OsString>)> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Windows path",
        ));
    }
    validate_original_path(path, usage)?;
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

fn take_output_leaf(
    path: &Path,
    parts: &mut Vec<std::ffi::OsString>,
) -> io::Result<std::ffi::OsString> {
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
    Ok(leaf)
}

fn walk_parent(path: &Path, usage: PathUse) -> io::Result<(File, std::ffi::OsString)> {
    let (root, mut parts) = split_path(path, usage)?;
    let leaf = take_output_leaf(path, &mut parts)?;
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
    let (root, parts) = split_path(path, PathUse::LocalOutput)?;
    let mut directory = match root {
        Some(root) => private_file::open_directory_root(&root)?,
        None => private_file::open_directory_root(Path::new("."))?,
    };
    for component in parts {
        directory = private_file::open_child_directory(&directory, &component)?;
    }
    let resolved = private_file::path_from_handle(&directory)?;
    local_drive_root(&resolved)?;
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
    let basic = query_basic(file)?;
    Ok(Replacement {
        identity: file_identity(file)?,
        length: standard.end_of_file as u64,
        change_time: basic.change_time,
        last_write_time: basic.last_write_time,
    })
}

fn query_tag(file: &File) -> io::Result<FileAttributeTagInfo> {
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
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
    Ok(tag)
}

fn query_standard(file: &File) -> io::Result<FileStandardInfo> {
    let mut standard = FileStandardInfo {
        allocation_size: 0,
        end_of_file: 0,
        number_of_links: 0,
        delete_pending: 0,
        directory: 0,
    };
    // SAFETY: `standard` is the documented FILE_STANDARD_INFO layout.
    #[expect(unsafe_code, reason = "read entry size and link metadata")]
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

fn query_basic(file: &File) -> io::Result<FileBasicInfo> {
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
    Ok(basic)
}

fn validate_disk_handle(file: &File) -> io::Result<()> {
    #[expect(unsafe_code, reason = "reject non-disk Windows handles")]
    let kind = unsafe { get_file_type(file.as_raw_handle() as Handle) };
    if kind != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a disk file",
        ));
    }
    Ok(())
}

fn validate_regular(file: &File) -> io::Result<FileStandardInfo> {
    let tag = query_tag(file)?;
    if tag.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a plain regular file",
        ));
    }
    validate_disk_handle(file)?;
    query_standard(file)
}

fn local_drive_root(path: &Path) -> io::Result<PathBuf> {
    let mut components = path.components();
    let prefix = components.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlink target has no drive root",
        )
    })?;
    let letter = match prefix {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "network and device symlink targets are unsupported",
                ));
            }
        },
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute symlink target must use a local drive",
            ));
        }
    };
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "drive-relative symlink targets are unsupported",
        ));
    }
    let root = PathBuf::from(format!("{letter}:\\"));
    let mut wide: Vec<u16> = root.as_os_str().encode_wide().collect();
    wide.push(0);
    // SAFETY: `wide` is a NUL-terminated drive root retained for the call.
    #[expect(unsafe_code, reason = "reject mapped network symlink targets")]
    let drive_type = unsafe { get_drive_type_w(wide.as_ptr()) };
    if !matches!(
        drive_type,
        DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path must resolve to an available local drive",
        ));
    }
    Ok(root)
}

fn split_symlink_target(target: &str, relative: bool) -> io::Result<(Option<PathBuf>, PathBuf)> {
    let target = if target.starts_with(r"\??\UNC\")
        || target.starts_with(r"\Device\")
        || target.starts_with(r"\\.\")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "network or device symlink targets are unsupported",
        ));
    } else if let Some(rest) = target.strip_prefix(r"\??\") {
        if relative {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relative symlink uses the NT namespace",
            ));
        }
        rest
    } else {
        target
    };
    let path = PathBuf::from(target);
    for component in path.components() {
        if let Component::Normal(name) = component {
            private_file::validate_path_component(name)?;
        }
    }
    if relative {
        let parts: Vec<_> = path.components().collect();
        if parts
            .iter()
            .any(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relative symlink has an absolute target",
            ));
        }
        Ok((None, path))
    } else {
        let root = local_drive_root(&path)?;
        Ok((Some(root), path))
    }
}

fn walk_symlink_target(
    target: &Path,
    mut directory: File,
    mut components: Vec<Component<'_>>,
    mut ancestors: Vec<File>,
) -> io::Result<Option<FileIdentity>> {
    let leaf = match components.pop() {
        Some(Component::Normal(leaf)) => leaf,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symlink target must end in a file name",
            ));
        }
    };
    if !path_ends_with_leaf(target, leaf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlink target must end with its file name",
        ));
    }
    for (index, component) in components.iter().copied().enumerate() {
        match component {
            Component::Normal(name) => {
                private_file::validate_path_component(name)?;
                match private_file::open_child_directory(&directory, name) {
                    Ok(child) => ancestors.push(std::mem::replace(&mut directory, child)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if components[index + 1..]
                            .iter()
                            .any(|part| *part == Component::ParentDir)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "missing path before parent traversal is ambiguous",
                            ));
                        }
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                directory = ancestors.pop().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "symlink target traverses above its local drive root",
                    )
                })?;
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected root component in symlink target",
                ));
            }
        }
    }
    private_file::validate_path_component(leaf)?;
    match private_file::open_child_metadata_file(&directory, leaf) {
        Ok(file) => {
            let result = (|| {
                validate_regular(&file)?;
                file_identity(&file)
            })();
            let closed = private_file::close_file(file);
            match result {
                Ok(identity) => {
                    closed?;
                    Ok(Some(identity))
                }
                Err(error) => Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn reparse_target(data: &[u8], expected_tag: u32) -> io::Result<(String, bool)> {
    let read_u16 = |offset: usize| -> io::Result<u16> {
        let bytes = data.get(offset..offset + 2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated reparse header")
        })?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    };
    let read_u32 = |offset: usize| -> io::Result<u32> {
        let bytes = data.get(offset..offset + 4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated reparse header")
        })?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    let tag = read_u32(0)?;
    let data_length = usize::from(read_u16(4)?);
    if tag != expected_tag || 8usize.checked_add(data_length) != Some(data.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid symbolic link reparse record",
        ));
    }
    let substitute_offset = usize::from(read_u16(8)?);
    let substitute_length = usize::from(read_u16(10)?);
    let print_offset = usize::from(read_u16(12)?);
    let print_length = usize::from(read_u16(14)?);
    let (path_start, flags) = match tag {
        IO_REPARSE_TAG_SYMLINK => (20usize, read_u32(16)?),
        IO_REPARSE_TAG_MOUNT_POINT => (16usize, 0),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported reparse tag",
            ))
        }
    };
    let path_buffer_length = data
        .len()
        .checked_sub(path_start)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated reparse header"))?;
    let valid_range = |offset: usize, length: usize| {
        offset.is_multiple_of(2)
            && length.is_multiple_of(2)
            && offset
                .checked_add(length)
                .is_some_and(|end| end <= path_buffer_length)
    };
    if read_u16(6)? != 0
        || substitute_length == 0
        || !valid_range(substitute_offset, substitute_length)
        || !valid_range(print_offset, print_length)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid symbolic link target range",
        ));
    }
    let start = path_start.checked_add(substitute_offset).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "symbolic link target overflow")
    })?;
    let end = start.checked_add(substitute_length).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "symbolic link target overflow")
    })?;
    let raw = data.get(start..end).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "symbolic link target is truncated",
        )
    })?;
    let words = raw
        .chunks_exact(2)
        .map(|word| u16::from_le_bytes([word[0], word[1]]));
    let target = String::from_utf16(words.collect::<Vec<_>>().as_slice()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "symbolic link target is invalid UTF-16",
        )
    })?;
    if target.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "symbolic link target contains NUL",
        ));
    }
    let relative = match flags {
        0 => false,
        1 => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symbolic link has unknown flags",
            ));
        }
    };
    Ok((target, relative))
}

fn symlink_referent_identity(parent: &File, data: &[u8]) -> io::Result<Option<FileIdentity>> {
    let (target, relative) = reparse_target(data, IO_REPARSE_TAG_SYMLINK)?;
    let (root, path) = split_symlink_target(&target, relative)?;
    let mut components: Vec<_> = path.components().collect();
    let (directory, ancestors) = match root {
        Some(root) => {
            if !matches!(components.first(), Some(Component::Prefix(_)))
                || components.get(1) != Some(&Component::RootDir)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "absolute symlink target lacks a drive root",
                ));
            }
            components.drain(..2);
            let root = match private_file::open_directory_root(&root) {
                Ok(root) => root,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            (root, Vec::new())
        }
        None => {
            let parent_path = private_file::path_from_handle(parent)?;
            let local_root = local_drive_root(&parent_path)?;
            let root_handle = private_file::open_directory_root(&local_root)?;
            let root_identity = file_identity(&root_handle)?;
            let parent_identity = file_identity(parent)?;
            if root_identity.volume_serial_number != parent_identity.volume_serial_number {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "relative symlink target crosses volumes",
                ));
            }
            // Native NT lookups do not normalize "..". Retain the verified
            // ancestry so parent traversal uses handles rather than names.
            let mut directory = root_handle;
            let mut ancestors = Vec::new();
            for component in parent_path.components().skip(2) {
                let Component::Normal(name) = component else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resolved symlink parent contains an unexpected component",
                    ));
                };
                let child = private_file::open_child_directory(&directory, name)?;
                ancestors.push(std::mem::replace(&mut directory, child));
            }
            if file_identity(&directory)? != parent_identity {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "resolved symlink parent changed while pinning its ancestors",
                ));
            }
            (directory, ancestors)
        }
    };
    walk_symlink_target(&path, directory, components, ancestors)
}

fn entry_replacement_state(parent: &File, file: &File) -> io::Result<EntryReplacement> {
    let tag = query_tag(file)?;
    if tag.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replacement entry must be a file",
        ));
    }
    validate_disk_handle(file)?;
    let standard = query_standard(file)?;
    let basic = query_basic(file)?;
    let identity = file_identity(file)?;
    let reparse_data = if tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if tag.reparse_tag != IO_REPARSE_TAG_SYMLINK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "only ordinary file symlinks can be replaced as reparse entries",
            ));
        }
        Some(private_file::reparse_data(file)?)
    } else {
        None
    };
    let referent_identity = match &reparse_data {
        Some(data) => symlink_referent_identity(parent, data)?,
        None => Some(identity),
    };
    Ok(EntryReplacement {
        entry_identity: identity,
        referent_identity,
        length: standard.end_of_file as u64,
        number_of_links: standard.number_of_links,
        change_time: basic.change_time,
        last_write_time: basic.last_write_time,
        attributes: tag.attributes,
        reparse_tag: tag.reparse_tag,
        reparse_data,
    })
}

/// Open a regular file without following a reparse point; hard-linked inputs are allowed.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let (parent, leaf) = walk_parent(path, PathUse::RegularInput)?;
    open_regular_at(&parent, &leaf)
}

fn open_regular_at(parent: &File, leaf: &OsStr) -> io::Result<File> {
    let file = private_file::open_child_file(parent, leaf)?;
    validate_regular(&file)?;
    Ok(file)
}

/// Read a regular credential through a caller-selected local key directory.
/// Ordinary inputs, including explicit network paths, retain their strict walk.
pub fn open_credential(path: &Path) -> io::Result<File> {
    match open_regular(path) {
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            let selected = FileDestination::for_key_generation(path)?;
            open_regular_at(selected.parent_directory(), selected.leaf_name())
        }
        result => result,
    }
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
            PublishMode::ReplaceEntry(expected) => {
                let current = private_file::open_child_entry(parent, leaf)?;
                if entry_replacement_state(parent, &current)? != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "replacement directory entry changed or is unsupported",
                    ));
                }
                if file_identity(stage.file())?.volume_serial_number
                    != expected.entry_identity.volume_serial_number
                {
                    return Err(io::Error::new(
                        io::ErrorKind::CrossesDevices,
                        "staging and replacement entries are on different volumes",
                    ));
                }
                // Windows has no identity-conditional rename. A principal able
                // to mutate this directory can still race the final recheck.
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
        let relative = PathBuf::from(&leaf);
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
        let result: io::Result<()> =
            publish_regular_file(&target, PublishMode::CreateNew, |_file| {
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
    fn replace_entry_replaces_one_hard_link_without_touching_its_peer() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("target.key");
        let peer = fixture.path("peer.key");
        std::fs::write(&target, b"shared key")?;
        std::fs::hard_link(&target, &peer)?;
        let destination = FileDestination::new(&target)?;
        let prior = destination.existing_entry()?.expect("hard link exists");
        assert_eq!(prior.referent_identity(), Some(prior.entry_identity()));

        destination.publish(PublishMode::ReplaceEntry(prior), |file| {
            file.write_all(b"new key")?;
            Ok(())
        })?;

        assert_eq!(std::fs::read(&target)?, b"new key");
        assert_eq!(std::fs::read(&peer)?, b"shared key");
        assert_ne!(
            file_identity(&open_regular(&target)?)?,
            file_identity(&open_regular(&peer)?)?
        );
        Ok(())
    }

    #[test]
    fn replace_entry_rejects_mutated_same_identity_leaf() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target = fixture.path("changed-entry.key");
        std::fs::write(&target, b"old")?;
        let destination = FileDestination::new(&target)?;
        let prior = destination.existing_entry()?.expect("target exists");
        let result = destination.publish(PublishMode::ReplaceEntry(prior), |file| {
            file.write_all(b"staged value")?;
            std::fs::write(&target, b"outside update with a different size")?;
            Ok(())
        });
        assert!(result.is_err(), "changed entry metadata must be rejected");
        assert_eq!(
            std::fs::read(&target)?,
            b"outside update with a different size"
        );
        Ok(())
    }

    #[test]
    fn replace_entry_replaces_a_local_file_symlink_without_writing_its_target() -> io::Result<()> {
        use std::os::windows::fs::symlink_file;

        let fixture = Fixture::new()?;
        let target = fixture.path("referent.key");
        let link = fixture.path("selected.key");
        std::fs::write(&target, b"keep referent")?;
        match symlink_file(&target, &link) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                ) =>
            {
                eprintln!("SKIP: runner cannot create Windows symlink fixtures: {error}");
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let destination = FileDestination::new(&link)?;
        let prior = destination.existing_entry()?.expect("symlink exists");
        assert_eq!(
            prior.referent_identity(),
            Some(file_identity(&open_regular(&target)?)?)
        );

        destination.publish(PublishMode::ReplaceEntry(prior), |file| {
            file.write_all(b"new regular output")?;
            Ok(())
        })?;

        assert_eq!(std::fs::read(&target)?, b"keep referent");
        assert_eq!(std::fs::read(&link)?, b"new regular output");
        assert_ne!(
            file_identity(&open_regular(&link)?)?,
            file_identity(&open_regular(&target)?)?
        );
        Ok(())
    }

    #[test]
    fn replace_entry_allows_a_confirmed_dangling_local_symlink() -> io::Result<()> {
        use std::os::windows::fs::symlink_file;

        let fixture = Fixture::new()?;
        let missing = fixture.path("not-created.key");
        let link = fixture.path("dangling.key");
        match symlink_file(&missing, &link) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                ) =>
            {
                eprintln!("SKIP: runner cannot create Windows symlink fixtures: {error}");
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let destination = FileDestination::new(&link)?;
        let prior = destination
            .existing_entry()?
            .expect("dangling symlink entry exists");
        assert_eq!(prior.referent_identity(), None);
        destination.publish(PublishMode::ReplaceEntry(prior), |file| {
            file.write_all(b"replaced dangling link")?;
            Ok(())
        })?;
        assert_eq!(std::fs::read(&link)?, b"replaced dangling link");
        assert!(!missing.exists());
        Ok(())
    }

    #[test]
    fn relative_symlink_referent_is_walked_from_the_pinned_parent() -> io::Result<()> {
        use std::os::windows::fs::symlink_file;

        let fixture = Fixture::new()?;
        let links = fixture.path("links");
        let keys = fixture.path("keys");
        std::fs::create_dir(&links)?;
        std::fs::create_dir(&keys)?;
        std::fs::create_dir(links.join("nested"))?;
        let referent = keys.join("secret.key");
        std::fs::write(&referent, b"keep referent")?;
        for (index, target) in [r"..\keys\secret.key", r"nested\..\..\keys\secret.key"]
            .iter()
            .enumerate()
        {
            let link = links.join(format!("selected-{index}.key"));
            match symlink_file(Path::new(target), &link) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                    ) =>
                {
                    eprintln!("SKIP: runner cannot create Windows symlink fixtures: {error}");
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            let prior = FileDestination::new(&link)?
                .existing_entry()?
                .expect("relative symlink exists");
            assert_eq!(
                prior.referent_identity(),
                Some(file_identity(&open_regular(&referent)?)?)
            );
        }

        let missing = links.join("missing-parent.key");
        symlink_file(Path::new(r"missing\..\..\keys\secret.key"), &missing)?;
        let error = FileDestination::new(&missing)?
            .existing_entry()
            .expect_err("parent traversal cannot skip a missing directory");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&referent)?, b"keep referent");
        Ok(())
    }

    #[test]
    fn symlink_parent_traversal_cannot_escape_the_local_drive_root() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let root_path = local_drive_root(&fixture.path("unused.key"))?;
        let root = private_file::open_directory_root(&root_path)?;
        let target = Path::new(r"..\unused.key");
        let error = walk_symlink_target(target, root, target.components().collect(), Vec::new())
            .expect_err("parent traversal above the pinned root must fail");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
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
                validate_original_path(Path::new(name), PathUse::LocalOutput).is_err(),
                "unsafe path should be rejected: {name}"
            );
        }
        assert!(
            validate_original_path(Path::new("relative\\key.pub"), PathUse::LocalOutput).is_ok()
        );
        assert!(
            validate_original_path(Path::new(r"C:\keys\key.pub"), PathUse::LocalOutput).is_ok()
        );
        assert!(
            validate_original_path(Path::new(r"\\?\C:\keys\key.pub"), PathUse::LocalOutput).is_ok()
        );
        let unc = Path::new(r"\\server\share\keys\key.pub");
        assert!(validate_original_path(unc, PathUse::LocalOutput).is_err());
        assert!(split_path(unc, PathUse::LocalOutput).is_err());
        assert!(FileDestination::new(unc).is_err());
        assert!(validate_original_path(unc, PathUse::RegularInput).is_ok());
        assert!(split_path(unc, PathUse::RegularInput).is_ok());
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

    #[test]
    fn symlink_target_parser_rejects_network_and_device_names_without_opening_them() {
        for target in [
            r"\\server\share\secret.key",
            r"\\?\UNC\server\share\secret.key",
            r"\??\UNC\server\share\secret.key",
            r"\\.\PhysicalDrive0",
            r"\Device\HarddiskVolume1\secret.key",
            r"C:relative.key",
        ] {
            assert!(
                split_symlink_target(target, false).is_err(),
                "unsafe target must be rejected without resolution: {target}"
            );
        }
        assert!(split_symlink_target(r"..\keys\signing.key", true).is_ok());
        assert!(split_symlink_target(r"C:\keys\signing.key", true).is_err());
    }
}
