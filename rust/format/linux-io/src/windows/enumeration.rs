// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rooted Windows directory enumeration and regular-file opening.

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path},
};

type Handle = *mut c_void;

const FILE_NAMES_INFORMATION_CLASS: i32 = 12;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
const STATUS_PENDING: i32 = 0x0000_0103;
const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(test)]
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;

#[repr(C)]
struct FileAttributeTagInfo {
    attributes: u32,
    reparse_tag: u32,
}

#[repr(C)]
struct IoStatusBlock {
    status: isize,
    information: usize,
}

type ApcRoutine = unsafe extern "system" fn(*mut c_void, *mut IoStatusBlock, u32);

#[link(name = "ntdll")]
#[expect(
    unsafe_code,
    reason = "Windows directory iteration uses NtQueryDirectoryFile"
)]
unsafe extern "system" {
    #[link_name = "NtQueryDirectoryFile"]
    fn nt_query_directory_file(
        file_handle: Handle,
        event: Handle,
        apc_routine: Option<ApcRoutine>,
        apc_context: Handle,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: i32,
        return_single_entry: u8,
        file_name: *mut c_void,
        restart_scan: u8,
    ) -> i32;
}

#[link(name = "kernel32")]
#[expect(
    unsafe_code,
    reason = "reopen a pinned directory as a synchronous Windows handle"
)]
unsafe extern "system" {
    #[link_name = "ReOpenFile"]
    fn re_open_file(
        original: Handle,
        desired_access: u32,
        share_mode: u32,
        flags_and_attributes: u32,
    ) -> Handle;
    #[link_name = "GetFileInformationByHandleEx"]
    fn get_file_information_by_handle_ex(
        handle: Handle,
        information_class: i32,
        information: *mut c_void,
        size: u32,
    ) -> i32;
}

fn synchronous_directory(directory: &File) -> io::Result<File> {
    // ReOpenFile creates a fresh synchronous file object, independent of the
    // caller's cursor and any FILE_FLAG_OVERLAPPED mode on its handle.
    #[expect(unsafe_code, reason = "reopen the existing directory handle")]
    let handle = unsafe {
        re_open_file(
            directory.as_raw_handle() as Handle,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if handle.is_null() || handle == (-1isize as Handle) {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ReOpenFile returned a new owned handle, transferred to File.
    #[expect(unsafe_code, reason = "take ownership of the reopened handle")]
    let reopened = unsafe { File::from_raw_handle(handle) };
    if super::file_identity(&reopened)? != super::file_identity(directory)? {
        return Err(io::Error::other(
            "directory identity changed while reopening",
        ));
    }
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    // SAFETY: the live reopened handle and correctly sized output stay valid.
    #[expect(unsafe_code, reason = "verify the reopened handle's directory type")]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            reopened.as_raw_handle() as Handle,
            FILE_ATTRIBUTE_TAG_INFO_CLASS,
            (&mut tag as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if tag.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory enumeration requires a pinned non-reparse directory",
        ));
    }
    Ok(reopened)
}

fn nt_error(status: i32) -> io::Error {
    io::Error::other(format!(
        "NtQueryDirectoryFile failed with NTSTATUS 0x{:08X}",
        status as u32
    ))
}

/// Visit names from a pinned directory without allocating the entire listing.
/// Each invocation reopens the directory and starts an independent scan.
pub fn visit_directory_entries(
    directory: &File,
    mut visit: impl FnMut(std::ffi::OsString) -> io::Result<()>,
) -> io::Result<()> {
    let directory = synchronous_directory(directory)?;
    let mut buffer = vec![0u64; DIRECTORY_BUFFER_BYTES / std::mem::size_of::<u64>()];
    let buffer_ptr = buffer.as_mut_ptr().cast::<c_void>();
    let mut io_status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut restart_scan = 1;

    loop {
        io_status.status = 0;
        io_status.information = 0;
        // SAFETY: the directory handle, aligned writable buffer, and status
        // block stay live for this synchronous query. The handle is opened
        // without FILE_FLAG_OVERLAPPED, so a pending completion is unexpected.
        #[expect(unsafe_code, reason = "query one batch of directory entries")]
        let status = unsafe {
            nt_query_directory_file(
                directory.as_raw_handle() as Handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                &mut io_status,
                buffer_ptr,
                DIRECTORY_BUFFER_BYTES as u32,
                FILE_NAMES_INFORMATION_CLASS,
                0,
                std::ptr::null_mut(),
                restart_scan,
            )
        };
        restart_scan = 0;
        if status == STATUS_NO_MORE_FILES {
            return Ok(());
        }
        if status == STATUS_PENDING {
            return Err(io::Error::other(
                "NtQueryDirectoryFile unexpectedly returned STATUS_PENDING",
            ));
        }
        if status < 0 {
            return Err(nt_error(status));
        }
        let length = io_status.information;
        if length > DIRECTORY_BUFFER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows directory query returned an oversized buffer length",
            ));
        }
        if length == 0 {
            return Ok(());
        }

        // SAFETY: NtQueryDirectoryFile initialized exactly `length` bytes of
        // the live, initialized 64 KiB buffer and length was checked above.
        #[expect(unsafe_code, reason = "parse the initialized directory result")]
        let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) };
        visit_batch(bytes, &mut visit)?;
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let end = offset
        .checked_add(4)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated directory record"))?;
    Ok(u32::from_ne_bytes(
        bytes[offset..end]
            .try_into()
            .expect("four-byte range was checked"),
    ))
}

fn visit_batch(
    bytes: &[u8],
    visit: &mut impl FnMut(std::ffi::OsString) -> io::Result<()>,
) -> io::Result<()> {
    let mut offset = 0usize;
    loop {
        let remaining = bytes.get(offset..).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid directory offset")
        })?;
        if remaining.len() < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated Windows directory record",
            ));
        }
        let next = read_u32(remaining, 0)? as usize;
        let name_bytes = read_u32(remaining, 8)? as usize;
        let name_end = 12usize
            .checked_add(name_bytes)
            .filter(|end| *end <= remaining.len())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Windows filename length",
                )
            })?;
        if !name_bytes.is_multiple_of(2) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows filename has an odd UTF-16 byte length",
            ));
        }
        let record_len = if next == 0 { remaining.len() } else { next };
        if record_len < name_end
            || record_len > remaining.len()
            || (next != 0 && !next.is_multiple_of(4))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Windows directory record offset",
            ));
        }
        let wide = remaining[12..name_end]
            .chunks_exact(2)
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        let name = std::ffi::OsString::from_wide(&wide);
        if name != "." && name != ".." {
            visit(name)?;
        }
        if next == 0 {
            return Ok(());
        }
        offset = offset.checked_add(next).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows directory offset overflow",
            )
        })?;
    }
}

/// Open a regular child below a pinned root, rejecting reparses at every step.
pub fn open_regular_beneath(root: &File, relative: &Path) -> io::Result<File> {
    let mut components = relative.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned Windows input path must contain only normal components",
            ));
        };
        if components.peek().is_some() {
            parent = super::open_child_directory(&parent, name)?;
        } else {
            return super::open_child_file(&parent, name);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "pinned Windows input path is empty",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        io::Read,
        os::windows::fs::OpenOptionsExt,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "zupt-directory-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn visits_children_repeatedly_and_opens_a_rooted_regular_file() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fs::create_dir(fixture.0.join("nested"))?;
        fs::write(fixture.0.join("nested/payload"), b"pinned Windows bytes")?;
        fs::write(fixture.0.join("sibling"), b"other")?;
        let root = super::super::open_existing_directory(&fixture.0)?;

        let mut first = Vec::new();
        visit_directory_entries(&root, |name| {
            first.push(name);
            Ok(())
        })?;
        let mut second = Vec::new();
        visit_directory_entries(&root, |name| {
            second.push(name);
            Ok(())
        })?;
        first.sort();
        second.sort();
        assert_eq!(first, second);
        assert_eq!(first, vec!["nested", "sibling"]);

        let mut file = open_regular_beneath(&root, Path::new("nested/payload"))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"pinned Windows bytes");
        assert!(open_regular_beneath(&root, Path::new("../sibling")).is_err());
        Ok(())
    }

    #[test]
    fn enumeration_reopens_an_overlapped_directory_synchronously() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.0.join("payload"), b"data")?;
        let overlapped = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(&fixture.0)?;
        let mut names = Vec::new();
        visit_directory_entries(&overlapped, |name| {
            names.push(name);
            Ok(())
        })?;
        assert_eq!(names, vec!["payload"]);
        Ok(())
    }
}
