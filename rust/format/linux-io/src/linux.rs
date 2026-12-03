// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux kernel calls needed for publishing validated archives and disk images.
#![cfg(target_os = "linux")]
#![deny(unsafe_code)]

use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::fd::AsRawFd,
};

fn syscall_result(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn check_leaf(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a single file name",
        ));
    }
    Ok(())
}

/// Rename between pinned directory descriptors without replacing a destination.
pub fn rename_new(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    check_leaf(old)?;
    check_leaf(new)?;
    #[expect(
        unsafe_code,
        reason = "libc requires live descriptors and NUL-terminated names"
    )]
    // SAFETY: the borrowed descriptors and both C strings remain live for the call.
    let rc = unsafe {
        libc::renameat2(
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    syscall_result(rc)
}

/// Install the opened file under a new name, including an O_TMPFILE inode.
pub fn link_file_new(file: &File, parent: &File, leaf: &CStr) -> io::Result<()> {
    check_leaf(leaf)?;
    let source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    #[expect(
        unsafe_code,
        reason = "libc requires live descriptors and NUL-terminated names"
    )]
    // SAFETY: both Files and C strings remain live throughout linkat. Only the
    // already-open source's procfs link is followed; the destination is exclusive.
    let rc = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    syscall_result(rc)
}

/// Linux defines this request using sizeof(size_t), while its payload is u64.
pub const BLKGETSIZE64_REQUEST: libc::Ioctl = libc::_IOR::<usize>(0x12, 114);

/// Obtain a block device's positive capacity from its already-open descriptor.
pub fn block_device_capacity(device: &File) -> io::Result<u64> {
    use std::os::unix::fs::FileTypeExt;
    if !device.metadata()?.file_type().is_block_device() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an open block device",
        ));
    }
    let mut bytes = 0u64;
    #[expect(unsafe_code, reason = "the Linux ioctl writes a u64 result")]
    // SAFETY: device is a live block descriptor and bytes is a writable,
    // correctly aligned u64, the kernel ABI for BLKGETSIZE64.
    let rc = unsafe { libc::ioctl(device.as_raw_fd(), BLKGETSIZE64_REQUEST, &mut bytes) };
    syscall_result(rc)?;
    if bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot determine restore device capacity safely",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_uses_only_directory_relative_leaves() {
        for invalid in [c"", c".", c"..", c"/absolute", c"subdirectory/file"] {
            assert_eq!(
                check_leaf(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        check_leaf(c"archive.zupt").unwrap();
    }
}
