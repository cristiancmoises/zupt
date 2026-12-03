// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pinned Darwin raw-device access and logical geometry queries.

use super::{check_leaf, open_existing_at, stat};
use std::{
    ffi::CStr,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

// From Apple's <sys/disk.h>:
// DKIOCGETBLOCKSIZE  _IOR('d', 24, uint32_t)
// DKIOCGETBLOCKCOUNT _IOR('d', 25, uint64_t)
const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;
// DKIOCSYNCHRONIZECACHE is `_IO('d', 22)` in Apple's <sys/disk.h>.
const DKIOCSYNCHRONIZECACHE: libc::c_ulong = 0x2000_6416;

fn is_raw_device(mode: libc::mode_t) -> bool {
    matches!(mode & libc::S_IFMT, libc::S_IFBLK | libc::S_IFCHR)
}

fn same_device_identity(
    expected: &libc::stat,
    dev: libc::dev_t,
    ino: libc::ino_t,
    rdev: libc::dev_t,
    mode: libc::mode_t,
) -> bool {
    expected.st_dev == dev
        && expected.st_ino == ino
        && expected.st_rdev == rdev
        && expected.st_mode & libc::S_IFMT == mode & libc::S_IFMT
}

fn tolerate_nonblock_clear_error(
    requested_flags: libc::c_int,
    set_result: io::Result<()>,
    get_flags: impl FnOnce() -> io::Result<libc::c_int>,
) -> io::Result<()> {
    match set_result {
        Ok(()) => Ok(()),
        Err(set_error) if set_error.raw_os_error() == Some(libc::ENOTTY) => {
            if get_flags().is_ok_and(|observed_flags| observed_flags == requested_flags) {
                Ok(())
            } else {
                Err(set_error)
            }
        }
        Err(set_error) => Err(set_error),
    }
}

fn checked_geometry(block_count: u64, block_size: u32) -> io::Result<(u64, u32)> {
    if block_count == 0 || block_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Darwin device reported zero capacity or block size",
        ));
    }
    let capacity = block_count
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "device capacity overflows"))?;
    Ok((capacity, block_size))
}

/// Open a previously inspected block or character device below a pinned
/// directory. The opened descriptor is returned only if its device identity
/// still matches the expected stat record.
///
/// The open is non-truncating and never follows a leaf symlink. It temporarily
/// uses nonblocking mode so an unexpected device cannot stall the open; after
/// descriptor identity validation, nonblocking mode is cleared for normal raw
/// I/O. Darwin's C implementation does not request O_EXCL for device opens.
pub fn open_disk_device(
    parent: &File,
    name: &CStr,
    expected: &libc::stat,
    writing: bool,
) -> io::Result<File> {
    check_leaf(name)?;
    let before = stat(parent, name)?;
    if !is_raw_device(expected.st_mode) || !is_raw_device(before.st_mode) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a Darwin block or character device",
        ));
    }
    if !same_device_identity(
        expected,
        before.st_dev,
        before.st_ino,
        before.st_rdev,
        before.st_mode,
    ) {
        return Err(io::Error::other("device changed before open"));
    }

    let access = if writing {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    let mut flags = access | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    if writing {
        flags |= libc::O_SYNC;
    }
    let file = open_existing_at(parent, name, flags)?;
    let metadata = file.metadata()?;
    if !is_raw_device(metadata.mode() as libc::mode_t)
        || !same_device_identity(
            expected,
            metadata.dev() as libc::dev_t,
            metadata.ino(),
            metadata.rdev() as libc::dev_t,
            metadata.mode() as libc::mode_t,
        )
    {
        return Err(io::Error::other("device changed while opening"));
    }

    #[expect(
        unsafe_code,
        reason = "read flags from the validated device descriptor"
    )]
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if descriptor_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptor_flags & libc::O_NONBLOCK != 0 {
        let requested_flags = descriptor_flags & !libc::O_NONBLOCK;
        #[expect(unsafe_code, reason = "clear temporary nonblocking device-open mode")]
        let set_result = unsafe {
            let result = libc::fcntl(file.as_raw_fd(), libc::F_SETFL, requested_flags);
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        tolerate_nonblock_clear_error(requested_flags, set_result, || {
            #[expect(unsafe_code, reason = "verify device nonblocking mode after F_SETFL")]
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(flags)
            }
        })?;
    }
    Ok(file)
}

/// Query total bytes and logical sector size from an already-open Darwin raw
/// device descriptor.
pub fn disk_device_geometry(file: &File) -> io::Result<(u64, u32)> {
    let metadata = file.metadata()?;
    if !is_raw_device(metadata.mode() as libc::mode_t) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "geometry queries require a Darwin block or character device",
        ));
    }

    let mut block_count = 0u64;
    // SAFETY: ioctl writes the DKIOCGETBLOCKCOUNT uint64_t to this live value.
    #[expect(unsafe_code, reason = "query Darwin raw-device block count")]
    let count_result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            DKIOCGETBLOCKCOUNT,
            &mut block_count as *mut u64,
        )
    };
    if count_result != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut block_size = 0u32;
    // SAFETY: ioctl writes the DKIOCGETBLOCKSIZE uint32_t to this live value.
    #[expect(unsafe_code, reason = "query Darwin raw-device logical block size")]
    let size_result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            DKIOCGETBLOCKSIZE,
            &mut block_size as *mut u32,
        )
    };
    if size_result != 0 {
        return Err(io::Error::last_os_error());
    }
    checked_geometry(block_count, block_size)
}

fn synchronize_cache_with(
    file: &File,
    ioctl: impl FnOnce(libc::c_int, libc::c_ulong) -> io::Result<()>,
) -> io::Result<()> {
    ioctl(file.as_raw_fd(), DKIOCSYNCHRONIZECACHE)
}

/// Flush the storage cache for an already validated Darwin raw disk device.
/// Unlike `File::sync_all`, this uses the disk-device synchronization request
/// supported by Darwin block and character device nodes.
pub fn disk_device_synchronize_cache(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !is_raw_device(metadata.mode() as libc::mode_t) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache synchronization requires a Darwin block or character device",
        ));
    }
    synchronize_cache_with(file, |fd, request| {
        // SAFETY: DKIOCSYNCHRONIZECACHE takes no argument and uses this live fd.
        #[expect(unsafe_code, reason = "flush the validated Darwin disk device")]
        let result = unsafe { libc::ioctl(fd, request) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::DirBuilderExt,
        process::{Command, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "zupt-darwin-disk-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&path) {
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
    fn failed_nonblocking_clear_is_accepted_only_after_flag_recheck() {
        let requested = libc::O_RDONLY | libc::O_SYNC;
        let cleared = tolerate_nonblock_clear_error(
            requested,
            Err(io::Error::from_raw_os_error(libc::ENOTTY)),
            || Ok(requested),
        );
        assert!(cleared.is_ok());

        let uncleared = tolerate_nonblock_clear_error(
            requested,
            Err(io::Error::from_raw_os_error(libc::ENOTTY)),
            || Ok(requested | libc::O_NONBLOCK),
        )
        .expect_err("still-nonblocking device must not be consumed");
        assert_eq!(uncleared.raw_os_error(), Some(libc::ENOTTY));

        let changed_flags = tolerate_nonblock_clear_error(
            requested,
            Err(io::Error::from_raw_os_error(libc::ENOTTY)),
            || Ok(libc::O_RDONLY),
        )
        .expect_err("unexpected status-flag changes must fail closed");
        assert_eq!(changed_flags.raw_os_error(), Some(libc::ENOTTY));

        let unverified = tolerate_nonblock_clear_error(
            requested,
            Err(io::Error::from_raw_os_error(libc::ENOTTY)),
            || Err(io::Error::from_raw_os_error(libc::EBADF)),
        )
        .expect_err("unverified nonblocking state must fail closed");
        assert_eq!(unverified.raw_os_error(), Some(libc::ENOTTY));

        let other_error = tolerate_nonblock_clear_error(
            requested,
            Err(io::Error::from_raw_os_error(libc::EIO)),
            || Ok(requested),
        )
        .expect_err("unrelated F_SETFL failures must not be swallowed");
        assert_eq!(other_error.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn injected_geometry_rejects_zero_and_overflow() {
        assert_eq!(checked_geometry(8, 512).unwrap(), (4096, 512));
        assert_eq!(
            checked_geometry(0, 512).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            checked_geometry(8, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            checked_geometry(u64::MAX, u32::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn regular_files_are_rejected_before_any_device_open() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let parent = File::open(&fixture.0)?;
        let file = super::super::create_file(&parent, c"regular", 0o600)?;
        drop(file);
        let expected = stat(&parent, c"regular")?;
        let error = open_disk_device(&parent, c"regular", &expected, false)
            .expect_err("regular files are not raw devices");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn official_darwin_header_matches_the_rust_ioctl_requests() -> io::Result<()> {
        let source = b"#include <stdint.h>\n#include <sys/disk.h>\n_Static_assert(DKIOCGETBLOCKSIZE == 0x40046418UL, \"block-size ioctl mismatch\");\n_Static_assert(DKIOCGETBLOCKCOUNT == 0x40086419UL, \"block-count ioctl mismatch\");\n_Static_assert(DKIOCSYNCHRONIZECACHE == 0x20006416UL, \"cache-sync ioctl mismatch\");\n_Static_assert(IOCPARM_LEN(DKIOCGETBLOCKSIZE) == sizeof(uint32_t), \"block-size ABI mismatch\");\n_Static_assert(IOCPARM_LEN(DKIOCGETBLOCKCOUNT) == sizeof(uint64_t), \"block-count ABI mismatch\");\n";
        let mut child = Command::new("clang")
            .args(["-std=c11", "-Werror", "-fsyntax-only", "-x", "c", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .expect("piped compiler stdin")
            .write_all(source)?;
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "Darwin sys/disk.h compile check failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn cache_sync_injection_checks_exact_request_and_propagates_failure() -> io::Result<()> {
        let file = File::open(std::env::current_exe()?)?;
        let mut calls = 0;
        synchronize_cache_with(&file, |fd, request| {
            assert_eq!(fd, file.as_raw_fd());
            assert_eq!(request, DKIOCSYNCHRONIZECACHE);
            calls += 1;
            Ok(())
        })?;
        assert_eq!(calls, 1);

        let error = synchronize_cache_with(&file, |_, request| {
            assert_eq!(request, DKIOCSYNCHRONIZECACHE);
            Err(io::Error::from_raw_os_error(libc::ENOTTY))
        })
        .expect_err("flush errors must not be discarded");
        assert_eq!(error.raw_os_error(), Some(libc::ENOTTY));
        Ok(())
    }

    #[test]
    fn cache_sync_rejects_regular_files_before_ioctl() -> io::Result<()> {
        let file = File::open(std::env::current_exe()?)?;
        let error = disk_device_synchronize_cache(&file)
            .expect_err("regular files must not reach the device ioctl");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }
}
