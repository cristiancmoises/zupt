// SPDX-License-Identifier: AGPL-3.0-or-later
//! Platform-specific operating system calls used by the format crate.
#![deny(unsafe_code)]

/// Format a ZUPT header's Unix timestamp using the process's local timezone.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn archive_local_time(nanoseconds: u64) -> Option<String> {
    let seconds = nanoseconds / 1_000_000_000;
    if seconds == 0 {
        return None;
    }
    let timestamp = libc::time_t::try_from(seconds).ok()?;
    let mut result = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: the inputs are valid, distinct addresses. Both functions fill
    // the caller's tm on success and the failure paths never read it.
    #[expect(
        unsafe_code,
        reason = "use the platform's reentrant local time conversion"
    )]
    let date = unsafe {
        #[cfg(unix)]
        if libc::localtime_r(&timestamp, result.as_mut_ptr()).is_null() {
            return None;
        }
        #[cfg(windows)]
        if libc::localtime_s(result.as_mut_ptr(), &timestamp) != 0 {
            return None;
        }
        result.assume_init()
    };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        date.tm_year + 1900,
        date.tm_mon + 1,
        date.tm_mday,
        date.tm_hour,
        date.tm_min,
        date.tm_sec,
    ))
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod posix;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    close_file, create_private_directory, create_private_file, delete_by_handle, file_identity,
    fill_random, is_raw_device_namespace, open_child_directory, open_child_file, open_credential,
    open_existing_directory, open_movable_child, open_raw_device, open_regular,
    open_regular_beneath, publish_regular_file, rename_child_new, replacement_state, scratch_file,
    scratch_file_in, visit_directory_entries, EntryReplacement, FileDestination, FileIdentity,
    PublishMode, RawDevice, RawDeviceIdentity, Replacement,
};

#[cfg(windows)]
#[path = "windows/ordinal.rs"]
pub mod ordinal;

#[cfg(windows)]
#[path = "windows/console.rs"]
pub mod console;
