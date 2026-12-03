// SPDX-License-Identifier: AGPL-3.0-or-later
//! Platform-specific operating system calls used by the format crate.
#![deny(unsafe_code)]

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
    fill_random, open_child_directory, open_child_file, open_existing_directory,
    open_movable_child, open_regular, publish_regular_file, rename_child_new, replacement_state,
    scratch_file, FileDestination, FileIdentity, PublishMode, Replacement,
};

#[cfg(windows)]
#[path = "windows/ordinal.rs"]
pub mod ordinal;
