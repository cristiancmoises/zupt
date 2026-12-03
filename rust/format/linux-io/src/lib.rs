// SPDX-License-Identifier: AGPL-3.0-or-later
//! Platform-specific operating system calls used by the format crate.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::fill_random;
