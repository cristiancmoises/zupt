// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows system RNG and private scratch-file boundaries.

mod enumeration;
mod private_file;
mod publication;
mod raw_device;

pub use enumeration::{open_regular_beneath, visit_directory_entries};
pub use private_file::{scratch_file, scratch_file_in};
pub use publication::{
    close_file, create_private_directory, create_private_file, delete_by_handle, file_identity,
    open_child_directory, open_child_file, open_credential, open_existing_directory,
    open_movable_child, open_regular, publish_regular_file, rename_child_new, replacement_state,
    EntryReplacement, FileDestination, FileIdentity, PublishMode, Replacement,
};
pub use raw_device::{is_raw_device_namespace, open_raw_device, RawDevice, RawDeviceIdentity};

use std::{ffi::c_void, io};

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const ULONG_MAX: usize = u32::MAX as usize;

#[link(name = "bcrypt")]
#[expect(unsafe_code, reason = "the Windows API requires an FFI declaration")]
unsafe extern "system" {
    #[link_name = "BCryptGenRandom"]
    fn bcrypt_gen_random(
        algorithm: *mut c_void,
        buffer: *mut u8,
        buffer_len: u32,
        flags: u32,
    ) -> i32;
}

fn chunk_len(remaining: usize) -> u32 {
    remaining.min(ULONG_MAX) as u32
}

fn status_result(status: i32) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS 0x{:08X}",
            status as u32
        )))
    }
}

/// Fill `bytes` with cryptographically secure bytes from the Windows system RNG.
pub fn fill_random(mut bytes: &mut [u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let length = chunk_len(bytes.len());
        // SAFETY: the slice is writable and has at least `length` bytes. A null
        // algorithm handle with BCRYPT_USE_SYSTEM_PREFERRED_RNG is the documented
        // system-preferred RNG form of BCryptGenRandom.
        #[expect(unsafe_code, reason = "the RNG FFI call writes into this live slice")]
        let status = unsafe {
            bcrypt_gen_random(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                length,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        status_result(status)?;
        let consumed = length as usize;
        bytes = &mut bytes[consumed..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{chunk_len, fill_random, status_result, ULONG_MAX};

    #[test]
    fn random_requests_are_bounded_by_the_windows_ulong_abi() {
        assert_eq!(chunk_len(0), 0);
        assert_eq!(chunk_len(1), 1);
        assert_eq!(chunk_len(ULONG_MAX), u32::MAX);
        assert_eq!(chunk_len(ULONG_MAX.saturating_add(1)), u32::MAX);
    }

    #[test]
    fn fills_a_nonempty_buffer_from_the_system_rng() {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes).expect("BCryptGenRandom should fill the buffer");
    }

    #[test]
    fn propagates_rng_failure_status_and_accepts_success_statuses() {
        assert!(status_result(0).is_ok());
        assert!(status_result(1).is_ok());

        let error = status_result(-1073741823).expect_err("negative NTSTATUS must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            error.to_string(),
            "BCryptGenRandom failed with NTSTATUS 0xC0000001"
        );
    }
}
