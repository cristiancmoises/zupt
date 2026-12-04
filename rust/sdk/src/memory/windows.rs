// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows VM page sizing and page-lock calls for secure SDK buffers.

use std::{ffi::c_void, io, mem::MaybeUninit, ptr::NonNull};

#[repr(C)]
struct SystemInfo {
    // The SDK only needs dwPageSize; this u32 has the size and alignment of
    // SYSTEM_INFO's first union (dwOemId / processor-architecture pair).
    _oem_id_or_architecture: u32,
    page_size: u32,
    _minimum_application_address: *mut c_void,
    _maximum_application_address: *mut c_void,
    _active_processor_mask: usize,
    _number_of_processors: u32,
    _processor_type: u32,
    _allocation_granularity: u32,
    _processor_level: u16,
    _processor_revision: u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetNativeSystemInfo"]
    fn get_native_system_info(info: *mut SystemInfo);
    #[link_name = "VirtualLock"]
    fn virtual_lock(address: *mut c_void, size: usize) -> i32;
    #[link_name = "VirtualUnlock"]
    fn virtual_unlock(address: *mut c_void, size: usize) -> i32;
}

pub(super) fn page_size() -> io::Result<usize> {
    let mut info = MaybeUninit::<SystemInfo>::zeroed();
    // SAFETY: GetNativeSystemInfo writes a complete SYSTEM_INFO record to the output.
    unsafe { get_native_system_info(info.as_mut_ptr()) };
    // SAFETY: the system call above initialized every field in SYSTEM_INFO.
    let page_size = unsafe { info.assume_init() }.page_size as usize;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows reported an invalid VM page size",
        ));
    }
    Ok(page_size)
}

pub(super) fn lock(address: NonNull<u8>, size: usize) -> io::Result<()> {
    // SAFETY: callers pass a committed, page-aligned range in their allocation.
    if unsafe { virtual_lock(address.as_ptr().cast(), size) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn unlock(address: NonNull<u8>, size: usize) -> io::Result<()> {
    // SAFETY: callers pass the same range that was successfully locked.
    if unsafe { virtual_unlock(address.as_ptr().cast(), size) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_sdk_buffer_is_page_aligned_and_virtual_locked() {
        let page = page_size().expect("Windows must report its VM page size");
        // Secure::new returns only after VirtualLock succeeds.
        let buffer = unsafe { super::super::Secure::new(37) }
            .expect("VirtualLock should succeed for one secure-buffer page");
        assert_eq!(buffer.data.as_ptr() as usize % page, 0);
        assert_eq!(buffer.len, 37);
        assert!(buffer.as_slice().iter().all(|byte| *byte == 0));
        drop(buffer); // Drop wipes the bytes before VirtualUnlock and free.
    }
}
