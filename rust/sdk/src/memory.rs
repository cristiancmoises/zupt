// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::{mem, ptr::NonNull, sync::Mutex};
use zeroize::Zeroize;

#[cfg(windows)]
mod windows;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Allocator {
    malloc_fn: Option<unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void>,
    free_fn: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    realloc_fn: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void>,
    userdata: *mut c_void,
}
// The install-before-use ABI makes the hooks process-wide; their target must
// support calls on the distinct contexts that the SDK permits simultaneously.
unsafe impl Send for Allocator {}
static ALLOCATOR: Mutex<Option<Allocator>> = Mutex::new(None);
fn hooks() -> Option<Allocator> {
    *ALLOCATOR.lock().unwrap_or_else(|e| e.into_inner())
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_set_allocator(allocator: *const Allocator) -> i32 {
    guard(|| {
        let new = allocator.as_ref().copied();
        if new
            .is_some_and(|a| a.malloc_fn.is_none() || a.free_fn.is_none() || a.realloc_fn.is_none())
        {
            return Err(invalid("all allocator hooks required"));
        }
        *ALLOCATOR.lock().unwrap_or_else(|e| e.into_inner()) = new;
        Ok(())
    })
}
unsafe fn alloc(size: usize) -> Result<NonNull<u8>> {
    let ptr = match hooks() {
        Some(Allocator {
            malloc_fn: Some(f),
            userdata,
            ..
        }) => f(userdata, size.max(1)),
        _ => libc::malloc(size.max(1)),
    };
    NonNull::new(ptr.cast()).ok_or_else(|| Error::new(-2, "SDK allocation failed"))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_free(p: *mut c_void) {
    if !p.is_null() {
        match hooks() {
            Some(Allocator {
                free_fn: Some(f),
                userdata,
                ..
            }) => f(userdata, p),
            _ => libc::free(p),
        }
    }
}
pub(super) unsafe fn create_handle<T>(value: T) -> Result<*mut T> {
    let place = alloc(mem::size_of::<T>())?.cast::<T>();
    place.as_ptr().write(value);
    Ok(place.as_ptr())
}
pub(super) unsafe fn out_handle<T>(
    out: *mut *mut T,
    value: impl FnOnce() -> Result<T>,
) -> Result<()> {
    if out.is_null() {
        return Err(invalid("null output pointer"));
    }
    // Output storage from C need not contain an initialized pointer.
    out.write(ptr::null_mut());
    out.write(create_handle(value()?)?);
    Ok(())
}
pub(super) unsafe fn destroy<T>(p: *mut T) {
    if !p.is_null() {
        ptr::drop_in_place(p);
        zuptsdk_free(p.cast())
    }
}
#[cfg(feature = "full-sdk-fields")]
pub(super) unsafe fn destroy_wiped<T>(p: *mut T) {
    if !p.is_null() {
        ptr::drop_in_place(p);
        zuptsdk_secure_zero(p.cast(), mem::size_of::<T>());
        zuptsdk_free(p.cast());
    }
}
pub(super) unsafe fn return_data(data: &[u8], out: *mut *mut u8, len: *mut usize) -> Result<()> {
    if out.is_null() || len.is_null() {
        return Err(invalid("null output pointer or length"));
    }
    let p = alloc(data.len())?;
    ptr::copy_nonoverlapping(data.as_ptr(), p.as_ptr(), data.len());
    out.write(p.as_ptr());
    len.write(data.len());
    Ok(())
}

#[cfg(feature = "full-sdk-fields")]
pub(super) unsafe fn return_c_string(data: &[u8], out: *mut *mut c_char) -> Result<()> {
    let len = data
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::new(-2, "field length overflow"))?;
    let storage = alloc(len)?.as_ptr();
    ptr::copy_nonoverlapping(data.as_ptr(), storage, data.len());
    storage.add(data.len()).write(0);
    out.write(storage.cast());
    Ok(())
}

fn vm_page_size() -> Result<usize> {
    #[cfg(unix)]
    {
        // SAFETY: sysconf reads the process-wide page-size setting and has no
        // pointer arguments or other memory-safety preconditions.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(page_size)
            .ok()
            .filter(|page| page.is_power_of_two())
            .ok_or_else(|| Error::new(-14, "could not determine VM page size"))
    }
    #[cfg(windows)]
    {
        windows::page_size()
            .map_err(|error| Error::new(-14, format!("could not determine VM page size: {error}")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(Error::new(
            -14,
            "secure memory is unsupported on this platform",
        ))
    }
}

fn lock_pages(data: NonNull<u8>, len: usize) -> io::Result<()> {
    #[cfg(unix)]
    {
        if unsafe { libc::mlock(data.as_ptr().cast(), len) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(windows)]
    {
        windows::lock(data, len)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (data, len);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secure memory locking is unsupported on this platform",
        ))
    }
}

fn unlock_pages(data: NonNull<u8>, len: usize) {
    #[cfg(unix)]
    unsafe {
        libc::munlock(data.as_ptr().cast(), len);
    }
    #[cfg(windows)]
    {
        let _ = windows::unlock(data, len);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (data, len);
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_secure_zero(buf: *mut c_void, len: usize) {
    if !buf.is_null() && len <= isize::MAX as usize {
        slice::from_raw_parts_mut(buf.cast::<mem::MaybeUninit<u8>>(), len).zeroize();
    }
}
pub(super) struct Secure {
    allocation: NonNull<u8>,
    allocation_len: usize,
    data: NonNull<u8>,
    len: usize,
}
impl Secure {
    unsafe fn new(len: usize) -> Result<Self> {
        if !(1..=65536).contains(&len) {
            return Err(invalid("secure buffer must be 1..65536 bytes"));
        }
        let page = vm_page_size()?;
        // Reserve complete, unshared pages: munlock on one SDK buffer must
        // never unlock another allocation that malloc placed on the same page.
        let span = len
            .checked_add(page - 1)
            .map(|rounded| rounded / page * page)
            .ok_or_else(|| Error::new(-14, "secure buffer page span overflow"))?;
        let allocation_len = span
            .checked_add(page - 1)
            .ok_or_else(|| Error::new(-14, "secure buffer allocation size overflow"))?;
        let raw = alloc(allocation_len)?;
        let offset = raw.as_ptr().align_offset(page);
        if offset == usize::MAX {
            zuptsdk_free(raw.as_ptr().cast());
            return Err(Error::new(-14, "could not align secure memory to a page"));
        }
        let data = NonNull::new_unchecked(raw.as_ptr().add(offset));
        data.as_ptr().write_bytes(0, len);
        if let Err(error) = lock_pages(data, len) {
            zuptsdk_secure_zero(raw.as_ptr().cast(), allocation_len);
            zuptsdk_free(raw.as_ptr().cast());
            return Err(Error::new(
                -2,
                format!("could not lock secure memory: {error}"),
            ));
        }
        Ok(Self {
            allocation: raw,
            allocation_len,
            data,
            len,
        })
    }
    pub(super) fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.data.as_ptr(), self.len) }
    }
}
impl Drop for Secure {
    fn drop(&mut self) {
        unsafe {
            // Wipe the payload and alignment slack in one pass while the
            // pages containing the caller's secret are still locked.
            zuptsdk_secure_zero(self.allocation.as_ptr().cast(), self.allocation_len);
            unlock_pages(self.data, self.len);
            zuptsdk_free(self.allocation.as_ptr().cast());
        }
    }
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_secure_buf_create(len: usize, out: *mut *mut Secure) -> i32 {
    guard(|| secure_out(out, || Secure::new(len)))
}
/// The full SDK leaves the caller's slot unchanged on failure, as the
/// historical C runtime did; other profiles clear it first.
unsafe fn secure_out(out: *mut *mut Secure, value: impl FnOnce() -> Result<Secure>) -> Result<()> {
    if cfg!(all(
        feature = "full-sdk-fields",
        not(feature = "libvuptsdk-base")
    )) {
        if out.is_null() {
            return Err(invalid("null output pointer"));
        }
        let handle = create_handle(value()?)?;
        out.write(handle);
        Ok(())
    } else {
        out_handle(out, value)
    }
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_secure_buf_from_data(
    data: *const u8,
    len: usize,
    out: *mut *mut Secure,
) -> i32 {
    guard(|| {
        secure_out(out, || {
            if data.is_null() {
                return Err(invalid("invalid pointer or length"));
            }
            // Check the size and lock the destination before accessing the
            // caller's memory. No Rust slice is needed for this copy.
            let value = Secure::new(len)?;
            ptr::copy_nonoverlapping(data, value.data.as_ptr(), len);
            Ok(value)
        })
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_secure_buf_get(
    buf: *mut Secure,
    out: *mut *mut u8,
    len: *mut usize,
) -> i32 {
    guard(|| {
        if out.is_null() || len.is_null() {
            return Err(invalid("null output pointer or length"));
        }
        #[cfg(feature = "libvuptsdk-base")]
        {
            out.write(ptr::null_mut());
            len.write(0);
        }
        let buf = required(buf)?;
        out.write(buf.data.as_ptr());
        len.write(buf.len);
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_secure_buf_destroy(buf: *mut Secure) {
    #[cfg(feature = "full-sdk-fields")]
    destroy_wiped(buf);
    #[cfg(not(feature = "full-sdk-fields"))]
    destroy(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_zero_is_null_safe_and_respects_canaries() {
        let mut bytes = [0xa5u8; 16];
        unsafe {
            zuptsdk_secure_zero(ptr::null_mut(), 0);
            zuptsdk_secure_zero(bytes.as_mut_ptr().add(4).cast(), 8);
        }
        assert_eq!(&bytes[..4], &[0xa5; 4]);
        assert_eq!(&bytes[4..12], &[0; 8]);
        assert_eq!(&bytes[12..], &[0xa5; 4]);
    }

    #[test]
    #[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
    fn full_sdk_secure_buffers_preserve_failed_outputs_and_round_trip() {
        let marker = ptr::dangling_mut::<Secure>();
        let mut output = marker;
        assert_eq!(unsafe { zuptsdk_secure_buf_create(0, &mut output) }, -1);
        assert_eq!(unsafe { zuptsdk_secure_buf_create(65537, &mut output) }, -1);
        assert_eq!(
            unsafe { zuptsdk_secure_buf_from_data(ptr::null(), 1, &mut output) },
            -1
        );
        let source = *b"secret";
        assert_eq!(
            unsafe { zuptsdk_secure_buf_from_data(source.as_ptr(), 0, &mut output) },
            -1
        );
        assert_eq!(output, marker);
        assert_eq!(unsafe { zuptsdk_secure_buf_create(1, ptr::null_mut()) }, -1);

        assert_eq!(
            unsafe { zuptsdk_secure_buf_from_data(source.as_ptr(), source.len(), &mut output) },
            0
        );
        assert!(!output.is_null() && output != marker);
        let mut data = ptr::null_mut();
        let mut len = 0;
        assert_eq!(
            unsafe { zuptsdk_secure_buf_get(output, &mut data, &mut len) },
            0
        );
        assert_eq!(unsafe { slice::from_raw_parts(data, len) }, &source);
        let (unchanged_data, unchanged_len) = (data, len);
        assert_eq!(
            unsafe { zuptsdk_secure_buf_get(ptr::null_mut(), &mut data, &mut len) },
            -1
        );
        assert_eq!((data, len), (unchanged_data, unchanged_len));
        unsafe { zuptsdk_secure_buf_destroy(output) };
        unsafe { zuptsdk_secure_buf_destroy(ptr::null_mut()) };

        assert_eq!(unsafe { zuptsdk_secure_buf_create(65536, &mut output) }, 0);
        assert_eq!(
            unsafe { zuptsdk_secure_buf_get(output, &mut data, &mut len) },
            0
        );
        assert_eq!(len, 65536);
        assert!(unsafe { slice::from_raw_parts(data, len) }
            .iter()
            .all(|&b| b == 0));
        unsafe { zuptsdk_secure_buf_destroy(output) };
    }

    #[test]
    #[cfg(any(not(feature = "full-sdk-fields"), feature = "libvuptsdk-base"))]
    fn invalid_secure_buffer_requests_clear_outputs() {
        let mut output = ptr::dangling_mut::<Secure>();
        assert_eq!(unsafe { zuptsdk_secure_buf_create(0, &mut output) }, -1);
        assert!(output.is_null());

        output = ptr::dangling_mut::<Secure>();
        assert_eq!(
            unsafe { zuptsdk_secure_buf_from_data(ptr::null(), 1, &mut output) },
            -1
        );
        assert!(output.is_null());
        assert_eq!(unsafe { zuptsdk_secure_buf_create(1, ptr::null_mut()) }, -1);
    }

    #[test]
    fn secure_copy_checks_size_before_reading_input() {
        let marker = ptr::dangling_mut::<Secure>();
        for len in [0, 65_537, isize::MAX as usize, usize::MAX] {
            let mut output = marker;
            // Rejected lengths must require no readable input bytes.
            let rc = unsafe { zuptsdk_secure_buf_from_data(ptr::dangling(), len, &mut output) };
            assert_eq!(rc, -1);
            if cfg!(feature = "libvuptsdk-base") || !cfg!(feature = "full-sdk-fields") {
                assert!(output.is_null());
            } else {
                assert_eq!(output, marker);
            }
        }
    }

    #[test]
    fn secure_copy_owns_independent_storage() {
        let mut source = *b"test input";
        let mut output = ptr::null_mut();
        assert_eq!(
            unsafe { zuptsdk_secure_buf_from_data(source.as_ptr(), source.len(), &mut output) },
            0
        );
        source.fill(0);
        let mut data = ptr::null_mut();
        let mut len = 0;
        assert_eq!(
            unsafe { zuptsdk_secure_buf_get(output, &mut data, &mut len) },
            0
        );
        assert_eq!(len, source.len());
        assert!(!data.is_null());
        assert_eq!(unsafe { slice::from_raw_parts(data, len) }, b"test input");
        unsafe { zuptsdk_secure_buf_destroy(output) };
    }
}
