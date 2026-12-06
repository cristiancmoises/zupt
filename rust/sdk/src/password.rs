// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full SDK detached password encryption (`zuptsdk_encrypt_password`).
//!
//! The 2.0.3 runtime's argument handling was measured directly: a null
//! context is accepted, a null parameter handle selects MODERATE, a null
//! plaintext is rejected even when empty, and the AEAD covers the caller's
//! associated data followed by the 108-byte header.
use super::*;
use crate::params::PasswordParams;
use zupt_format::sdk_fields::{open_password, seal_password, PasswordBlobError, PasswordCosts};

pub(crate) fn blob_error(err: PasswordBlobError) -> Error {
    Error::new(err as i32, format!("SDK password envelope: {err:?}"))
}

/// Null associated data is valid only when empty; 2.0.3 dereferenced it.
pub(crate) unsafe fn associated<'a>(aad: *const u8, len: usize) -> Result<&'a [u8]> {
    if aad.is_null() && len == 0 {
        Ok(&[])
    } else {
        bytes(aad, len)
    }
}

pub(crate) unsafe fn password<'a>(buf: *const Secure) -> Result<&'a [u8]> {
    buf.as_ref()
        .map(Secure::as_slice)
        .ok_or_else(|| invalid("null password buffer"))
}

/// Writes both outputs only after both allocations succeed.
unsafe fn return_pair(
    first: &[u8],
    first_out: *mut *mut u8,
    first_len: *mut usize,
    second: &[u8],
    second_out: *mut *mut u8,
    second_len: *mut usize,
) -> Result<()> {
    let (mut a, mut a_len) = (ptr::null_mut(), 0);
    memory::return_data(first, &mut a, &mut a_len)?;
    let (mut b, mut b_len) = (ptr::null_mut(), 0);
    if let Err(err) = memory::return_data(second, &mut b, &mut b_len) {
        memory::zuptsdk_secure_zero(a.cast(), a_len);
        memory::zuptsdk_free(a.cast());
        return Err(err);
    }
    first_out.write(a);
    first_len.write(a_len);
    second_out.write(b);
    second_len.write(b_len);
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_encrypt_password(
    _ctx: *mut Ctx,
    pw: *const Secure,
    params: *const PasswordParams,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    header_out: *mut *mut u8,
    header_len: *mut usize,
    ciphertext_out: *mut *mut u8,
    ciphertext_len: *mut usize,
) -> i32 {
    guard(|| {
        if header_out.is_null()
            || header_len.is_null()
            || ciphertext_out.is_null()
            || ciphertext_len.is_null()
        {
            return Err(invalid("null password envelope output"));
        }
        let password = password(pw)?;
        let plain = bytes(plaintext, plaintext_len)?;
        let aad = associated(aad, aad_len)?;
        let costs = params
            .as_ref()
            .map_or(PasswordCosts::MODERATE, |p| PasswordCosts {
                memory_kib: p.memory_kib,
                passes: p.iterations,
                lanes: p.lanes,
            });
        let (header, sealed) = seal_password(password, plain, aad, costs).map_err(blob_error)?;
        return_pair(
            &header,
            header_out,
            header_len,
            &sealed,
            ciphertext_out,
            ciphertext_len,
        )
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_decrypt_password(
    _ctx: *mut Ctx,
    pw: *const Secure,
    header: *const u8,
    header_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    guard(|| {
        if plaintext_out.is_null() || plaintext_len.is_null() {
            return Err(invalid("null password plaintext output"));
        }
        let password = password(pw)?;
        let header = bytes(header, header_len)?;
        let sealed = bytes(ciphertext, ciphertext_len)?;
        let aad = associated(aad, aad_len)?;
        let plain = open_password(password, header, sealed, aad).map_err(blob_error)?;
        memory::return_data(&plain, plaintext_out, plaintext_len)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe fn secure(data: &[u8]) -> *mut Secure {
        let mut out = ptr::null_mut();
        assert_eq!(
            memory::zuptsdk_secure_buf_from_data(data.as_ptr(), data.len(), &mut out),
            0
        );
        out
    }

    #[test]
    fn detached_round_trip_preserves_slots_and_rejects_null_aad() {
        unsafe {
            let pw = secure(b"probe-pw");
            let mut params = ptr::null_mut();
            assert_eq!(
                crate::params::zuptsdk_password_params_create(1, &mut params),
                0
            );
            assert_eq!(
                crate::params::zuptsdk_password_params_set_custom(params, 19456, 2, 1),
                0
            );
            let marker = ptr::dangling_mut::<u8>();
            let (mut h, mut hl, mut c, mut cl) = (marker, 77, marker, 88);
            let plain = b"hello";
            let call = |aad: *const u8,
                        aad_len,
                        h: &mut *mut u8,
                        hl: &mut usize,
                        c: &mut *mut u8,
                        cl: &mut usize| {
                zuptsdk_encrypt_password(
                    ptr::null_mut(),
                    pw,
                    params,
                    plain.as_ptr(),
                    plain.len(),
                    aad,
                    aad_len,
                    h,
                    hl,
                    c,
                    cl,
                )
            };
            assert_eq!(call(ptr::null(), 2, &mut h, &mut hl, &mut c, &mut cl), -1);
            assert_eq!((h, hl, c, cl), (marker, 77, marker, 88));
            assert_eq!(call(b"AD".as_ptr(), 2, &mut h, &mut hl, &mut c, &mut cl), 0);
            assert_eq!((hl, cl), (108, 21));
            let header = slice::from_raw_parts(h, hl).to_vec();
            let sealed = slice::from_raw_parts(c, cl).to_vec();
            memory::zuptsdk_free(h.cast());
            memory::zuptsdk_free(c.cast());

            let (mut p, mut pl) = (marker, 99);
            let open = |aad: &[u8], p: &mut *mut u8, pl: &mut usize| {
                zuptsdk_decrypt_password(
                    ptr::null_mut(),
                    pw,
                    header.as_ptr(),
                    header.len(),
                    sealed.as_ptr(),
                    sealed.len(),
                    if aad.is_empty() {
                        ptr::null()
                    } else {
                        aad.as_ptr()
                    },
                    aad.len(),
                    p,
                    pl,
                )
            };
            assert_eq!(open(b"", &mut p, &mut pl), -5);
            assert_eq!((p, pl), (marker, 99));
            assert_eq!(open(b"AD", &mut p, &mut pl), 0);
            assert_eq!(slice::from_raw_parts(p, pl), plain);
            memory::zuptsdk_free(p.cast());

            assert_eq!(
                zuptsdk_encrypt_password(
                    ptr::null_mut(),
                    pw,
                    ptr::null(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    &mut h,
                    &mut hl,
                    &mut c,
                    &mut cl
                ),
                -1
            );
            crate::params::zuptsdk_password_params_destroy(params);
            memory::zuptsdk_secure_buf_destroy(pw);
        }
    }
}
