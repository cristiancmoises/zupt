// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental full-SDK field ABI. Inputs must be live, disjoint C objects.
use super::*;
use zeroize::Zeroizing;

unsafe fn field(
    key: *const u8,
    input: *const c_char,
    out: *mut *mut c_char,
    operation: impl FnOnce(&[u8; 32], &[u8]) -> io::Result<Zeroizing<Vec<u8>>>,
) -> i32 {
    guard(|| {
        if input.is_null() || out.is_null() {
            return Err(invalid("null field input or output"));
        }
        let key = required(key.cast::<[u8; 32]>())?;
        let data = operation(key, CStr::from_ptr(input).to_bytes())?;
        memory::return_c_string(&data, out)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_encrypt_field(
    key: *const u8,
    plaintext: *const c_char,
    encoded_out: *mut *mut c_char,
) -> i32 {
    field(
        key,
        plaintext,
        encoded_out,
        zupt_format::sdk_fields::encrypt,
    )
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_decrypt_field(
    key: *const u8,
    encoded: *const c_char,
    plaintext_out: *mut *mut c_char,
) -> i32 {
    field(
        key,
        encoded,
        plaintext_out,
        zupt_format::sdk_fields::decrypt,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_entropy_leaves_the_output_slot_unchanged() {
        let key = [0u8; 32];
        let marker = ptr::dangling_mut::<c_char>();
        let mut output = marker;
        let code = unsafe {
            field(key.as_ptr(), c"test".as_ptr(), &mut output, |_, _| {
                Err(io::Error::other(io::Error::from(
                    io::ErrorKind::UnexpectedEof,
                )))
            })
        };
        assert_eq!(code, -3);
        assert_eq!(output, marker);
    }
}
