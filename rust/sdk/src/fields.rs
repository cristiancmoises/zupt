// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental full-SDK field ABI. Inputs must be live, disjoint C objects.
mod files;

use super::*;
use zeroize::Zeroizing;
use zupt_format::sdk_fields::{decrypt_password, encrypt_password, PasswordBlobError};

/// Error codes in this DSO follow the full SDK 2.1.5 ABI.
#[cfg(not(feature = "libvuptsdk-base"))]
pub(super) fn description(code: i32) -> &'static CStr {
    match code {
        0 => c"Success",
        -1 => c"Invalid argument",
        -2 => c"Out of memory",
        -3 => c"I/O error",
        -4 => c"Malformed header",
        -5 => c"Wrong password",
        -6 => c"Bad key",
        -7 => c"AEAD authentication failed",
        -8 => c"Key commitment mismatch",
        -9 => c"Unsupported format version",
        -10 => c"Buffer too small",
        -11 => c"Password required",
        -12 => c"Private key required",
        -13 => c"Not supported",
        -14 => c"Version mismatch",
        -15 => c"Output too large",
        -16 => c"Crypto primitive failed",
        -17 => c"X25519 low-order point",
        -18 => c"CSPRNG failure",
        -99 => c"Internal error (please report)",
        _ => c"Unknown error",
    }
}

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

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_derive_key(
    password: *const c_char,
    salt: *const u8,
    key_out: *mut u8,
) -> i32 {
    guard(|| {
        if password.is_null() || key_out.is_null() {
            return Err(invalid("null password or field key output"));
        }
        let salt = required(salt.cast::<[u8; 16]>())?;
        let key = zupt_format::sdk_fields::derive_key(CStr::from_ptr(password).to_bytes(), salt)
            .map_err(|_| Error::new(-16, "field key derivation failed"))?;
        ptr::copy_nonoverlapping(key.as_ptr(), key_out, key.len());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_random_salt(out: *mut u8) -> i32 {
    guard(|| {
        if out.is_null() {
            return Err(invalid("null field salt output"));
        }
        out.cast::<[u8; 16]>()
            .write(zupt_format::sdk_fields::random_salt()?);
        Ok(())
    })
}

type BlobResult = std::result::Result<Zeroizing<Vec<u8>>, PasswordBlobError>;

unsafe fn password_blob(
    password: *const c_char,
    data: *const u8,
    size: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    operation: fn(&[u8], &[u8]) -> BlobResult,
) -> i32 {
    guard(|| {
        if password.is_null() || out.is_null() || out_len.is_null() {
            return Err(invalid("null password blob argument"));
        }
        let data = bytes(data, size)?;
        let result = operation(CStr::from_ptr(password).to_bytes(), data)
            .map_err(|err| Error::new(err as i32, format!("SDK password blob: {err:?}")))?;
        memory::return_data(&result, out, out_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_encrypt_password(
    password: *const c_char,
    plaintext: *const u8,
    size: usize,
    blob_out: *mut *mut u8,
    blob_len: *mut usize,
) -> i32 {
    password_blob(
        password,
        plaintext,
        size,
        blob_out,
        blob_len,
        encrypt_password,
    )
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_decrypt_password(
    password: *const c_char,
    blob: *const u8,
    size: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    password_blob(
        password,
        blob,
        size,
        plaintext_out,
        plaintext_len,
        decrypt_password,
    )
}

fn recipient_error(err: zupt_format::sdk_fields::recipient::RecipientBlobError) -> Error {
    Error::new(err as i32, format!("SDK recipient blob: {err:?}"))
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_keygen(
    public_path: *const c_char,
    private_path: *const c_char,
) -> i32 {
    use zupt_format::pq::{keyfile::KeyDestination, Mode};
    guard(|| {
        let public_path = path(public_path)?;
        let private_path = path(private_path)?;
        let public = KeyDestination::new(public_path, Mode::Hybrid1024, true)?;
        let private = KeyDestination::new(private_path, Mode::Hybrid1024, false)?;
        if public.may_alias(&private)? {
            return Err(invalid("key destinations must be unambiguously distinct"));
        }
        let key = RecipientKey::generate(Mode::Hybrid1024)
            .map_err(|err| Error::new(-18, err.to_string()))?;
        public.save(&key)?;
        // Each install is create-new. A failure here can leave the public file.
        private.save(&key).map_err(|err| {
            Error::new(
                -3,
                format!("public key created; private key publication failed: {err}"),
            )
        })
    })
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
