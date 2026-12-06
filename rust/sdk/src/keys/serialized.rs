// SPDX-License-Identifier: AGPL-3.0-or-later
//! Raw historical public blobs are inert serialization handles, distinct from
//! the validated recipient keys accepted by cryptographic operations.
use super::*;
use zeroize::Zeroizing;
use zupt_format::pq::{legacy_public_fingerprint, LEGACY_SDK_PUBLIC_BYTES};

impl Key {
    fn serialized(&self) -> Result<&[u8; LEGACY_SDK_PUBLIC_BYTES]> {
        match self {
            Self::Serialized(raw) => Ok(raw),
            Self::Recipient(key, _) if key.mode() == Mode::Sdk => key
                .legacy_sdk_public_material()
                .ok_or_else(|| Error::new(-6, "historical public key required")),
            Self::Recipient(_, _) => Err(Error::new(
                -13,
                "native keys have no historical raw encoding",
            )),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_pubkey_from_bytes(
    data: *const u8,
    len: usize,
    out: *mut *mut Key,
) -> i32 {
    guard(|| {
        if data.is_null() || out.is_null() {
            return Err(invalid("null public key import argument"));
        }
        if len != LEGACY_SDK_PUBLIC_BYTES {
            return Err(Error::new(-6, "invalid historical public key length"));
        }
        let raw = data.cast::<[u8; LEGACY_SDK_PUBLIC_BYTES]>().read();
        let handle = memory::create_handle(Key::Serialized(Zeroizing::new(raw)))?;
        out.write(handle);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_pubkey_to_bytes(
    key: *const Key,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    guard(|| {
        if output.is_null() || written.is_null() {
            return Err(invalid("null public key export argument"));
        }
        let raw = required(key)?.serialized()?;
        if capacity < raw.len() {
            written.write(raw.len());
            return Err(Error::new(-10, "public key output buffer is too small"));
        }
        ptr::copy_nonoverlapping(raw.as_ptr(), output, raw.len());
        written.write(raw.len());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_pubkey_fingerprint(key: *const Key, output: *mut u8) -> i32 {
    guard(|| {
        if output.is_null() {
            return Err(invalid("null fingerprint output"));
        }
        let digest = legacy_public_fingerprint(required(key)?.serialized()?);
        ptr::copy_nonoverlapping(digest.as_ptr(), output, digest.len());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_constant_time_compare(
    a: *const c_void,
    b: *const c_void,
    n: usize,
) -> i32 {
    if n == 0 {
        return 0;
    }
    if a.is_null() || b.is_null() || n > isize::MAX as usize {
        return 1;
    }
    let a = slice::from_raw_parts(a.cast::<u8>(), n);
    let b = slice::from_raw_parts(b.cast::<u8>(), n);
    i32::from(!zupt_format::sdk_fields::constant_time_equal(a, b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn serialized_public_keys_stay_out_of_recipient_operations() {
        let raw = Key::Serialized(Zeroizing::new([0xff; LEGACY_SDK_PUBLIC_BYTES]));
        assert_eq!(raw.serialized().unwrap()[0], 0xff);
        assert!(matches!(raw.recipient(), Err(error) if error.code == -6));
        assert!(
            matches!(unsafe { Ops::new(ptr::null(), ptr::null(), ptr::null(), &raw) }, Err(error) if error.code == -6)
        );
    }
}
