// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full SDK Argon2id parameter handles and build description.
//!
//! Semantics were recovered from the 2.0.3 runtime's machine code and DWARF
//! types, because its C source is not public.
use super::*;

/// Mirrors the historical `struct zuptsdk_password_params`.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct PasswordParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

/// OWASP minimum enforced by the historical `set_custom`.
const MIN_MEMORY_KIB: u32 = 19_456;

fn preset(id: i32) -> Option<PasswordParams> {
    let (memory_kib, iterations) = match id {
        1 => (64 << 10, 2),  // ZUPTSDK_ARGON2ID_INTERACTIVE
        2 => (256 << 10, 3), // ZUPTSDK_ARGON2ID_MODERATE
        3 => (1 << 20, 4),   // ZUPTSDK_ARGON2ID_SENSITIVE
        _ => return None,
    };
    Some(PasswordParams {
        memory_kib,
        iterations,
        lanes: 4,
    })
}

/// Unlike 2.0.3, an unknown preset is rejected before any allocation; the
/// result code and the unchanged output slot are the same.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_password_params_create(
    id: i32,
    out: *mut *mut PasswordParams,
) -> i32 {
    guard(|| {
        if out.is_null() {
            return Err(invalid("null password parameter output pointer"));
        }
        let params = preset(id).ok_or_else(|| Error::new(-1, format!("preset {id}")))?;
        out.write(memory::create_handle(params)?);
        Ok(())
    })
}

/// Stores the values without an upper bound, as 2.0.3 did. Readers apply
/// their own cost limits when parameters reach an operation.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_password_params_set_custom(
    params: *mut PasswordParams,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
) -> i32 {
    guard(|| {
        let params = params
            .as_mut()
            .ok_or_else(|| invalid("null password parameters"))?;
        if memory_kib < MIN_MEMORY_KIB {
            return Err(Error::new(
                -1,
                format!("memory {memory_kib} below OWASP min {MIN_MEMORY_KIB}"),
            ));
        }
        if iterations < 2 {
            return Err(invalid("iter < 2"));
        }
        if lanes < 1 {
            return Err(invalid("lanes < 1"));
        }
        *params = PasswordParams {
            memory_kib,
            iterations,
            lanes,
        };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_password_params_destroy(params: *mut PasswordParams) {
    memory::destroy_wiped(params)
}

/// Same layout as the historical description, stating this implementation.
#[no_mangle]
pub extern "C" fn zuptsdk_build_info() -> *const c_char {
    c"libvuptsdk 0.0.0-rust-preview
  AEAD: XChaCha20-Poly1305 (RFC 8439 + xchacha-03)
  KEM:  ML-KEM-1024 (FIPS 203) + X25519 (RFC 7748); ML-KEM-768 keys read
  KDF:  Argon2id (RFC 9106) for passwords
  HKDF: HKDF-SHA3-256 (RFC 5869)
  Hash: SHA3-256 (FIPS 202)
  Argon2 backend: RustCrypto argon2 0.6.0
  Implementation: Rust
"
    .as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_custom_values_and_failures_match_2_0_3() {
        let marker = ptr::dangling_mut::<PasswordParams>();
        let mut out = marker;
        for bad in [0, 4, -1] {
            assert_eq!(unsafe { zuptsdk_password_params_create(bad, &mut out) }, -1);
            assert_eq!(out, marker);
        }
        assert_eq!(
            unsafe { zuptsdk_password_params_create(1, ptr::null_mut()) },
            -1
        );
        for (id, expected) in [
            (1, (65_536, 2, 4)),
            (2, (262_144, 3, 4)),
            (3, (1_048_576, 4, 4)),
        ] {
            assert_eq!(unsafe { zuptsdk_password_params_create(id, &mut out) }, 0);
            let p = unsafe { &*out };
            assert_eq!((p.memory_kib, p.iterations, p.lanes), expected);
            unsafe { zuptsdk_password_params_destroy(out) };
        }
        assert_eq!(unsafe { zuptsdk_password_params_create(2, &mut out) }, 0);
        let set = |m, t, l| unsafe { zuptsdk_password_params_set_custom(out, m, t, l) };
        for (m, t, l) in [(19_455, 2, 1), (19_456, 1, 1), (19_456, 2, 0)] {
            assert_eq!(set(m, t, l), -1);
            assert_eq!(unsafe { &*out }.memory_kib, 262_144);
        }
        assert_eq!(set(19_456, 2, 1), 0);
        assert_eq!(set(u32::MAX, u32::MAX, u32::MAX), 0);
        assert_eq!(
            unsafe { &*out },
            &PasswordParams {
                memory_kib: u32::MAX,
                iterations: u32::MAX,
                lanes: u32::MAX
            }
        );
        unsafe { zuptsdk_password_params_destroy(out) };
        unsafe { zuptsdk_password_params_destroy(ptr::null_mut()) };
        assert_eq!(
            unsafe { zuptsdk_password_params_set_custom(ptr::null_mut(), 19_456, 2, 1) },
            -1
        );
        let info = unsafe { CStr::from_ptr(zuptsdk_build_info()) }.to_bytes();
        assert!(info.starts_with(b"libvuptsdk 0.0.0-rust-preview\n"));
        assert!(!info.windows(8).any(|w| w == b"2.1.5\n  "));
    }
}
