// SPDX-License-Identifier: AGPL-3.0-or-later
//! Historical full SDK v2 recipient envelopes with detached headers.
//!
//! The preview reads the 2.0.3 format (ML-KEM-768 + X25519, XChaCha20-Poly1305
//! suite) including caller associated data and the forward-secrecy flag. It
//! does not write new ML-KEM-768 envelopes.
use super::*;
use zupt_format::pq::{LegacySdkBlob, LegacySdkReadError};

fn read_error(error: LegacySdkReadError) -> Error {
    Error::new(
        error as i32,
        format!("SDK v2 recipient envelope: {error:?}"),
    )
}

/// Null associated data is valid only when empty.
unsafe fn associated<'a>(aad: *const u8, len: usize) -> Result<&'a [u8]> {
    if aad.is_null() && len == 0 {
        Ok(&[])
    } else {
        bytes(aad, len)
    }
}

/// New recipient data is written only for native ML-KEM-1024 keys, through
/// the easy API; this historical writer is intentionally unavailable.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_encrypt_pq_v2(
    _ctx: *mut Ctx,
    _public: *const Key,
    _aead: i32,
    _forward_secrecy: i32,
    _plaintext: *const u8,
    _plaintext_len: usize,
    _aad: *const u8,
    _aad_len: usize,
    _header_out: *mut *mut u8,
    _header_len: *mut usize,
    _ciphertext_out: *mut *mut u8,
    _ciphertext_len: *mut usize,
) -> i32 {
    guard(|| {
        Err(Error::new(
            -13,
            "new ML-KEM-768 recipient envelopes are not written by this preview",
        ))
    })
}

/// Shared by both readers; `v1_only` mirrors `zuptsdk_decrypt_pq`.
#[allow(clippy::too_many_arguments)]
unsafe fn decrypt(
    private: *const Key,
    header: *const u8,
    header_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    v1_only: bool,
) -> i32 {
    guard(|| {
        if plaintext_out.is_null() || plaintext_len.is_null() {
            return Err(invalid("null recipient plaintext output"));
        }
        let key = match required(private)? {
            Key::Recipient(key, _) => key,
            Key::Serialized(_) => {
                return Err(Error::new(
                    -6,
                    "serialized public material is not a private key",
                ))
            }
        };
        let header = bytes(header, header_len)?;
        let sealed = bytes(ciphertext, ciphertext_len)?;
        let aad = associated(aad, aad_len)?;
        let plain = LegacySdkBlob::detached(header, sealed)
            .and_then(|blob| {
                if v1_only {
                    blob.decrypt_v1_with_aad(key, aad)
                } else {
                    blob.decrypt_with_aad(key, aad)
                }
            })
            .map_err(read_error)?;
        memory::return_data(&plain, plaintext_out, plaintext_len)
    })
}

/// Reads version 1 and 2 envelopes, as 2.0.3 did.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_decrypt_pq_v2(
    _ctx: *mut Ctx,
    private: *const Key,
    header: *const u8,
    header_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    decrypt(
        private,
        header,
        header_len,
        ciphertext,
        ciphertext_len,
        aad,
        aad_len,
        plaintext_out,
        plaintext_len,
        false,
    )
}

/// Reads version 1 envelopes only; in version 1 associated data is bound by
/// the AEAD alone.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_decrypt_pq(
    _ctx: *mut Ctx,
    private: *const Key,
    header: *const u8,
    header_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    decrypt(
        private,
        header,
        header_len,
        ciphertext,
        ciphertext_len,
        aad,
        aad_len,
        plaintext_out,
        plaintext_len,
        true,
    )
}

/// The context comes first, as in the 2.0.3 machine code and C++ binding.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_encrypt_pq(
    _ctx: *mut Ctx,
    _public: *const Key,
    _plaintext: *const u8,
    _plaintext_len: usize,
    _aad: *const u8,
    _aad_len: usize,
    _header_out: *mut *mut u8,
    _header_len: *mut usize,
    _ciphertext_out: *mut *mut u8,
    _ciphertext_len: *mut usize,
) -> i32 {
    guard(|| {
        Err(Error::new(
            -13,
            "new ML-KEM-768 recipient envelopes are not written by this preview",
        ))
    })
}
