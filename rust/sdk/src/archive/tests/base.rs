// SPDX-License-Identifier: AGPL-3.0-or-later
//! Genuine format 1.4 archives produced by libvuptsdk-base 2.0.4 using STORE.
//! The public fixture password is "fixture".
use super::*;

const PLAIN: &str = include_str!("../../../tests/fixtures/sdk-2.0.4-plain.zupt.hex");
const ENCRYPTED: &str = include_str!("../../../tests/fixtures/sdk-2.0.4-password.zupt.hex");

fn decode(hex: &str) -> Vec<u8> {
    let digits = hex.split_whitespace().collect::<String>();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

struct Password(*mut Secure);
impl Password {
    fn new(bytes: &[u8]) -> Self {
        let mut key = ptr::null_mut();
        assert_eq!(
            unsafe {
                crate::memory::zuptsdk_secure_buf_from_data(bytes.as_ptr(), bytes.len(), &mut key)
            },
            0
        );
        Self(key)
    }
}
impl Drop for Password {
    fn drop(&mut self) {
        unsafe { crate::memory::zuptsdk_secure_buf_destroy(self.0) }
    }
}

fn verify(ctx: &mut Ctx, archive: &[u8], password: *mut Secure) -> i32 {
    unsafe { zuptsdk_verify(ctx, archive.as_ptr(), archive.len(), password, ptr::null()) }
}

#[test]
fn both_profiles_refuse_historical_missing_trailers_by_default() {
    let mut ctx = Ctx::default();
    let pw = Password::new(b"fixture");
    assert_ne!(verify(&mut ctx, &decode(PLAIN), ptr::null_mut()), 0);
    assert_ne!(verify(&mut ctx, &decode(ENCRYPTED), pw.0), 0);
    assert_eq!(ctx.reader.max_decompressed, 16 << 30);
}

#[cfg(feature = "libvuptsdk-base")]
#[test]
fn missing_ait_requires_historical_flags_and_an_adjacent_index() {
    let mut ctx = Ctx::default();
    assert_eq!(
        unsafe { crate::api::zuptsdk_ctx_set_allow_legacy_no_ait(&mut ctx, 1) },
        0
    );
    let pw = Password::new(b"fixture");
    let mut cases = Vec::new();
    for (fixture, password, invalid_flags) in [
        (
            PLAIN,
            ptr::null_mut(),
            &[8u32, 32, 0x100, 0x200, 0x400, 0x800, 0x840, 0x1000][..],
        ),
        (ENCRYPTED, pw.0, &[0x301, 0x501, 0x901, 0x1101][..]),
    ] {
        for flags in invalid_flags {
            let mut bytes = decode(fixture);
            bytes[8..12].copy_from_slice(&flags.to_le_bytes());
            cases.push((bytes, password));
        }
    }
    let mut gap = decode(PLAIN);
    gap.insert(gap.len() - 32, 0xa5);
    cases.push((gap, ptr::null_mut()));
    for (bytes, password) in cases {
        assert_ne!(verify(&mut ctx, &bytes, password), 0);
        let mut data = ptr::dangling_mut::<u8>();
        let mut len = usize::MAX;
        assert_ne!(
            unsafe {
                zuptsdk_extract_buffer(
                    &mut ctx,
                    bytes.as_ptr(),
                    bytes.len(),
                    password,
                    ptr::null(),
                    &mut data,
                    &mut len,
                )
            },
            0
        );
        assert_eq!((data, len), (ptr::null_mut(), 0));
    }
}

#[cfg(feature = "libvuptsdk-base")]
#[test]
fn trusted_legacy_policy_preserves_payload_authentication_and_limits() {
    use crate::api::{
        zuptsdk_ctx_set_allow_legacy_no_ait as allow, zuptsdk_ctx_set_max_decompressed as limit,
    };
    let mut ctx = Ctx::default();
    let pw = Password::new(b"fixture");
    let wrong = Password::new(b"different");
    unsafe {
        assert_eq!(allow(ptr::null_mut(), 1), -1);
        assert_eq!(allow(&mut ctx, 2), -1);
        assert_eq!(allow(&mut ctx, 1), 0);
    }
    for (archive, key, expected) in [
        (
            decode(PLAIN),
            ptr::null_mut(),
            b"libvuptsdk 2.0.4 trusted legacy fixture\n".as_slice(),
        ),
        (
            decode(ENCRYPTED),
            pw.0,
            b"legacy SDK encrypted fixture\n".as_slice(),
        ),
    ] {
        assert_eq!(verify(&mut ctx, &archive, key), 0);
        let mut data = ptr::dangling_mut::<u8>();
        let mut len = usize::MAX;
        unsafe {
            assert_eq!(limit(&mut ctx, expected.len() as u64 - 1), 0);
            assert_eq!(
                zuptsdk_extract_buffer(
                    &mut ctx,
                    archive.as_ptr(),
                    archive.len(),
                    key,
                    ptr::null(),
                    &mut data,
                    &mut len
                ),
                -17
            );
            assert_eq!((data, len), (ptr::null_mut(), 0));
            assert_eq!(limit(&mut ctx, expected.len() as u64), 0);
            assert_eq!(
                zuptsdk_extract_buffer(
                    &mut ctx,
                    archive.as_ptr(),
                    archive.len(),
                    key,
                    ptr::null(),
                    &mut data,
                    &mut len
                ),
                0
            );
            assert_eq!(SdkBytes { ptr: data, len }.as_slice(), expected);
            assert_eq!(limit(&mut ctx, 0), 0);
        }
    }

    let mut encrypted = decode(ENCRYPTED);
    assert_ne!(verify(&mut ctx, &encrypted, wrong.0), 0);
    let at = encrypted[64..]
        .windows(3)
        .position(|tag| tag == [0xbb, 1, 0])
        .unwrap()
        + 64;
    encrypted[at + 20] ^= 1;
    assert_ne!(verify(&mut ctx, &encrypted, pw.0), 0);
    let mut source = ReadState {
        bytes: encrypted,
        position: 0,
        max_chunk: 17,
    };
    let mut output = WriteState::default();
    assert_ne!(
        unsafe {
            zuptsdk_decompress_stream(
                &mut ctx,
                Some(read_chunks),
                (&mut source as *mut ReadState).cast(),
                Some(collect_output),
                (&mut output as *mut WriteState).cast(),
                pw.0,
                ptr::null(),
            )
        },
        0
    );
    assert!(output.bytes.is_empty());

    let (public, private) = keypair();
    let plain = compress_buffer(b"current plaintext archive", None);
    assert_ne!(
        verify(
            &mut ctx,
            &plain.as_slice()[..plain.len - 32],
            ptr::null_mut()
        ),
        0
    );
    let modern = compress_buffer(b"current authenticated archive", Some(&public));
    let mut damaged = modern.as_slice().to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    for invalid in [
        &damaged[..],
        &modern.as_slice()[..modern.len - 32],
        &modern.as_slice()[..modern.len - 1],
    ] {
        assert_ne!(
            unsafe {
                zuptsdk_verify(
                    &mut ctx,
                    invalid.as_ptr(),
                    invalid.len(),
                    ptr::null_mut(),
                    &private,
                )
            },
            0
        );
    }
    assert_eq!(unsafe { allow(&mut ctx, 0) }, 0);
    assert_ne!(verify(&mut ctx, &decode(ENCRYPTED), pw.0), 0);
}
