// SPDX-License-Identifier: AGPL-3.0-or-later
//! Historical full SDK chunked streams: read side only.
//!
//! Stream headers wrap their seed in an ML-KEM-768 envelope, which this
//! preview does not write, so no encryption state can be created. As in
//! 2.0.3, chunk encryption on any other state returns -1.
use super::*;
use zeroize::Zeroizing;
use zupt_format::pq::LegacySdkReadError;
use zupt_format::sdk_fields::stream::{LegacyStream, StreamError};

fn stream_error(error: StreamError) -> Error {
    Error::new(error as i32, format!("SDK stream chunk: {error:?}"))
}

fn open_error(error: LegacySdkReadError) -> Error {
    Error::new(error as i32, format!("SDK stream header: {error:?}"))
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_stream_pq_init_encrypt(
    _ctx: *mut Ctx,
    _public: *const Key,
    _aad: *const u8,
    _aad_len: usize,
    _header_out: *mut *mut u8,
    _header_len: *mut usize,
    _state_out: *mut *mut LegacyStream,
) -> i32 {
    guard(|| {
        Err(Error::new(
            -13,
            "new ML-KEM-768 stream headers are not written by this preview",
        ))
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_stream_pq_init_decrypt(
    _ctx: *mut Ctx,
    private: *const Key,
    header: *const u8,
    header_len: usize,
    aad: *const u8,
    aad_len: usize,
    state_out: *mut *mut LegacyStream,
) -> i32 {
    guard(|| {
        if state_out.is_null() {
            return Err(invalid("null stream state output"));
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
        let aad = crate::password::associated(aad, aad_len)?;
        let stream = LegacyStream::open(key, header, aad).map_err(open_error)?;
        state_out.write(memory::create_handle(stream)?);
        Ok(())
    })
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zuptsdk_stream_chunk_encrypt(
    _state: *mut LegacyStream,
    _tag: i32,
    _plaintext: *const u8,
    _plaintext_len: usize,
    _ad: *const u8,
    _ad_len: usize,
    _out: *mut u8,
    _out_capacity: usize,
    _out_len: *mut usize,
) -> i32 {
    guard(|| Err(invalid("stream state is not an encryption stream")))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zuptsdk_stream_chunk_decrypt(
    state: *mut LegacyStream,
    input: *const u8,
    input_len: usize,
    ad: *const u8,
    ad_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_len: *mut usize,
    tag_out: *mut i32,
) -> i32 {
    guard(|| {
        let state = state.as_mut().ok_or_else(|| invalid("null stream state"))?;
        if out_len.is_null() || tag_out.is_null() || (out.is_null() && out_capacity != 0) {
            return Err(invalid("null stream chunk output"));
        }
        let input = bytes(input, input_len)?;
        let ad = crate::password::associated(ad, ad_len)?;
        let (plain, tag) = state
            .decrypt_chunk(input, ad, out_capacity)
            .map_err(stream_error)?;
        if !plain.is_empty() {
            ptr::copy_nonoverlapping(plain.as_ptr(), out, plain.len());
        }
        out_len.write(plain.len());
        tag_out.write(tag.into());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_stream_rekey(state: *mut LegacyStream) -> i32 {
    guard(|| {
        state
            .as_mut()
            .ok_or_else(|| invalid("null stream state"))?
            .rekey();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_stream_state_destroy(state: *mut LegacyStream) {
    memory::destroy_wiped(state)
}

type ReadFn = Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64>;
type WriteFn = Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i64>;

/// Version 1 envelope over callbacks: `header || ciphertext || tag`.
const CALLBACK_HEADER: usize = 1312;
const CALLBACK_MAX: usize = zupt_format::sdk_fields::recipient::MAX_PLAIN + CALLBACK_HEADER + 16;

/// Reads to end of input in 4,096-byte requests, as 2.0.3 did, within the
/// same 64 MiB plaintext bound as the buffer and file readers.
unsafe fn read_all(
    read: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64,
    state: *mut c_void,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    let mut block = Zeroizing::new([0u8; 4096]);
    loop {
        let got = read(state, block.as_mut_ptr(), block.len());
        if got == 0 {
            return Ok(data);
        }
        let got = usize::try_from(got)
            .ok()
            .filter(|&n| n <= block.len())
            .ok_or_else(|| Error::new(-3, "read callback failed"))?;
        if data.len() + got > CALLBACK_MAX {
            return Err(Error::new(-15, "stream input is too large"));
        }
        data.try_reserve(got)
            .map_err(|_| Error::new(-2, "stream input allocation failed"))?;
        data.extend_from_slice(&block[..got]);
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_decrypt_stream_pq(
    _ctx: *mut Ctx,
    private: *const Key,
    read: ReadFn,
    read_state: *mut c_void,
    write: WriteFn,
    write_state: *mut c_void,
    aad: *const u8,
    aad_len: usize,
) -> i32 {
    guard(|| {
        let (Some(read), Some(write)) = (read, write) else {
            return Err(invalid("null stream callback"));
        };
        let key = match required(private)? {
            Key::Recipient(key, _) => key,
            Key::Serialized(_) => {
                return Err(Error::new(
                    -6,
                    "serialized public material is not a private key",
                ))
            }
        };
        let aad = crate::password::associated(aad, aad_len)?;
        let data = read_all(read, read_state)?;
        let (header, sealed) = data
            .split_at_checked(CALLBACK_HEADER)
            .ok_or_else(|| Error::new(-4, "stream is shorter than its header"))?;
        let plain = zupt_format::pq::LegacySdkBlob::detached(header, sealed)
            .and_then(|blob| blob.decrypt_v1_with_aad(key, aad))
            .map_err(open_error)?;
        // 2.0.3 made exactly one write, including an empty one.
        let written = write(write_state, plain.as_ptr(), plain.len());
        if usize::try_from(written).ok() != Some(plain.len()) {
            return Err(Error::new(-3, "write callback failed"));
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_encrypt_stream_pq(
    _ctx: *mut Ctx,
    _public: *const Key,
    _read: ReadFn,
    _read_state: *mut c_void,
    _write: WriteFn,
    _write_state: *mut c_void,
    _aad: *const u8,
    _aad_len: usize,
) -> i32 {
    guard(|| {
        Err(Error::new(
            -13,
            "new ML-KEM-768 recipient envelopes are not written by this preview",
        ))
    })
}

/// 2.0.3 forwarded this call to its version 2 writer.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zuptsdk_encrypt_pq_fs(
    _ctx: *mut Ctx,
    _public: *const Key,
    _aead: i32,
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
