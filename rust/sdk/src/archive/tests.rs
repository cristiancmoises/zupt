// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exercise the archive C ABI exports through their Rust entry points.
use super::*;
use std::{ffi::c_void, io::Cursor, ptr, slice};
use zupt_format::pq::{Mode, RecipientKey};

mod base;

struct SdkBytes {
    ptr: *mut u8,
    len: usize,
}

impl SdkBytes {
    fn as_slice(&self) -> &[u8] {
        assert!(!self.ptr.is_null());
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for SdkBytes {
    fn drop(&mut self) {
        unsafe { crate::memory::zuptsdk_free(self.ptr.cast()) }
    }
}

fn options() -> Options {
    Options {
        codec: 5, // store keeps the fixture deterministic and inexpensive
        block: 65536,
        ..Options::default()
    }
}

fn keypair() -> (Key, Key) {
    let private = RecipientKey::generate(Mode::Hybrid1024).expect("generate hybrid key");
    let public = RecipientKey::read(
        private
            .public_bytes()
            .expect("derive public bytes")
            .as_slice(),
        Mode::Hybrid1024,
        false,
    )
    .expect("read derived public key");
    (Key::Recipient(public, None), Key::Recipient(private, None))
}

fn compress_buffer(data: &[u8], recipient: Option<&Key>) -> SdkBytes {
    let opts = options();
    let mut output = ptr::null_mut();
    let mut length = 0usize;
    let key = recipient.map_or(ptr::null(), |key| key as *const Key);
    let rc = unsafe {
        zuptsdk_compress_buffer(
            ptr::null_mut(),
            &opts,
            c"member.bin".as_ptr(),
            data.as_ptr(),
            data.len(),
            ptr::null_mut(),
            key,
            &mut output,
            &mut length,
        )
    };
    assert_eq!(rc, 0, "compress_buffer failed");
    SdkBytes {
        ptr: output,
        len: length,
    }
}

fn extract_buffer(archive: &[u8], recipient: Option<&Key>) -> SdkBytes {
    let mut output = ptr::null_mut();
    let mut length = 0usize;
    let key = recipient.map_or(ptr::null(), |key| key as *const Key);
    let rc = unsafe {
        zuptsdk_extract_buffer(
            ptr::null_mut(),
            archive.as_ptr(),
            archive.len(),
            ptr::null_mut(),
            key,
            &mut output,
            &mut length,
        )
    };
    assert_eq!(rc, 0, "extract_buffer failed");
    SdkBytes {
        ptr: output,
        len: length,
    }
}

#[test]
fn buffer_exports_roundtrip_plaintext_and_recipient_encrypted_archives() {
    let contents = b"SDK archive buffer round trip";
    let plain = compress_buffer(contents, None);
    assert_eq!(extract_buffer(plain.as_slice(), None).as_slice(), contents);

    let (public, private) = keypair();
    let encrypted = compress_buffer(contents, Some(&public));
    assert_eq!(
        extract_buffer(encrypted.as_slice(), Some(&private)).as_slice(),
        contents
    );
}

#[test]
fn failed_buffer_calls_preserve_the_selected_abi_output_convention() {
    let archive = compress_buffer(b"truncated archive fixture", None);
    let truncated = &archive.as_slice()[..archive.len - 1];
    let opts = options();
    let mut output = ptr::dangling_mut::<u8>();
    let mut length = usize::MAX;
    let rc = unsafe {
        zuptsdk_extract_buffer(
            ptr::null_mut(),
            truncated.as_ptr(),
            truncated.len(),
            ptr::null_mut(),
            ptr::null(),
            &mut output,
            &mut length,
        )
    };
    assert_ne!(rc, 0);
    let expected = if cfg!(feature = "libvuptsdk-base") {
        (ptr::null_mut(), 0)
    } else {
        (ptr::dangling_mut::<u8>(), usize::MAX)
    };
    assert_eq!((output, length), expected);

    output = ptr::dangling_mut::<u8>();
    length = usize::MAX;
    let rc = unsafe {
        zuptsdk_compress_buffer(
            ptr::null_mut(),
            &opts,
            c"member.bin".as_ptr(),
            ptr::null(),
            1,
            ptr::null_mut(),
            ptr::null(),
            &mut output,
            &mut length,
        )
    };
    assert_ne!(rc, 0);
    assert_eq!((output, length), expected);
}

#[test]
fn configured_decompression_cap_is_enforced_by_shared_buffer_extractor() {
    let archive = compress_buffer(b"larger than cap", None);
    let mut opts = options();
    opts.max_decompressed = 4;
    let ops = unsafe { Ops::new(ptr::null(), &opts, ptr::null(), ptr::null()) }
        .expect("construct bounded operations");
    let mut input = Cursor::new(archive.as_slice());
    let error = super::extract(&ops, &mut input).expect_err("archive exceeds cap");
    assert_eq!(error.code, -17);
    assert_eq!(error.to_string(), "decompressed size exceeds limit");
}

struct ReadState {
    bytes: Vec<u8>,
    position: usize,
    max_chunk: usize,
}

unsafe extern "C" fn read_chunks(userdata: *mut c_void, output: *mut u8, capacity: usize) -> i64 {
    let state = unsafe { &mut *userdata.cast::<ReadState>() };
    let available = state.bytes.len() - state.position;
    let count = available.min(capacity).min(state.max_chunk);
    if count == 0 {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(state.bytes.as_ptr().add(state.position), output, count);
    }
    state.position += count;
    count as i64
}

#[derive(Default)]
struct WriteState {
    bytes: Vec<u8>,
    short_write: bool,
}

unsafe extern "C" fn collect_output(userdata: *mut c_void, input: *const u8, length: usize) -> i64 {
    let state = unsafe { &mut *userdata.cast::<WriteState>() };
    let count = if state.short_write {
        length.saturating_sub(1)
    } else {
        length
    };
    let bytes = unsafe { slice::from_raw_parts(input, length) };
    state.bytes.extend_from_slice(&bytes[..count]);
    count as i64
}

#[test]
fn stream_exports_roundtrip_with_short_reads_and_reject_short_writes() {
    let contents = b"short callback reads are accumulated correctly".to_vec();
    let mut source = ReadState {
        bytes: contents.clone(),
        position: 0,
        max_chunk: 7,
    };
    let mut archive = WriteState::default();
    let opts = options();
    let rc = unsafe {
        zuptsdk_compress_stream(
            ptr::null_mut(),
            &opts,
            Some(read_chunks),
            (&mut source as *mut ReadState).cast(),
            c"member.bin".as_ptr(),
            contents.len() as u64,
            Some(collect_output),
            (&mut archive as *mut WriteState).cast(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_eq!(rc, 0, "compress_stream failed");

    let mut archive_source = ReadState {
        bytes: archive.bytes.clone(),
        position: 0,
        max_chunk: 13,
    };
    let mut restored = WriteState::default();
    let rc = unsafe {
        zuptsdk_decompress_stream(
            ptr::null_mut(),
            Some(read_chunks),
            (&mut archive_source as *mut ReadState).cast(),
            Some(collect_output),
            (&mut restored as *mut WriteState).cast(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_eq!(rc, 0, "decompress_stream failed");
    assert_eq!(restored.bytes, contents);

    let mut source = ReadState {
        bytes: contents,
        position: 0,
        max_chunk: 17,
    };
    let mut short = WriteState {
        short_write: true,
        ..WriteState::default()
    };
    let rc = unsafe {
        zuptsdk_compress_stream(
            ptr::null_mut(),
            &opts,
            Some(read_chunks),
            (&mut source as *mut ReadState).cast(),
            c"member.bin".as_ptr(),
            0,
            Some(collect_output),
            (&mut short as *mut WriteState).cast(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_ne!(rc, 0, "short output callback was treated as success");
}

struct CancelState {
    after: u64,
}

unsafe extern "C" fn cancel_after_restore(userdata: *mut c_void, done: u64, total: u64) -> i32 {
    let state = unsafe { &*userdata.cast::<CancelState>() };
    i32::from(total > state.after && done > state.after)
}

#[test]
fn cancelled_stream_decompression_emits_no_unchecked_member_bytes() {
    let archive = compress_buffer(b"do not emit before complete verification", None);
    let mut input = ReadState {
        bytes: archive.as_slice().to_vec(),
        position: 0,
        max_chunk: 19,
    };
    let mut output = WriteState::default();
    let mut cancel = CancelState {
        after: archive.len as u64,
    };
    let mut ctx = ptr::null_mut();
    assert_eq!(unsafe { crate::api::zuptsdk_ctx_create(&mut ctx) }, 0);
    assert_eq!(
        unsafe {
            crate::api::zuptsdk_ctx_set_progress_callback(
                ctx,
                Some(cancel_after_restore),
                (&mut cancel as *mut CancelState).cast(),
            )
        },
        0
    );
    let rc = unsafe {
        zuptsdk_decompress_stream(
            ctx,
            Some(read_chunks),
            (&mut input as *mut ReadState).cast(),
            Some(collect_output),
            (&mut output as *mut WriteState).cast(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    unsafe { crate::api::zuptsdk_ctx_destroy(ctx) };
    if cfg!(feature = "libvuptsdk-base") {
        assert_eq!(rc, 0);
        assert_eq!(output.bytes, b"do not emit before complete verification");
    } else {
        assert_eq!(rc, -19, "expected progress callback cancellation");
        assert!(
            output.bytes.is_empty(),
            "cancelled extraction emitted bytes"
        );
    }
}

#[test]
fn legacy_native_recipient_still_round_trips_through_sdk() {
    let old = RecipientKey::generate(Mode::Hybrid).expect("legacy fixture key");
    let mut encoded = Vec::new();
    old.write_private(&mut encoded).unwrap();
    let private = Key::Recipient(
        RecipientKey::read(encoded.as_slice(), Mode::Hybrid1024, true).unwrap(),
        None,
    );
    assert_eq!(private.recipient().unwrap().mode(), Mode::Hybrid);
    let public = Key::Recipient(
        RecipientKey::read(
            old.public_bytes().unwrap().as_slice(),
            Mode::Hybrid1024,
            false,
        )
        .unwrap(),
        None,
    );
    let bytes = b"legacy SDK recipient fixture";
    let archive = compress_buffer(bytes, Some(&public));
    assert_eq!(
        extract_buffer(archive.as_slice(), Some(&private)).as_slice(),
        bytes
    );
}
