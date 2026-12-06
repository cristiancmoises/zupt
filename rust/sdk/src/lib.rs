// SPDX-License-Identifier: AGPL-3.0-or-later
// C API and error descriptions from libzuptsdk, copyright 2026 Cristian Cezar Moisés.
//! Native implementation of sdk/include/zuptsdk.h. The caller supplies live,
//! appropriately aligned, disjoint buffers and opaque handles as specified there.
//! Null and oversized inputs are checked before constructing Rust references.
#![allow(clippy::missing_safety_doc)]
use std::{
    cell::UnsafeCell,
    ffi::{c_char, c_void, CStr},
    fmt,
    fmt::Write as _,
    io::{self, Read, Seek},
    path::Path,
    ptr, slice,
};
use zupt_format::{
    password::{EncryptedBlocks, KdfLimits, PasswordKdf},
    pq::RecipientKey,
    writer::{Compression, DiskEncryption, Layout, WriteOptions},
};

mod api;
mod archive;
#[cfg(feature = "full-sdk-fields")]
mod fields;
mod files;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod inspect;
mod keys;
mod memory;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod metrics;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod params;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod password;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod recipient_v2;
mod stage;
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod stream;
use api::{Ctx, Options};
use keys::Key;
use memory::{destroy, out_handle, Secure};

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
struct Error {
    code: i32,
    detail: String,
    location: &'static std::panic::Location<'static>,
}
impl Error {
    #[track_caller]
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            detail: message.into(),
            location: std::panic::Location::caller(),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    #[track_caller]
    fn from(err: io::Error) -> Self {
        let err = match err.downcast::<Self>() {
            Ok(sdk_error) => return sdk_error,
            Err(err) => err,
        };
        let detail = err.to_string();
        // The format crate reports wire-format failures through io::Error. Map
        // its specific integrity diagnostics to the stable public error codes.
        let code = match err.kind() {
            io::ErrorKind::InvalidData if detail == "metadata authentication failed" => -5,
            io::ErrorKind::InvalidData if detail == "block authentication failed" => -7,
            io::ErrorKind::InvalidData
                if detail.ends_with("checksum mismatch")
                    || detail.ends_with("content hash mismatch") =>
            {
                -9
            }
            io::ErrorKind::InvalidData if detail == "unsafe archive member name" => -16,
            io::ErrorKind::FileTooLarge => -17,
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => -4,
            io::ErrorKind::InvalidInput => -1,
            io::ErrorKind::Unsupported => -14,
            io::ErrorKind::OutOfMemory => -2,
            _ => -3,
        };
        Self::new(code, detail)
    }
}
thread_local! { static DETAIL: UnsafeCell<[u8;512]> = const { UnsafeCell::new([0;512]) }; }
struct DetailWriter<'a>(&'a mut [u8], usize);
impl fmt::Write for DetailWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let count = text.len().min(self.0.len() - 1 - self.1);
        self.0[self.1..self.1 + count].copy_from_slice(&text.as_bytes()[..count]);
        self.1 += count;
        self.0[self.1] = 0;
        Ok(())
    }
}
fn record(err: &Error) -> i32 {
    DETAIL.with(|d| {
        // Each thread owns its buffer. The ABI invalidates borrowed data on failure.
        let mut detail = DetailWriter(unsafe { &mut *d.get() }, 0);
        let source = err.location.file().rsplit('/').next().unwrap_or("sdk");
        let _ = write!(
            detail,
            "[{}] {}:{}: {}",
            description(err.code).to_string_lossy(),
            source,
            err.location.line(),
            err.detail
        );
    });
    err.code
}
fn guard(call: impl FnOnce() -> Result<()>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => record(&err),
        Err(_) => record(&Error::new(-99, "unexpected SDK failure")),
    }
}
#[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
use fields::description;

#[cfg(not(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base"))))]
fn description(code: i32) -> &'static CStr {
    match code {
        0 => c"Success",
        -1 => c"Invalid argument",
        -2 => c"Out of memory",
        -3 => c"I/O error",
        -4 => c"Malformed archive",
        -5 => c"Wrong password",
        -6 => c"Invalid key file",
        -7 => c"MAC verification failed (corrupted or tampered)",
        -8 => c"Unsupported archive format version",
        -9 => c"Block checksum mismatch",
        -10 => c"Output buffer too small",
        -11 => c"Archive is not encrypted",
        -12 => c"Password required",
        -13 => c"PQ private key required",
        -14 => c"Feature not supported on this platform",
        -15 => c"Library version too old",
        -16 => c"Path traversal attempt blocked",
        -17 => c"Decompressed size exceeds limit",
        -18 => c"Cryptographic operation failed",
        -19 => c"Operation cancelled by callback",
        -99 => c"Internal library error (please report)",
        _ => c"Unknown error",
    }
}
#[no_mangle]
pub extern "C" fn zuptsdk_strerror(code: i32) -> *const c_char {
    description(code).as_ptr()
}
#[no_mangle]
pub extern "C" fn zuptsdk_last_error_detail() -> *const c_char {
    DETAIL.with(|d| d.get().cast())
}
#[no_mangle]
pub extern "C" fn zuptsdk_version_string() -> *const c_char {
    if cfg!(feature = "libvuptsdk-base") {
        c"2.1.0-base.1".as_ptr()
    } else if cfg!(feature = "full-sdk-fields") {
        c"0.0.0-rust-preview".as_ptr()
    } else {
        c"1.0.0".as_ptr()
    }
}
#[no_mangle]
pub extern "C" fn zuptsdk_implementation() -> *const c_char {
    c"Rust".as_ptr()
}
#[no_mangle]
pub extern "C" fn zuptsdk_version_check(major: i32, minor: i32, patch: i32) -> i32 {
    guard(|| {
        // The incomplete full-SDK preview must not satisfy callers that
        // require any released full SDK, so it checks against 0.0.0 like
        // its version string.
        let version = if cfg!(feature = "libvuptsdk-base") {
            (2, 1, 0)
        } else if cfg!(feature = "full-sdk-fields") {
            (0, 0, 0)
        } else {
            (1, 0, 0)
        };
        if (major, minor, patch) > version {
            let detail = if cfg!(feature = "libvuptsdk-base") {
                "requested version exceeds 2.1.0"
            } else if cfg!(feature = "full-sdk-fields") {
                "requested version exceeds 0.0.0-rust-preview"
            } else {
                "requested version exceeds 1.0.0"
            };
            Err(Error::new(-15, detail))
        } else {
            Ok(())
        }
    })
}
#[track_caller]
fn invalid(message: &'static str) -> Error {
    Error::new(-1, message)
}
#[track_caller]
unsafe fn required<'a, T>(p: *const T) -> Result<&'a T> {
    p.as_ref().ok_or_else(|| invalid("null input"))
}
#[track_caller]
unsafe fn required_mut<'a, T>(p: *mut T) -> Result<&'a mut T> {
    p.as_mut().ok_or_else(|| invalid("null output or handle"))
}
unsafe fn array<'a, T>(p: *const T, n: usize) -> Result<&'a [T]> {
    if p.is_null() || n > isize::MAX as usize / std::mem::size_of::<T>() {
        return Err(invalid("invalid pointer or length"));
    }
    Ok(slice::from_raw_parts(p, n))
}
unsafe fn bytes<'a>(p: *const u8, n: usize) -> Result<&'a [u8]> {
    array(p, n)
}
unsafe fn path<'a>(p: *const c_char) -> Result<&'a Path> {
    if p.is_null() {
        return Err(invalid("null path"));
    }
    let text = CStr::from_ptr(p);
    if text.is_empty() {
        return Err(invalid("empty path"));
    }
    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        Ok(Path::new(OsStr::from_bytes(text.to_bytes())))
    }
    #[cfg(windows)]
    {
        let utf8 = text
            .to_str()
            .map_err(|_| invalid("path is not valid UTF-8"))?;
        Ok(Path::new(utf8))
    }
}
struct Ops<'a> {
    ctx: Option<&'a Ctx>,
    reader: api::ReaderPolicy,
    opts: Options,
    pw: Option<&'a [u8]>,
    key: Option<&'a RecipientKey>,
    threads: usize,
    staged_bytes: u64,
}
impl<'a> Ops<'a> {
    unsafe fn new(
        ctx: *const Ctx,
        opts: *const Options,
        pw: *const Secure,
        key: *const Key,
    ) -> Result<Self> {
        let ctx = ctx.as_ref();
        let pw = pw.as_ref().map(|p| p.as_slice());
        if pw.is_some_and(|p| p.len() > 255 || p.contains(&0)) {
            return Err(invalid("password must contain 1 to 255 non-NUL bytes"));
        }
        let opts = opts.as_ref().copied().unwrap_or_default();
        let reader = ctx.map(|ctx| ctx.reader).unwrap_or(api::ReaderPolicy {
            max_decompressed: opts.max_decompressed,
            ..Default::default()
        });
        Ok(Self {
            ctx,
            reader,
            opts,
            pw,
            key: key.as_ref().map(Key::recipient).transpose()?,
            threads: ctx.map_or(0, |c| c.threads),
            staged_bytes: 0,
        })
    }
    fn write_options(&self) -> Result<WriteOptions> {
        let opts = &self.opts;
        let level = opts.level;
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let vv = std::is_x86_feature_detected!("avx2");
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let vv = cfg!(all(target_arch = "aarch64", target_feature = "neon"));
        let compression = match opts.codec {
            0 if vv => Compression::VaptVuptLevel { level },
            0 | 2 => Compression::Lzhp { level },
            1 => Compression::VaptVuptLevel { level },
            3 => Compression::Lzh { level },
            4 => Compression::Lz { level },
            5 => Compression::Store,
            _ => return Err(invalid("unknown codec")),
        };
        let layout = if opts.solid {
            Layout::Solid
        } else if opts.dedup {
            Layout::Dedup
        } else {
            Layout::Flat
        };
        Ok(WriteOptions {
            block_size: if opts.block == 0 {
                4 * 1024 * 1024
            } else {
                opts.block
            },
            compression,
            layout,
            index_level: level,
            comment: Default::default(),
        })
    }
    fn disk_encryption(&self) -> DiskEncryption<'a> {
        if let Some(key) = self.key {
            DiskEncryption::Recipient(key)
        } else if let Some(pw) = self.pw {
            DiskEncryption::Password(pw, PasswordKdf::Pbkdf2)
        } else {
            DiskEncryption::Plain
        }
    }
    fn read_key(&self, input: &mut (impl Read + Seek)) -> Result<Option<EncryptedBlocks>> {
        let info = zupt_format::info::read_info(input)?;
        if info.header.major_version != 1 {
            return Err(Error::new(-8, "unsupported archive major version"));
        }
        #[cfg(feature = "libvuptsdk-base")]
        let missing_legacy_trailer = self.reader.allow_legacy_no_ait
            && zupt_format::read_metadata(input)?.is_trusted_legacy_layout()?;
        if info.header.flags & 1 == 0 {
            return Ok(None);
        }
        #[cfg(feature = "libvuptsdk-base")]
        if missing_legacy_trailer {
            use zupt_format::password::{open_trusted_legacy_blocks, LegacyCredential};
            let credential = if info.header.flags & 8 != 0 {
                LegacyCredential::Recipient(
                    self.key
                        .ok_or_else(|| Error::new(-13, "recipient key required"))?,
                )
            } else {
                LegacyCredential::Password(
                    self.pw
                        .ok_or_else(|| Error::new(-12, "password required"))?,
                    KdfLimits::STANDARD,
                )
            };
            return Ok(Some(open_trusted_legacy_blocks(input, credential)?));
        }
        let key = if info.header.flags & 8 != 0 {
            let key = self
                .key
                .ok_or_else(|| Error::new(-13, "recipient key required"))?;
            zupt_format::password::authenticate_recipient(input, key)
        } else {
            let pw = self
                .pw
                .ok_or_else(|| Error::new(-12, "password required"))?;
            zupt_format::password::authenticate_with_limits(input, pw, KdfLimits::STANDARD)
        };
        Ok(Some(key?.into_blocks()))
    }
    fn progress(&self, done: u64, total: u64) -> Result<()> {
        // The base prerelease accepts reserved callbacks without invoking them.
        if cfg!(feature = "libvuptsdk-base") {
            return Ok(());
        }
        if let Some(c) = self.ctx {
            if let Some(cb) = c.progress {
                let done = self.staged_bytes.saturating_add(done);
                let total = if total == 0 {
                    0
                } else {
                    self.staged_bytes.saturating_add(total)
                };
                if unsafe { cb(c.progress_ud, done, total) } != 0 {
                    return Err(Error::new(-19, "progress callback cancelled operation"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn runtime_identification_and_diagnostics_follow_the_selected_profile() {
    let (expected_version, expected_error) = if cfg!(feature = "libvuptsdk-base") {
        (c"2.1.0-base.1", c"Feature not supported on this platform")
    } else if cfg!(feature = "full-sdk-fields") {
        (c"0.0.0-rust-preview", c"Version mismatch")
    } else {
        (c"1.0.0", c"Feature not supported on this platform")
    };
    unsafe {
        assert_eq!(CStr::from_ptr(zuptsdk_version_string()), expected_version);
        assert_eq!(CStr::from_ptr(zuptsdk_strerror(-14)), expected_error);
        assert_eq!(CStr::from_ptr(zuptsdk_strerror(i32::MIN)), c"Unknown error");
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn c_paths_require_nonempty_input_and_preserve_unicode() {
        unsafe {
            assert_eq!(path(ptr::null()).unwrap_err().code, -1);
            assert_eq!(path(c"".as_ptr()).unwrap_err().code, -1);
            assert_eq!(path(c"ação/復元".as_ptr()).unwrap(), Path::new("ação/復元"));
        }
    }

    #[test]
    fn c_paths_apply_the_platform_encoding_without_lossy_replacement() {
        let value = c"file-\xff";
        #[cfg(unix)]
        assert_eq!(
            unsafe { path(value.as_ptr()).unwrap() }
                .as_os_str()
                .as_encoded_bytes(),
            value.to_bytes()
        );
        #[cfg(windows)]
        assert_eq!(unsafe { path(value.as_ptr()) }.unwrap_err().code, -1);
    }
}
