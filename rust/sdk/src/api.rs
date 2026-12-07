// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
pub(super) type Progress = Option<unsafe extern "C" fn(*mut c_void, u64, u64) -> i32>;
type Log = Option<unsafe extern "C" fn(*mut c_void, i32, *const c_char)>;
pub(super) const DEFAULT_MAX_DECOMPRESSED: u64 = 16 << 30;

#[derive(Clone, Copy)]
pub(super) struct ReaderPolicy {
    pub max_decompressed: u64,
    pub allow_legacy_no_ait: bool,
}
impl Default for ReaderPolicy {
    fn default() -> Self {
        Self {
            max_decompressed: DEFAULT_MAX_DECOMPRESSED,
            allow_legacy_no_ait: false,
        }
    }
}
#[derive(Default)]
pub(super) struct Ctx {
    pub threads: usize,
    pub reader: ReaderPolicy,
    pub progress: Progress,
    pub progress_ud: *mut c_void,
    log: Log,
    log_ud: *mut c_void,
    level: i32,
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_create(out: *mut *mut Ctx) -> i32 {
    #[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
    {
        guard(|| {
            if out.is_null() {
                return Err(invalid("null context output pointer"));
            }
            // Full SDK publishes a new handle only after successful allocation.
            out.write(memory::create_handle(Ctx::default())?);
            Ok(())
        })
    }
    #[cfg(not(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base"))))]
    guard(|| out_handle(out, || Ok(Ctx::default())))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_destroy(p: *mut Ctx) {
    #[cfg(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
    memory::destroy_wiped(p);
    #[cfg(not(all(feature = "full-sdk-fields", not(feature = "libvuptsdk-base"))))]
    destroy(p)
}
#[cfg(feature = "libvuptsdk-base")]
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_set_max_decompressed(ctx: *mut Ctx, n: u64) -> i32 {
    guard(|| {
        required_mut(ctx)?.reader.max_decompressed = n;
        Ok(())
    })
}
#[cfg(feature = "libvuptsdk-base")]
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_set_allow_legacy_no_ait(ctx: *mut Ctx, allow: i32) -> i32 {
    guard(|| {
        let policy = &mut required_mut(ctx)?.reader;
        if !matches!(allow, 0 | 1) {
            return Err(invalid("legacy AIT opt-in must be 0 or 1"));
        }
        policy.allow_legacy_no_ait = allow == 1;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_set_threads(ctx: *mut Ctx, n: i32) -> i32 {
    guard(|| {
        let ctx = required_mut(ctx)?;
        if !(0..=256).contains(&n) {
            return Err(invalid("threads must be 0..256"));
        }
        ctx.threads = n as usize;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_set_progress_callback(
    ctx: *mut Ctx,
    cb: Progress,
    ud: *mut c_void,
) -> i32 {
    guard(|| {
        let ctx = required_mut(ctx)?;
        ctx.progress = cb;
        ctx.progress_ud = ud;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_ctx_set_log_callback(
    ctx: *mut Ctx,
    cb: Log,
    level: i32,
    ud: *mut c_void,
) -> i32 {
    guard(|| {
        let ctx = required_mut(ctx)?;
        // Both historical C runtimes store any level unchanged; only the
        // in-tree ABI validates it.
        let historical = cfg!(any(
            feature = "libvuptsdk-base",
            feature = "full-sdk-fields"
        ));
        if !historical && !(0..=3).contains(&level) {
            return Err(invalid("bad log level"));
        }
        ctx.log = cb;
        ctx.level = level;
        ctx.log_ud = ud;
        Ok(())
    })
}
pub(super) unsafe fn operation(ctx: *const Ctx, call: impl FnOnce() -> Result<()>) -> i32 {
    let rc = guard(call);
    if rc != 0 && !cfg!(feature = "libvuptsdk-base") {
        if let Some(Ctx {
            log: Some(log),
            log_ud,
            ..
        }) = ctx.as_ref()
        {
            // A reentrant callback may set its own last error. Keep the outer
            // operation's diagnostic and supply a stable copy to the logger.
            let detail = DETAIL.with(|d| *d.get());
            log(*log_ud, 0, detail.as_ptr().cast());
            DETAIL.with(|d| *d.get() = detail);
        }
    }
    rc
}
#[derive(Clone, Copy)]
pub(super) struct Options {
    pub codec: i32,
    pub level: u8,
    pub block: usize,
    pub dedup: bool,
    pub solid: bool,
    pub max_decompressed: u64,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            codec: 0,
            level: 7,
            block: 0,
            dedup: false,
            solid: false,
            max_decompressed: DEFAULT_MAX_DECOMPRESSED,
        }
    }
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_create(out: *mut *mut Options) -> i32 {
    guard(|| out_handle(out, || Ok(Options::default())))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_destroy(p: *mut Options) {
    destroy(p)
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_codec(opts: *mut Options, codec: i32) -> i32 {
    guard(|| {
        let opts = required_mut(opts)?;
        if !(0..=5).contains(&codec) {
            return Err(invalid("unknown codec"));
        }
        opts.codec = codec;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_level(opts: *mut Options, level: i32) -> i32 {
    guard(|| {
        let opts = required_mut(opts)?;
        if !(1..=9).contains(&level) {
            return Err(invalid("level must be 1..9"));
        }
        opts.level = level as u8;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_dedup(opts: *mut Options, v: i32) -> i32 {
    guard(|| {
        required_mut(opts)?.dedup = v != 0;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_solid(opts: *mut Options, v: i32) -> i32 {
    guard(|| {
        required_mut(opts)?.solid = v != 0;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_max_decompressed(opts: *mut Options, n: u64) -> i32 {
    guard(|| {
        required_mut(opts)?.max_decompressed = n;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_options_set_block_size(opts: *mut Options, n: usize) -> i32 {
    guard(|| {
        let opts = required_mut(opts)?;
        if n != 0 && !(65536..=268435456).contains(&n) {
            return Err(invalid("invalid block size"));
        }
        opts.block = n;
        Ok(())
    })
}
pub(super) struct Info {
    major: i32,
    minor: i32,
    uuid: [u8; 37],
    created: i64,
    size: u64,
    blocks: u32,
    flags: u32,
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_archive_info_read(
    ctx: *mut Ctx,
    data: *const u8,
    n: usize,
    out: *mut *mut Info,
) -> i32 {
    operation(ctx, || {
        out_handle(out, || {
            let data = bytes(data, n)?;
            if !data.starts_with(b"ZUPT\x1a\0") {
                return Err(Error::new(-4, "bad archive magic"));
            }
            // The C SDK reported no blocks for an unsupported footer version.
            let info = zupt_format::info::read_info_strict(&mut io::Cursor::new(data))?;
            let h = &info.header;
            let mut uuid = [0; 37];
            {
                let mut output = DetailWriter(&mut uuid, 0);
                for (i, byte) in h.archive_id.iter().enumerate() {
                    if matches!(i, 4 | 6 | 8 | 10) {
                        let _ = output.write_char('-');
                    }
                    let _ = write!(output, "{byte:02x}");
                }
            }
            Ok(Info {
                major: h.major_version.into(),
                minor: h.minor_version.into(),
                uuid,
                created: (h.creation_time / 1_000_000_000) as i64,
                size: info.size,
                blocks: info
                    .blocks
                    .unwrap_or(0)
                    .try_into()
                    .map_err(|_| Error::new(-17, "block count exceeds ABI capacity"))?,
                flags: h.flags,
            })
        })
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_archive_info_destroy(p: *mut Info) {
    destroy(p)
}
macro_rules! getter {
    ($name:ident,$ty:ty,$field:ident) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(p: *const Info) -> $ty {
            p.as_ref().map_or(0, |i| i.$field)
        }
    };
}
getter!(zuptsdk_archive_info_format_major, i32, major);
getter!(zuptsdk_archive_info_format_minor, i32, minor);
getter!(zuptsdk_archive_info_created_unix, i64, created);
getter!(zuptsdk_archive_info_size, u64, size);
getter!(zuptsdk_archive_info_block_count, u32, blocks);
macro_rules! flag {
    ($name:ident,$mask:expr) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(p: *const Info) -> i32 {
            i32::from(p.as_ref().is_some_and(|i| i.flags & $mask != 0))
        }
    };
}
flag!(zuptsdk_archive_info_is_encrypted, 1);
flag!(zuptsdk_archive_info_is_pq_hybrid, 8);
flag!(zuptsdk_archive_info_is_solid, 2);
flag!(zuptsdk_archive_info_is_dedup, 128);
flag!(zuptsdk_archive_info_is_disk_image, 64);
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_archive_info_uuid(p: *const Info) -> *const c_char {
    p.as_ref().map_or(c"".as_ptr(), |i| i.uuid.as_ptr().cast())
}

#[cfg(test)]
mod info_tests {
    use super::*;

    unsafe fn block_count(ctx: *mut Ctx, archive: &[u8]) -> (i32, u32) {
        let mut info = ptr::null_mut();
        let rc = zuptsdk_archive_info_read(ctx, archive.as_ptr(), archive.len(), &mut info);
        let blocks = zuptsdk_archive_info_block_count(info);
        zuptsdk_archive_info_destroy(info);
        (rc, blocks)
    }

    #[test]
    fn archive_info_reports_no_blocks_for_an_unsupported_footer_version() {
        unsafe {
            let (mut ctx, mut opts) = (ptr::null_mut(), ptr::null_mut());
            assert_eq!(zuptsdk_ctx_create(&mut ctx), 0);
            assert_eq!(zuptsdk_options_create(&mut opts), 0);
            let input = [b'z'; 4096];
            let (mut out, mut size) = (ptr::null_mut(), 0usize);
            assert_eq!(
                archive::zuptsdk_compress_buffer(
                    ctx,
                    opts,
                    c"payload.bin".as_ptr(),
                    input.as_ptr(),
                    input.len(),
                    ptr::null_mut(),
                    ptr::null(),
                    &mut out,
                    &mut size,
                ),
                0
            );
            let mut archive = std::slice::from_raw_parts(out, size).to_vec();
            memory::zuptsdk_free(out.cast());
            assert_eq!(block_count(ctx, &archive), (0, 1));
            // The footer version is the last field before the 32-byte trailer.
            let version = archive.len() - 4 - if archive[7] >= 5 { 32 } else { 0 };
            assert_eq!(archive[version], 1);
            archive[version] = 2;
            assert_eq!(block_count(ctx, &archive), (0, 0));
            zuptsdk_options_destroy(opts);
            zuptsdk_ctx_destroy(ctx);
        }
    }
}

#[cfg(all(test, feature = "full-sdk-fields", not(feature = "libvuptsdk-base")))]
mod tests {
    use super::*;

    fn detail() -> Vec<u8> {
        unsafe { CStr::from_ptr(zuptsdk_last_error_detail()) }
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn context_detail_persists_across_success_and_is_private_to_each_thread() {
        assert_eq!(unsafe { zuptsdk_ctx_create(ptr::null_mut()) }, -1);
        let outer = detail();
        assert!(outer.starts_with(b"[Invalid argument]"));
        std::thread::spawn(|| {
            assert!(detail().is_empty());
            let mut out = ptr::null_mut();
            let key = [0u8; 32];
            assert_eq!(
                unsafe {
                    fields::zuptsdk_easy_decrypt_field(key.as_ptr(), c"!".as_ptr(), &mut out)
                },
                -4
            );
            let inner = detail();
            assert!(inner.starts_with(b"[Malformed header]"));
            let mut ctx = ptr::null_mut();
            assert_eq!(unsafe { zuptsdk_ctx_create(&mut ctx) }, 0);
            unsafe { zuptsdk_ctx_destroy(ctx) };
            assert_eq!(detail(), inner);
        })
        .join()
        .unwrap();
        assert_eq!(detail(), outer);
    }

    unsafe extern "C" fn progress(_: *mut c_void, _: u64, _: u64) -> i32 {
        0
    }
    unsafe extern "C" fn log(_: *mut c_void, _: i32, _: *const c_char) {}

    #[test]
    fn callback_setters_store_any_historical_level_and_clear() {
        let mut ctx = ptr::null_mut();
        assert_eq!(unsafe { zuptsdk_ctx_create(&mut ctx) }, 0);
        let marker = ptr::dangling_mut::<c_void>();
        for level in [-1, 0, 3, 4, i32::MAX] {
            assert_eq!(
                unsafe { zuptsdk_ctx_set_log_callback(ctx, Some(log), level, marker) },
                0
            );
            let stored = unsafe { &*ctx };
            assert!(stored.log.is_some() && stored.level == level && stored.log_ud == marker);
        }
        assert_eq!(
            unsafe { zuptsdk_ctx_set_progress_callback(ctx, Some(progress), marker) },
            0
        );
        assert!(unsafe { &*ctx }.progress.is_some());
        assert_eq!(
            unsafe { zuptsdk_ctx_set_progress_callback(ctx, None, ptr::null_mut()) },
            0
        );
        assert_eq!(
            unsafe { zuptsdk_ctx_set_log_callback(ctx, None, 0, ptr::null_mut()) },
            0
        );
        let cleared = unsafe { &*ctx };
        assert!(cleared.progress.is_none() && cleared.log.is_none());
        assert!(cleared.progress_ud.is_null() && cleared.log_ud.is_null());
        unsafe { zuptsdk_ctx_destroy(ctx) };

        assert_eq!(
            unsafe { zuptsdk_ctx_set_log_callback(ptr::null_mut(), Some(log), 0, marker) },
            -1
        );
        assert!(detail().starts_with(b"[Invalid argument]"));
        assert_eq!(
            unsafe { zuptsdk_ctx_set_progress_callback(ptr::null_mut(), None, marker) },
            -1
        );
    }
}
