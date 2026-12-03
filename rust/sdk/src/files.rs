// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::api::operation;
use std::{
    io::{self, Cursor},
    ptr,
};

fn progress_result(ops: &Ops<'_>, done: u64, total: u64) -> io::Result<()> {
    ops.progress(done, total).map_err(io::Error::other)
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_extract_to_dir(
    ctx: *mut Ctx,
    archive: *const u8,
    archive_size: usize,
    destination: *const c_char,
    password: *mut Secure,
    recipient: *const Key,
) -> i32 {
    operation(ctx, || {
        if archive_size == 0 {
            return Err(invalid("empty archive buffer"));
        }
        let destination = path(destination)?;
        let ops = Ops::new(ctx, ptr::null(), password, recipient)?;
        let mut input = Cursor::new(bytes(archive, archive_size)?);
        ops.progress(0, 0)?;
        let key = ops.authenticate(&mut input)?;

        let result = zupt_format::extract::extract_to_selected_dir_with_callbacks(
            &mut input,
            destination,
            zupt_format::extract::ExtractOptions {
                threads: ops.threads,
                allow_legacy: false,
                key: key.as_ref(),
                max_decompressed: ops.opts.max_decompressed,
            },
            |_| Ok(()),
            |done, total| progress_result(&ops, done, total),
        );
        match result {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::FileTooLarge => Err(Error::new(
                -17,
                "decompressed size exceeds configured limit",
            )),
            Err(err) => Err(err.into()),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_disk_backup(
    ctx: *mut Ctx,
    options: *const Options,
    source: *const c_char,
    archive: *const c_char,
    password: *mut Secure,
    recipient: *const Key,
) -> i32 {
    operation(ctx, || {
        let source = path(source)?;
        let archive = path(archive)?;
        let ops = Ops::new(ctx, options, password, recipient)?;
        let credential = recipient.as_ref().and_then(|key| key.1.as_ref());
        ops.progress(0, 0)?;
        let result = zupt_format::disk::backup(
            source,
            archive,
            ops.write_options()?,
            ops.disk_encryption(),
            credential,
            zupt_format::disk::OutputPolicy::ReplaceRegular,
            |size| progress_result(&ops, size, size),
        );
        result?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_disk_restore(
    ctx: *mut Ctx,
    archive: *const c_char,
    target: *const c_char,
    password: *mut Secure,
    recipient: *const Key,
) -> i32 {
    operation(ctx, || {
        let archive = path(archive)?;
        let target = path(target)?;
        let ops = Ops::new(ctx, ptr::null(), password, recipient)?;
        let credential = recipient.as_ref().and_then(|key| key.1.as_ref());
        ops.progress(0, 0)?;
        let result = zupt_format::disk::restore(
            archive,
            target,
            false,
            credential,
            zupt_format::disk::OutputPolicy::ReplaceRegular,
            |input| ops.authenticate(input).map_err(io::Error::other),
            |size| progress_result(&ops, size, size),
        );
        result?;
        Ok(())
    })
}

#[cfg(test)]
mod tests;
