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
        let key = ops.read_key(&mut input)?;

        let result = zupt_format::extract::extract_to_selected_dir_with_blocks(
            &mut input,
            destination,
            zupt_format::extract::ExtractOptions {
                threads: ops.threads,
                allow_legacy: ops.reader.allow_legacy_no_ait,
                key: key.as_ref(),
                max_decompressed: ops.reader.max_decompressed,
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
        let result = zupt_format::disk::restore_with_blocks(
            archive,
            target,
            ops.reader.allow_legacy_no_ait,
            credential,
            zupt_format::disk::OutputPolicy::ReplaceRegular,
            |input| {
                let key = ops.read_key(input).map_err(io::Error::other)?;
                #[cfg(feature = "libvuptsdk-base")]
                if ops.reader.max_decompressed != 0 {
                    let entries = match &key {
                        Some(key) if key.metadata().flags == (1 | 64 | 128) => {
                            key.read_unverified_legacy_disk_index(input)?
                        }
                        Some(key) => key.read_index(input)?,
                        None => {
                            zupt_format::index::read_index_with_policy(
                                input,
                                ops.reader.allow_legacy_no_ait,
                            )?
                            .1
                        }
                    };
                    if entries.len() != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "disk archive requires one entry",
                        ));
                    }
                    if entries[0].original_size > ops.reader.max_decompressed {
                        return Err(io::Error::new(
                            io::ErrorKind::FileTooLarge,
                            "decompressed size exceeds limit",
                        ));
                    }
                }
                Ok(key)
            },
            |size| progress_result(&ops, size, size),
        );
        result?;
        Ok(())
    })
}

#[cfg(test)]
mod tests;
