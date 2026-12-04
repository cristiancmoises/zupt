// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::api::operation;
use std::{
    cell::RefCell,
    fs::{File, Metadata},
    io::{Cursor, SeekFrom, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;
use zupt_format::writer::{self, StoreInput};

type ReadCallback = Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64>;
type WriteCallback = Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i64>;
fn drain(cb: ReadCallback, ud: *mut c_void, file: &mut File, ops: &Ops<'_>) -> Result<u64> {
    let cb = cb.ok_or_else(|| invalid("null read callback"))?;
    let mut scratch = Zeroizing::new([0u8; 65536]);
    let mut total = 0u64;
    loop {
        let n = unsafe { cb(ud, scratch.as_mut_ptr(), scratch.len()) };
        if n == 0 {
            break;
        }
        if !(1..=scratch.len() as i64).contains(&n) {
            return Err(Error::new(-3, "read callback returned invalid count"));
        }
        file.write_all(&scratch[..n as usize])?;
        total = total.saturating_add(n as u64);
        ops.progress(total, 0)?;
    }
    Ok(total)
}
// Report output work between frames. Rewriting the header is counted as
// additional work. Cancellation unwinds through io::Result before publication.
struct ProgressOutput<'a, W> {
    out: &'a mut W,
    ops: &'a Ops<'a>,
    done: u64,
    reported: u64,
}
impl<W: Write> Write for ProgressOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.done = self.done.saturating_add(n as u64);
        if self.done - self.reported >= 65536 {
            self.ops.progress(self.done, 0).map_err(io::Error::other)?;
            self.reported = self.done;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
impl<W: Seek> Seek for ProgressOutput<'_, W> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.out.seek(pos)
    }
}
fn with_progress<'a, W: Write + Seek>(
    ops: &'a Ops<'a>,
    out: &'a mut W,
    write: impl FnOnce(&mut ProgressOutput<'a, W>, WriteOptions) -> io::Result<()>,
) -> Result<()> {
    ops.progress(0, 0)?;
    let mut reported = ProgressOutput {
        out,
        ops,
        done: 0,
        reported: 0,
    };
    write(&mut reported, ops.write_options()?)?;
    ops.progress(reported.done, reported.done)
}
fn write_archive(
    ops: &Ops<'_>,
    out: &mut (impl Write + Seek),
    inputs: &[StoreInput],
    metadata: Option<&[Metadata]>,
) -> Result<()> {
    with_progress(ops, out, |out, opts| match ops.disk_encryption() {
        DiskEncryption::Plain => {
            writer::write_with_threads(out, inputs, metadata, opts, ops.threads)
        }
        DiskEncryption::Password(pw, kdf) => {
            writer::write_with_password(out, inputs, metadata, opts, pw, kdf)
        }
        DiskEncryption::Recipient(key) => {
            writer::write_with_recipient(out, inputs, metadata, opts, key)
        }
    })
}
fn write_archive_single(
    ops: &Ops<'_>,
    out: &mut (impl Write + Seek),
    name: &str,
    size: u64,
    input: &mut dyn Read,
) -> Result<()> {
    with_progress(ops, out, |out, opts| {
        writer::write_single_reader(
            out,
            name,
            size,
            input,
            opts,
            ops.threads,
            ops.disk_encryption(),
        )
    })
}
fn member(name: &Path, path: PathBuf) -> Result<StoreInput> {
    let name = name
        .to_str()
        .ok_or_else(|| invalid("archive member name is not UTF-8"))?;
    Ok(StoreInput {
        name: name.to_owned(),
        path,
    })
}
unsafe fn output_ready(out: *mut *mut u8, size: *mut usize) -> Result<()> {
    if out.is_null() || size.is_null() {
        Err(invalid("null output pointer or length"))
    } else {
        #[cfg(feature = "libvuptsdk-base")]
        {
            out.write(ptr::null_mut());
            size.write(0);
        }
        Ok(())
    }
}
fn rewind_scratch(file: File) -> Result<File> {
    file.sync_data()?;
    let mut reader = file.try_clone()?;
    stage::close(file)?;
    reader.rewind()?;
    Ok(reader)
}
// Cursor over a growable buffer whose writes can report allocation failure.
#[derive(Default)]
struct Output {
    data: Vec<u8>,
    pos: usize,
}
impl Write for Output {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(io::ErrorKind::OutOfMemory)?;
        if end > self.data.len() {
            self.data
                .try_reserve(end - self.data.len())
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            self.data.resize(end, 0);
        }
        self.data[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Ok(src.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Seek for Output {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let n = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(delta) => (self.data.len() as u64).checked_add_signed(delta),
            SeekFrom::Current(delta) => (self.pos as u64).checked_add_signed(delta),
        }
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
        self.pos = n;
        Ok(n as u64)
    }
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_compress_buffer(
    ctx: *mut Ctx,
    opts: *const Options,
    name: *const c_char,
    data: *const u8,
    n: usize,
    pw: *mut Secure,
    key: *const Key,
    out: *mut *mut u8,
    size: *mut usize,
) -> i32 {
    operation(ctx, || {
        output_ready(out, size)?;
        let ops = Ops::new(ctx, opts, pw, key)?;
        let data = bytes(data, n)?;
        let name = path(name)?;
        let name = name
            .to_str()
            .ok_or_else(|| invalid("archive member name is not UTF-8"))?;
        let mut input = Cursor::new(data);
        let mut archive = Output::default();
        write_archive_single(&ops, &mut archive, name, data.len() as u64, &mut input)?;
        memory::return_data(&archive.data, out, size)
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_compress_files(
    ctx: *mut Ctx,
    opts: *const Options,
    paths: *const *const c_char,
    count: usize,
    pw: *mut Secure,
    key: *const Key,
    out: *mut *mut u8,
    size: *mut usize,
) -> i32 {
    operation(ctx, || {
        output_ready(out, size)?;
        if count == 0 || count > writer::MAX_STORE_ENTRIES {
            return Err(invalid("invalid file count"));
        }
        let paths = array(paths, count)?;
        let ops = Ops::new(ctx, opts, pw, key)?;
        let mut inputs = Vec::new();
        inputs
            .try_reserve_exact(count)
            .map_err(|_| Error::new(-2, "file list allocation failed"))?;
        for &raw in paths {
            let path = path(raw)?;
            let leaf = path
                .file_name()
                .ok_or_else(|| invalid("missing basename"))?;
            inputs.push(member(Path::new(leaf), path.to_owned())?);
        }
        let mut output = Output::default();
        write_archive(&ops, &mut output, &inputs, None)?;
        memory::return_data(&output.data, out, size)
    })
}
struct BufferWriter<'a> {
    data: &'a RefCell<Zeroizing<Vec<u8>>>,
    ops: &'a Ops<'a>,
    size: u64,
}
impl Write for BufferWriter<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut dest = self.data.borrow_mut();
        let end = (dest.len() as u64)
            .checked_add(b.len() as u64)
            .filter(|end| *end <= self.size)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.ops
            .progress(end, self.size)
            .map_err(io::Error::other)?;
        dest.try_reserve(b.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        dest.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn extract(ops: &Ops<'_>, input: &mut (impl Read + Seek)) -> Result<Zeroizing<Vec<u8>>> {
    let key = ops.read_key(input)?;
    let data = RefCell::new(Zeroizing::new(Vec::new()));
    let mut opened = false;
    let mut limit = false;
    let open = |entry: &zupt_format::index::Entry| {
        if opened {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "single-file archive required",
            ));
        }
        if ops.reader.max_decompressed != 0 && entry.original_size > ops.reader.max_decompressed {
            limit = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed size exceeds limit",
            ));
        }
        opened = true;
        Ok(BufferWriter {
            data: &data,
            ops,
            size: entry.original_size,
        })
    };
    ops.progress(0, 0)?;
    let result = match &key {
        Some(key) => zupt_format::store::restore_with_blocks(input, open, key),
        None => zupt_format::store::restore_with_policy(
            input,
            open,
            ops.threads,
            ops.reader.allow_legacy_no_ait,
        ),
    };
    if limit {
        return Err(Error::new(-17, "decompressed size exceeds limit"));
    }
    result?;
    if !opened {
        return Err(Error::new(-4, "empty archive"));
    }
    let out = data.into_inner();
    ops.progress(out.len() as u64, out.len() as u64)?;
    Ok(out)
}

#[cfg(test)]
mod tests;

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_extract_buffer(
    ctx: *mut Ctx,
    data: *const u8,
    n: usize,
    pw: *mut Secure,
    key: *const Key,
    out: *mut *mut u8,
    size: *mut usize,
) -> i32 {
    operation(ctx, || {
        output_ready(out, size)?;
        let ops = Ops::new(ctx, ptr::null(), pw, key)?;
        if n == 0 {
            return Err(invalid("empty archive buffer"));
        }
        let mut archive = Cursor::new(bytes(data, n)?);
        memory::return_data(&extract(&ops, &mut archive)?, out, size)
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_compress_stream(
    ctx: *mut Ctx,
    opts: *const Options,
    input: ReadCallback,
    input_ud: *mut c_void,
    name: *const c_char,
    _input_total: u64,
    output: WriteCallback,
    output_ud: *mut c_void,
    pw: *mut Secure,
    key: *const Key,
) -> i32 {
    operation(ctx, || {
        let emit = output.ok_or_else(|| invalid("null write callback"))?;
        let name = path(name)?;
        let name = name
            .to_str()
            .ok_or_else(|| invalid("archive member name is not UTF-8"))?;
        let mut ops = Ops::new(ctx, opts, pw, key)?;
        let mut source = stage::scratch()?;
        ops.staged_bytes = drain(input, input_ud, &mut source, &ops)?;
        let mut source_reader = rewind_scratch(source)?;
        let mut archive = stage::scratch()?;
        write_archive_single(
            &ops,
            &mut archive,
            name,
            ops.staged_bytes,
            &mut source_reader,
        )?;
        archive.flush()?;
        stage::close(source_reader)?;
        let mut archive_reader = rewind_scratch(archive)?;
        let mut buf = Zeroizing::new([0u8; 65536]);
        loop {
            let count = archive_reader.read(buf.as_mut())?;
            if count == 0 {
                break;
            }
            if emit(output_ud, buf.as_ptr(), count) != count as i64 {
                return Err(Error::new(-3, "short write callback"));
            }
        }
        stage::close(archive_reader)
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_decompress_stream(
    ctx: *mut Ctx,
    input: ReadCallback,
    input_ud: *mut c_void,
    output: WriteCallback,
    output_ud: *mut c_void,
    pw: *mut Secure,
    key: *const Key,
) -> i32 {
    operation(ctx, || {
        let emit = output.ok_or_else(|| invalid("null write callback"))?;
        let mut ops = Ops::new(ctx, ptr::null(), pw, key)?;
        let mut archive = stage::scratch()?;
        ops.staged_bytes = drain(input, input_ud, &mut archive, &ops)?;
        let mut archive_reader = rewind_scratch(archive)?;
        let data = extract(&ops, &mut archive_reader)?;
        stage::close(archive_reader)?;
        for chunk in data.chunks(65536) {
            if emit(output_ud, chunk.as_ptr(), chunk.len()) != chunk.len() as i64 {
                return Err(Error::new(-3, "short write callback"));
            }
        }
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_verify(
    ctx: *mut Ctx,
    data: *const u8,
    n: usize,
    pw: *mut Secure,
    key: *const Key,
) -> i32 {
    operation(ctx, || {
        if n == 0 {
            return Err(invalid("empty archive buffer"));
        }
        let mut archive = Cursor::new(bytes(data, n)?);
        let ops = Ops::new(ctx, ptr::null(), pw, key)?;
        ops.progress(0, 0)?;
        let mut failure = None;
        let report = |_: &str, r: io::Result<()>| {
            if failure.is_none() {
                failure = r.err();
            }
        };
        if let Some(key) = ops.read_key(&mut archive)? {
            key.test_archive(&mut archive, report)?;
        } else {
            zupt_format::test_archive(&mut archive, ops.reader.allow_legacy_no_ait, report)?;
        }
        if let Some(err) = failure {
            return Err(err.into());
        }
        ops.progress(n as u64, n as u64)
    })
}
