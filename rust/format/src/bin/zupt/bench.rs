// SPDX-License-Identifier: AGPL-3.0-or-later
//! Archive benchmarks in a pinned private workspace, with streaming codec I/O.
use super::{compress, format_size, writer_args::writer_args};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zupt_format::extract::Stage;
use zupt_format::{
    store::restore_with_policy,
    writer::{write_with_options, StoreInput, WriteOptions},
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn options(level: u8, codec: Option<&str>) -> io::Result<WriteOptions> {
    let mut args = vec![OsString::from("--level"), OsString::from(level.to_string())];
    if let Some(codec) = codec {
        args.push(OsString::from(codec));
    }
    Ok(writer_args(&mut args.into_iter().peekable(), false)?.options)
}

fn corpus(directory: &Path) -> io::Result<()> {
    fs::create_dir(directory)?;
    let mut text = BufWriter::new(File::create(directory.join("text.txt"))?);
    for i in 0..15000 {
        writeln!(
            text,
            "The quick brown fox jumps over the lazy dog. Line {i} value {}.",
            i * 17 % 997
        )?;
    }
    text.flush()?;
    let mut json = BufWriter::new(File::create(directory.join("data.json"))?);
    for i in 0..12000 {
        writeln!(
            json,
            "{{\"id\":{i},\"name\":\"user_{i}\",\"score\":{}}}",
            i * 31 % 1000
        )?;
    }
    json.flush()?;
    let mut csv = BufWriter::new(File::create(directory.join("records.csv"))?);
    writeln!(csv, "id,name,score")?;
    for i in 0..14000 {
        writeln!(csv, "{i},user_{i},{}", i * 17 % 100)?;
    }
    csv.flush()?;
    let mut random = File::open("/dev/urandom")?.take(262144);
    if io::copy(
        &mut random,
        &mut File::create(directory.join("random.bin"))?,
    )? != 262144
    {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short random corpus read",
        ));
    }
    Ok(())
}

fn compress_archive(
    path: &Path,
    inputs: &[StoreInput],
    metadata: &[Metadata],
    options: WriteOptions,
) -> io::Result<(u64, f64)> {
    let started = Instant::now();
    let mut archive = BufWriter::new(File::create(path)?);
    write_with_options(&mut archive, inputs, Some(metadata), options)?;
    archive.flush()?;
    let length = archive.get_ref().metadata()?.len();
    Ok((length, started.elapsed().as_secs_f64().max(0.001)))
}

fn extract_archive(path: &Path, parent: &File) -> io::Result<f64> {
    let started = Instant::now();
    let stage = Stage::new(parent, b"unused")?;
    restore_with_policy(
        &mut File::open(path)?,
        |entry| {
            let output = stage.tree().join(&entry.path);
            fs::create_dir_all(
                output
                    .parent()
                    .ok_or_else(|| invalid("invalid archive path"))?,
            )?;
            File::create(output).map(BufWriter::new)
        },
        1,
        false,
    )?;
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    stage.finish()?;
    Ok(elapsed)
}

fn wait(child: &mut Child, deadline: Instant) -> io::Result<()> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err(io::Error::other("external codec exited unsuccessfully")),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match result {
                    Err(error) => error,
                    _ => io::Error::new(
                        io::ErrorKind::TimedOut,
                        "external codec exceeded 30 seconds",
                    ),
                });
            }
        }
    }
}

fn external(program: &str, flags: &[&str], input: File, output: File) -> io::Result<Option<f64>> {
    let started = Instant::now();
    let mut child = match Command::new(program)
        .args(flags)
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    wait(&mut child, started + Duration::from_secs(30))?;
    Ok(Some(started.elapsed().as_secs_f64().max(0.001)))
}

fn identical(left: File, right: File) -> io::Result<bool> {
    let mut left = BufReader::new(left);
    let mut right = BufReader::new(right);
    let mut a = [0u8; 65536];
    let mut b = [0u8; 65536];
    loop {
        let length = left.read(&mut a)?;
        if length == 0 {
            return Ok(right.read(&mut b[..1])? == 0);
        }
        right.read_exact(&mut b[..length])?;
        if a[..length] != b[..length] {
            return Ok(false);
        }
    }
}

fn comparison_row(
    out: &mut impl Write,
    name: &str,
    total: u64,
    size: u64,
    csec: f64,
    dsec: f64,
) -> io::Result<()> {
    let ratio = if total == 0 || size == 0 {
        1.0
    } else {
        total as f64 / size as f64
    };
    writeln!(
        out,
        "  {name:<20} {:9.1} MB/s {:9.1} MB/s {ratio:8.2}:1",
        total as f64 / csec / 1048576.0,
        total as f64 / dsec / 1048576.0
    )
}

fn external_comparisons(
    out: &mut impl Write,
    directory: &Path,
    archive: &Path,
    total: u64,
) -> io::Result<bool> {
    let concatenated = directory.join("concatenated-input");
    let mut joined = File::create(&concatenated)?;
    // Decode the last verified archive rather than reopening mutable source paths.
    restore_with_policy(&mut File::open(archive)?, |_| joined.try_clone(), 1, false)?;
    joined.flush()?;
    let compressed = directory.join("external-compressed");
    let decoded = directory.join("external-decoded");
    let mut failed = false;
    for (label, program, flags) in [
        ("gzip -6", "gzip", &["-6", "-c"][..]),
        ("lz4", "lz4", &["-c"][..]),
        ("zstd -1", "zstd", &["-1", "-c"][..]),
        ("zstd -7", "zstd", &["-7", "-c"][..]),
    ] {
        let result = (|| {
            let Some(csec) = external(
                program,
                flags,
                File::open(&concatenated)?,
                File::create(&compressed)?,
            )?
            else {
                return Ok(None);
            };
            let size = fs::metadata(&compressed)?.len();
            let dsec = external(
                program,
                &["-d", "-c"],
                File::open(&compressed)?,
                File::create(&decoded)?,
            )?
            .ok_or_else(|| io::Error::other("external decoder disappeared"))?;
            if !identical(File::open(&concatenated)?, File::open(&decoded)?)? {
                return Err(io::Error::other("external codec round trip differs"));
            }
            Ok(Some((size, csec, dsec)))
        })();
        match result {
            Ok(Some((size, csec, dsec))) => comparison_row(out, label, total, size, csec, dsec)?,
            Ok(None) => (),
            Err(error) => {
                failed = true;
                writeln!(out, "  {label:<20}  FAILED ({error})")?;
            }
        }
    }
    Ok(failed)
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.peekable();
    let compare = args.peek().is_some_and(|a| a == "--compare");
    if compare {
        args.next();
    }
    let mut roots: Vec<PathBuf> = args.map(PathBuf::from).collect();
    if roots.is_empty() && !compare {
        return Err(invalid("bench requires <files/dirs...> or --compare"));
    }
    let temporary_root = fs::canonicalize("/tmp")?;
    let parent = File::open(temporary_root.join("."))?;
    let workspace = Stage::for_benchmark(&parent)?;
    let directory = workspace.tree();
    if roots.is_empty() {
        let generated = directory.join("corpus");
        corpus(&generated)?;
        roots.push(generated);
    }
    let workspace_handle = File::open(directory.join("."))?;
    let (inputs, metadata) = compress::collect::files(
        roots,
        &workspace_handle.metadata()?,
        OsStr::new("comparison.zupt"),
        None,
    )?;
    let total = metadata.iter().try_fold(0u64, |sum, meta| {
        sum.checked_add(meta.len())
            .ok_or_else(|| invalid("benchmark input size overflows"))
    })?;
    let mut out = io::stderr().lock();
    writeln!(out, "zupt {} (Rust migration)", env!("CARGO_PKG_VERSION"))?;
    let archive = directory.join("comparison.zupt");
    let mut failed = false;
    if compare {
        writeln!(
            out,
            "  Codec Comparison — {} file(s), {}\n",
            inputs.len(),
            format_size(total)
        )?;
        writeln!(
            out,
            "  {:<20} {:>12} {:>12} {:>10}",
            "Codec", "Compress", "Decompress", "Ratio"
        )?;
        writeln!(
            out,
            "  ────────────────────────────────────────────────────────────"
        )?;
        let mut last_ok = false;
        for (name, codec, level) in [
            ("VaptVupt UF", "--vv", 1),
            ("VaptVupt BAL", "--vv", 5),
            ("VaptVupt EXT", "--vv", 9),
            ("ZUPT-LZHP", "--lzhp", 7),
            ("ZUPT-LZ", "--fast", 5),
        ] {
            last_ok = false;
            match compress_archive(&archive, &inputs, &metadata, options(level, Some(codec))?) {
                Ok((size, csec)) => match extract_archive(&archive, &workspace_handle) {
                    Ok(dsec) => {
                        last_ok = true;
                        comparison_row(&mut out, name, total, size, csec, dsec)?;
                    }
                    Err(error) => {
                        failed = true;
                        writeln!(out, "  {name:<20}  EXTRACT FAILED ({error})")?;
                    }
                },
                Err(error) => {
                    failed = true;
                    writeln!(out, "  {name:<20}  FAILED ({error})")?;
                }
            }
        }
        writeln!(
            out,
            "  ────────────────────────────────────────────────────────────"
        )?;
        if last_ok {
            failed |= external_comparisons(&mut out, &directory, &archive, total)?;
        }
    } else {
        writeln!(
            out,
            "  Benchmarking {} file(s), {}\n",
            inputs.len(),
            format_size(total)
        )?;
        writeln!(
            out,
            "  {:<7} {:>12} {:>10} {:>10} {:>10}",
            "Level", "Compressed", "Ratio", "%", "Speed"
        )?;
        writeln!(
            out,
            "  ─────────────────────────────────────────────────────────"
        )?;
        for level in 1..=9 {
            match compress_archive(&archive, &inputs, &metadata, options(level, None)?) {
                Ok((size, elapsed)) => {
                    let ratio = if total == 0 || size == 0 {
                        1.0
                    } else {
                        total as f64 / size as f64
                    };
                    let percent = if total == 0 {
                        100.0
                    } else {
                        size as f64 / total as f64 * 100.0
                    };
                    writeln!(
                        out,
                        "  {level:<7} {:>12} {ratio:9.2}:1 {percent:9.1}% {:8.1} MB/s",
                        format_size(size),
                        total as f64 / elapsed / 1048576.0
                    )?;
                }
                Err(error) => {
                    failed = true;
                    writeln!(out, "  {level:<7} {:>12} ({error})", "FAILED")?;
                }
            }
        }
    }
    writeln!(out)?;
    drop(workspace_handle);
    workspace.finish()?;
    if failed {
        return Err(io::Error::other("one or more benchmarks failed"));
    }
    Ok(())
}
