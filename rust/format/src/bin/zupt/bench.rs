// SPDX-License-Identifier: AGPL-3.0-or-later
//! Archive benchmarks in a pinned private workspace, with streaming codec I/O.
use super::{bench_workspace::Workspace, compress, format_size, writer_args::writer_args};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata},
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zupt_format::store::restore_with_policy;
use zupt_format::writer::{DiskEncryption, WriteOptions};
#[cfg(target_os = "macos")]
use zupt_linux_io::posix;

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

fn corpus(workspace: &Workspace) -> io::Result<Vec<PathBuf>> {
    workspace.check()?;
    let root = workspace.path().to_path_buf();
    let mut text = BufWriter::new(sample_file(workspace, c"text.txt")?);
    for i in 0..15000 {
        writeln!(
            text,
            "The quick brown fox jumps over the lazy dog. Line {i} value {}.",
            i * 17 % 997
        )?;
    }
    text.flush()?;
    let mut json = BufWriter::new(sample_file(workspace, c"data.json")?);
    for i in 0..12000 {
        writeln!(
            json,
            "{{\"id\":{i},\"name\":\"user_{i}\",\"score\":{}}}",
            i * 31 % 1000
        )?;
    }
    json.flush()?;
    let mut csv = BufWriter::new(sample_file(workspace, c"records.csv")?);
    writeln!(csv, "id,name,score")?;
    for i in 0..14000 {
        writeln!(csv, "{i},user_{i},{}", i * 17 % 100)?;
    }
    csv.flush()?;
    let mut random_output = sample_file(workspace, c"random.bin")?;
    #[cfg(unix)]
    {
        let mut random = File::open("/dev/urandom")?.take(262144);
        if io::copy(&mut random, &mut random_output)? != 262144 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short random corpus read",
            ));
        }
    }
    #[cfg(windows)]
    {
        let mut bytes = vec![0; 262144];
        zupt_linux_io::fill_random(&mut bytes)?;
        random_output.write_all(&bytes)?;
    }
    workspace.check()?;
    Ok(["text.txt", "data.json", "records.csv", "random.bin"]
        .into_iter()
        .map(|name| root.join(name))
        .collect())
}

fn sample_file(workspace: &Workspace, name: &std::ffi::CStr) -> io::Result<File> {
    #[cfg(unix)]
    {
        let file = zupt_linux_io::posix::create_file(workspace.directory(), name, 0o600)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        #[cfg(target_os = "macos")]
        zupt_linux_io::posix::check_private_acl(&file)?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        let name = name
            .to_str()
            .map_err(|_| invalid("benchmark filename must be UTF-8"))?;
        zupt_linux_io::create_private_file(workspace.directory(), OsStr::new(name))
    }
}

fn scratch_file(workspace: &Workspace) -> io::Result<File> {
    #[cfg(unix)]
    {
        zupt_format::private_file::PrivateFile::scratch(workspace.directory())
    }
    #[cfg(windows)]
    {
        zupt_linux_io::scratch_file_in(workspace.directory())
    }
}

fn compress_archive(
    workspace: &Workspace,
    inputs: &compress::Inputs,
    metadata: &[Metadata],
    options: WriteOptions,
) -> io::Result<(File, u64, f64)> {
    workspace.check()?;
    let started = Instant::now();
    let mut archive = scratch_file(workspace)?;
    inputs.write(&mut archive, metadata, options, 1, DiskEncryption::Plain)?;
    archive.flush()?;
    let length = archive.metadata()?.len();
    archive.rewind()?;
    workspace.check()?;
    Ok((archive, length, started.elapsed().as_secs_f64().max(0.001)))
}

fn extract_archive(archive: &mut File, workspace: &Workspace, attempt: usize) -> io::Result<f64> {
    #[cfg(any(target_os = "linux", windows))]
    let _ = attempt;
    workspace.check()?;
    archive.rewind()?;
    let started = Instant::now();
    #[cfg(target_os = "linux")]
    let stage = zupt_format::extract::Stage::new(workspace.directory(), b"unused")?;
    #[cfg(target_os = "linux")]
    restore_with_policy(
        archive,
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
    #[cfg(windows)]
    let elapsed = {
        restore_with_policy(
            archive,
            |_| scratch_file(workspace).map(BufWriter::new),
            1,
            false,
        )?;
        started.elapsed().as_secs_f64().max(0.001)
    };
    #[cfg(target_os = "linux")]
    let elapsed = {
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        stage.finish()?;
        elapsed
    };
    #[cfg(target_os = "macos")]
    let elapsed = {
        let destination = workspace.path().join(format!("extract-{attempt:02}"));
        zupt_format::extract::extract_to_selected_dir(
            archive,
            &destination,
            zupt_format::extract::ExtractOptions {
                threads: 1,
                allow_legacy: false,
                key: None,
                max_decompressed: 0,
            },
            |_| Ok(()),
        )?;
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        workspace.check()?;
        let pinned = zupt_format::private_file::open_directory(&destination)?;
        if !same_workspace_entry(&destination, &pinned)? {
            return Err(io::Error::other("benchmark extraction destination changed"));
        }
        remove_workspace_child(workspace, &destination)?;
        elapsed
    };
    workspace.check()?;
    Ok(elapsed)
}

#[cfg(target_os = "macos")]
fn same_workspace_entry(path: &Path, file: &File) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let current = fs::symlink_metadata(path)?;
    let opened = file.metadata()?;
    Ok(current.dev() == opened.dev() && current.ino() == opened.ino())
}

#[cfg(target_os = "macos")]
fn same_posix_entry(entry: &libc::stat, metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    entry.st_dev == metadata.dev() as libc::dev_t
        && entry.st_ino == metadata.ino() as libc::ino_t
        && entry.st_mode & libc::S_IFMT == metadata.mode() as libc::mode_t & libc::S_IFMT
}

#[cfg(target_os = "macos")]
fn remove_workspace_contents(directory: &File) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    for name in zupt_linux_io::posix::directory_entries(directory)? {
        let name = CString::new(name.as_bytes())?;
        let entry = posix::stat(directory, &name)?;
        if entry.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let child = posix::pin_private_dir(directory, &name)?;
            if !same_posix_entry(&entry, &child.metadata()?) {
                return Err(io::Error::other("benchmark child changed during cleanup"));
            }
            remove_workspace_contents(&child)?;
            let current = posix::stat(directory, &name)?;
            if !same_posix_entry(&entry, &child.metadata()?)
                || !same_posix_entry(&current, &child.metadata()?)
            {
                return Err(io::Error::other("benchmark child changed before cleanup"));
            }
            posix::remove(directory, &name, true)?;
        } else {
            posix::remove(directory, &name, false)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_workspace_child(workspace: &Workspace, path: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let name = path
        .file_name()
        .ok_or_else(|| invalid("invalid benchmark extraction directory"))?;
    let name = CString::new(name.as_bytes())?;
    let parent = workspace.directory();
    let entry = zupt_linux_io::posix::stat(parent, &name)?;
    if entry.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(invalid("benchmark extraction output is not a directory"));
    }
    let pinned = zupt_linux_io::posix::pin_private_dir(parent, &name)?;
    if !same_posix_entry(&entry, &pinned.metadata()?) || !same_workspace_entry(path, &pinned)? {
        return Err(io::Error::other("benchmark extraction destination changed"));
    }
    remove_workspace_contents(&pinned)?;
    let current = zupt_linux_io::posix::stat(parent, &name)?;
    if !same_posix_entry(&current, &pinned.metadata()?) {
        return Err(io::Error::other("benchmark extraction destination changed"));
    }
    zupt_linux_io::posix::remove(parent, &name, true)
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
    workspace: &Workspace,
    archive: &mut File,
    total: u64,
) -> io::Result<bool> {
    workspace.check()?;
    archive.rewind()?;
    let mut joined = scratch_file(workspace)?;
    // Decode the last verified archive rather than reopening mutable source paths.
    restore_with_policy(archive, |_| joined.try_clone(), 1, false)?;
    joined.rewind()?;
    let mut failed = false;
    for (label, program, flags) in [
        ("gzip -6", "gzip", &["-6", "-c"][..]),
        ("lz4", "lz4", &["-c"][..]),
        ("zstd -1", "zstd", &["-1", "-c"][..]),
        ("zstd -7", "zstd", &["-7", "-c"][..]),
    ] {
        let result = (|| {
            joined.rewind()?;
            let mut compressed = scratch_file(workspace)?;
            let Some(csec) =
                external(program, flags, joined.try_clone()?, compressed.try_clone()?)?
            else {
                return Ok(None);
            };
            let size = compressed.metadata()?.len();
            compressed.rewind()?;
            let mut decoded = scratch_file(workspace)?;
            let dsec = external(
                program,
                &["-d", "-c"],
                compressed.try_clone()?,
                decoded.try_clone()?,
            )?
            .ok_or_else(|| io::Error::other("external decoder disappeared"))?;
            joined.rewind()?;
            decoded.rewind()?;
            if !identical(joined.try_clone()?, decoded.try_clone()?)? {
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
    workspace.check()?;
    Ok(failed)
}

fn benchmark_inputs(
    workspace: &Workspace,
    roots: Vec<PathBuf>,
) -> io::Result<(compress::Inputs, Vec<Metadata>)> {
    let roots = if roots.is_empty() {
        let generated = corpus(workspace)?;
        #[cfg(windows)]
        return compress::collect::workspace_files(
            workspace.directory(),
            workspace.path(),
            generated,
        );
        #[cfg(unix)]
        generated
    } else {
        roots
    };
    #[cfg(unix)]
    let parent = workspace.directory().metadata()?;
    #[cfg(windows)]
    let parent = zupt_linux_io::file_identity(workspace.directory())?;
    compress::collect::files(roots, &parent, OsStr::new("comparison.zupt"), None)
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.peekable();
    let compare = args.peek().is_some_and(|a| a == "--compare");
    if compare {
        args.next();
    }
    let roots: Vec<PathBuf> = args.map(PathBuf::from).collect();
    if roots.is_empty() && !compare {
        return Err(invalid("bench requires <files/dirs...> or --compare"));
    }
    let workspace = Workspace::new()?;
    workspace.check()?;
    let (inputs, metadata) = benchmark_inputs(&workspace, roots)?;
    workspace.check()?;
    let total = metadata.iter().try_fold(0u64, |sum, meta| {
        sum.checked_add(meta.len())
            .ok_or_else(|| invalid("benchmark input size overflows"))
    })?;
    let mut out = io::stderr().lock();
    writeln!(out, "zupt {} (Rust migration)", env!("CARGO_PKG_VERSION"))?;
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
        let mut last_archive = None;
        for (attempt, (name, codec, level)) in [
            ("VaptVupt UF", "--vv", 1),
            ("VaptVupt BAL", "--vv", 5),
            ("VaptVupt EXT", "--vv", 9),
            ("ZUPT-LZHP", "--lzhp", 7),
            ("ZUPT-LZ", "--fast", 5),
        ]
        .into_iter()
        .enumerate()
        {
            #[cfg(target_os = "linux")]
            let _ = attempt;
            last_ok = false;
            match compress_archive(&workspace, &inputs, &metadata, options(level, Some(codec))?) {
                Ok((mut archive, size, csec)) => {
                    match extract_archive(&mut archive, &workspace, attempt) {
                        Ok(dsec) => {
                            last_ok = true;
                            comparison_row(&mut out, name, total, size, csec, dsec)?;
                            last_archive = Some(archive);
                        }
                        Err(error) => {
                            failed = true;
                            writeln!(out, "  {name:<20}  EXTRACT FAILED ({error})")?;
                        }
                    }
                }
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
            failed |= external_comparisons(
                &mut out,
                &workspace,
                last_archive
                    .as_mut()
                    .expect("last successful comparison archive"),
                total,
            )?;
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
            match compress_archive(&workspace, &inputs, &metadata, options(level, None)?) {
                Ok((_archive, size, elapsed)) => {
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
    drop(inputs);
    drop(metadata);
    workspace.finish()?;
    if failed {
        return Err(io::Error::other("one or more benchmarks failed"));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn scratch_file_remains_usable_until_last_handle_closes_then_disappears() -> io::Result<()> {
        let workspace = Workspace::new().expect("create and pin private benchmark workspace");
        let mut file = scratch_file(&workspace).expect("create delete-on-close benchmark scratch");
        file.write_all(b"temporary benchmark bytes")
            .expect("write benchmark scratch");
        let mut duplicate = file.try_clone().expect("duplicate scratch handle");
        drop(file);

        duplicate
            .rewind()
            .expect("rewind duplicated scratch handle");
        let mut bytes = Vec::new();
        duplicate
            .read_to_end(&mut bytes)
            .expect("read duplicated scratch handle");
        assert_eq!(bytes, b"temporary benchmark bytes");
        drop(duplicate);

        let mut names = Vec::new();
        zupt_linux_io::visit_directory_entries(workspace.directory(), |name| {
            names.push(name);
            Ok(())
        })
        .expect("enumerate pinned workspace after scratch close");
        assert!(
            names.is_empty(),
            "closed scratch file remained in workspace"
        );
        workspace
            .finish()
            .expect("clean and remove pinned benchmark workspace");
        Ok(())
    }

    #[test]
    fn generated_corpus_is_readable_while_workspace_denies_rename() -> io::Result<()> {
        let workspace = Workspace::new().expect("create and pin private benchmark workspace");
        let other = workspace.path().with_extension("moved");
        assert!(!other.try_exists()?);
        assert!(std::fs::rename(workspace.path(), &other).is_err());
        assert!(!other.try_exists()?);
        let (inputs, metadata) = benchmark_inputs(&workspace, Vec::new())
            .expect("create and pin generated benchmark corpus");
        assert_eq!(inputs.len(), 4);
        let (mut archive, _, _) =
            compress_archive(&workspace, &inputs, &metadata, options(1, Some("--store"))?)
                .expect("write benchmark archive to a new scratch handle");
        let restored = restore_with_policy(&mut archive, |_| Ok(io::sink()), 1, false)
            .expect("read and verify benchmark archive from scratch");
        assert_eq!(restored.files, 4);
        drop(archive);
        drop(inputs);
        workspace
            .finish()
            .expect("clean and remove pinned benchmark workspace");
        Ok(())
    }
}
