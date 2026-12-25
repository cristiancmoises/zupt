// SPDX-License-Identifier: AGPL-3.0-or-later
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/bench.rs"]
mod bench;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/bench_workspace.rs"]
mod bench_workspace;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/compress.rs"]
mod compress;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/disk.rs"]
mod disk;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/extract.rs"]
mod extract;
#[path = "zupt/info.rs"]
mod info;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/keygen.rs"]
mod keygen;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "zupt/writer_args.rs"]
mod writer_args;

#[path = "zupt/credentials.rs"]
mod credentials;
#[path = "zupt/reporting.rs"]
mod reporting;
#[path = "zupt/vault.rs"]
mod vault;

use std::{
    env,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zupt_format::{index::read_index_with_policy, test_archive};

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: zupt {list|test} [--pass-file FILE|--pass-fd FD|--password-prompt|--pq KEY|--pq-only KEY|--pq-sdk KEY|--pq-box KEY] [-v] [--allow-legacy-no-ait] ARCHIVE, zupt info ARCHIVE, zupt compress [-t THREADS] [--pass-file FILE|--pass-fd FD|--password-prompt|--pq KEY|--pq-only KEY|--pq-sdk KEY|--pq-box KEY] [--kdf argon2id|pbkdf2] [--fast|--lzhp|--store] [--solid] [--dedup] [--comment TEXT|--comment-file FILE] ARCHIVE FILE_OR_DIR..., zupt keygen [--pq-only|--sdk|--box] [--pub -k PRIVATE_KEY] -o NEW_KEY, zupt disk backup [OPTIONS] ARCHIVE IMAGE_OR_DEVICE, zupt disk restore [OPTIONS] ARCHIVE IMAGE_OR_DEVICE, or zupt extract [-t THREADS] [--pass-file FILE|--pass-fd FD|--password-prompt|--pq KEY|--pq-only KEY|--pq-sdk KEY|--pq-box KEY] [--allow-legacy-no-ait] [-o DIR] ARCHIVE",
    )
}

fn run() -> io::Result<bool> {
    let mut args = env::args_os().skip(1).peekable();
    let command = args.next().ok_or_else(usage)?;
    let listing = match command.to_str() {
        Some("help" | "--help" | "-h") => {
            return reporting::help(io::stderr().lock()).map(|()| true);
        }
        Some("version" | "--version" | "-V") => {
            return reporting::version(io::stdout().lock()).map(|()| true);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("bench" | "b") => return bench::run(args).map(|()| true),
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("compress" | "c") => return compress::run(args).map(|()| true),
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("disk") => return disk::run(args).map(|()| true),
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("extract" | "x") => return extract::run(args).map(|()| true),
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("keygen") => return keygen::run(args).map(|()| true),
        Some("vault") => return vault::run(args).map(|()| true),
        Some("info" | "i") => return info::run(args.next()),
        Some("test" | "t") => false,
        Some("list" | "l") => true,
        _ => {
            let command = command.to_string_lossy();
            eprintln!(
                "Unknown command '{}'. Run 'zupt help'.",
                command.escape_debug()
            );
            return Ok(false);
        }
    };
    let mut path = None;
    let mut verbose = false;
    let mut allow_legacy = false;
    let mut password_source = None;
    let mut recipient = None;
    while let Some(arg) = args.next() {
        if credentials::is_option(&arg) {
            if password_source.is_some() || recipient.is_some() {
                return Err(usage());
            }
            password_source = Some(credentials::Source::parse(&arg, &mut args)?);
        } else if let Some(mode) = recipient_mode(&arg) {
            if recipient.is_some() || password_source.is_some() {
                return Err(usage());
            }
            recipient = Some((args.next().ok_or_else(usage)?, mode));
        } else if arg == "-v" || arg == "--verbose" {
            verbose = true;
        } else if arg == "--allow-legacy-no-ait" {
            allow_legacy = true;
        } else if arg.as_encoded_bytes().starts_with(b"-") || path.is_some() {
            return Err(usage());
        } else {
            path = Some(PathBuf::from(arg));
        }
    }
    let path = path.ok_or_else(usage)?;
    let mut archive = File::open(&path)?;
    let key = archive_key(&mut archive, password_source, recipient, verbose)?;
    if listing {
        list(&mut archive, &path, allow_legacy, key.as_ref())?;
        return Ok(true);
    }
    let report = |path: &str, status: io::Result<()>| match status {
        Ok(()) if verbose => eprintln!("  OK: {path}"),
        Err(err) => eprintln!("  FAIL: {path} ({})", diagnostic(&err)),
        _ => {}
    };
    let result = match key {
        Some(key) => key.test_archive(&mut archive, report)?,
        None => test_archive(&mut archive, allow_legacy, report)?,
    };
    warn_legacy_disk(result.legacy_disk_integrity);
    if result.legacy_without_trailer {
        eprintln!("Warning: legacy archive has no integrity trailer");
    }
    println!(
        "  Test: {} passed, {} failed ({} files)",
        result.passed,
        result.failed,
        result.passed + result.failed
    );
    Ok(result.failed == 0)
}

fn archive_key(
    archive: &mut File,
    password: Option<credentials::Source>,
    recipient: Option<(std::ffi::OsString, zupt_format::pq::Mode)>,
    verbose: bool,
) -> io::Result<Option<zupt_format::password::PasswordKeyring>> {
    let key = if let Some((path, mode)) = recipient {
        let recipient = zupt_format::pq::RecipientKey::read(
            credentials::open_credential_file(Path::new(&path))?,
            mode,
            true,
        )?;
        zupt_format::password::authenticate_recipient(archive, &recipient)
    } else if let Some(source) = password {
        let password = source.resolve(false)?.password;
        if zupt_format::read_metadata(archive)?.flags & 1 == 0 {
            return Ok(None);
        }
        zupt_format::password::authenticate_with_limits(
            archive,
            &password,
            zupt_format::password::KdfLimits::STANDARD,
        )
    } else {
        return Ok(None);
    };

    key.map(Some).inspect_err(|err| {
        if verbose
            && matches!(
                archive_error(err),
                Some(zupt_format::ArchiveError::MetadataAuthentication)
            )
        {
            eprintln!("Error: archive-integrity-trailer (top-MAC) verification failed.");
        }
    })
}

fn archive_error(err: &io::Error) -> Option<&zupt_format::ArchiveError> {
    err.get_ref()?.downcast_ref()
}

fn diagnostic(err: &io::Error) -> String {
    use zupt_format::ArchiveError;
    match archive_error(err) {
        Some(ArchiveError::MetadataAuthentication | ArchiveError::BlockAuthentication | ArchiveError::RecipientAuthentication(_)) =>
            "Authentication failed (wrong key, wrong password, or tampered archive).".into(),
        Some(ArchiveError::PlaintextChecksum) =>
            format!("Archive is corrupt: {err}. The archive header or footer has been corrupted or tampered with."),
        Some(ArchiveError::MalformedMetadata(_)) => format!("Archive is corrupt: {err}"),
        Some(ArchiveError::UnsafeMemberName) => format!("rejected unsafe path ({err})"),
        _ => err.to_string(),
    }
}

fn warn_legacy_disk(integrity: zupt_format::LegacyDiskIntegrity) {
    if integrity.unauthenticated_index_and_refs {
        eprintln!("Warning: legacy disk index and deduplication references are unauthenticated");
    }
    if integrity.missing_content_hash {
        eprintln!("Warning: legacy disk archive has no full-image content hash");
    }
}

fn recipient_mode(arg: &std::ffi::OsStr) -> Option<zupt_format::pq::Mode> {
    if arg == "--pq" {
        Some(zupt_format::pq::Mode::Hybrid1024)
    } else if arg == "--pq-box" {
        Some(zupt_format::pq::Mode::PqBox)
    } else if arg == "--pq-sdk" {
        Some(zupt_format::pq::Mode::Sdk)
    } else if arg == "--pq-only" {
        Some(zupt_format::pq::Mode::PqOnly1024)
    } else {
        None
    }
}

// Retain the C CLI's binary units and decimal precision.
fn format_size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", bytes as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.2} GB", bytes as f64 / 1_073_741_824.0),
    }
}

fn write_row(out: &mut impl Write, name: &str, original: u64, compressed: u64) -> io::Result<()> {
    let ratio = if original == 0 {
        100.0
    } else {
        compressed as f64 / original as f64 * 100.0
    };
    // printf pads UTF-8 paths by byte length.
    let pad = 50usize.saturating_sub(name.len());
    writeln!(
        out,
        " {name}{:pad$} {:>12.15} {:>12.15}  {ratio:5.1}%",
        "",
        format_size(original),
        format_size(compressed)
    )
}

fn list(
    archive: &mut File,
    path: &Path,
    allow_legacy: bool,
    key: Option<&zupt_format::password::PasswordKeyring>,
) -> io::Result<()> {
    let plain;
    let (meta, entries) = match key {
        Some(key)
            if key
                .metadata()
                .legacy_disk_integrity()
                .unauthenticated_index_and_refs =>
        {
            (
                key.metadata(),
                key.read_unverified_legacy_disk_index(archive)?,
            )
        }
        Some(key) => (key.metadata(), key.read_index(archive)?),
        None => {
            plain = read_index_with_policy(archive, allow_legacy)?;
            (&plain.0, plain.1)
        }
    };
    warn_legacy_disk(meta.legacy_disk_integrity());
    if meta.integrity_trailer.is_none() {
        eprintln!("Warning: explicitly accepting a trusted legacy archive without\n         an archive-integrity trailer; metadata is unauthenticated.");
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    write!(out, "\n ZUPT archive: ")?;
    out.write_all(path.as_os_str().as_encoded_bytes())?;
    write!(
        out,
        "\n Format: v1.{} | Blocks: {}",
        meta.minor_version, meta.total_blocks
    )?;
    for (flag, label) in [(1, "Encrypted"), (8, "PQ"), (128, "Dedup"), (64, "Disk")] {
        if meta.flags & flag != 0 {
            write!(out, " | {label}")?;
        }
    }
    writeln!(
        out,
        "\n\n {:<50} {:>12} {:>12}  Ratio",
        "Path", "Original", "Compressed"
    )?;
    const RULE: &str = "--------------------------------------------------------------------------------------------";
    writeln!(out, " {RULE}")?;
    let mut original = 0_u64;
    let mut compressed = 0_u64;
    for entry in &entries {
        write_row(
            &mut out,
            &entry.path,
            entry.original_size,
            entry.compressed_size,
        )?;
        original = original.wrapping_add(entry.original_size);
        compressed = compressed.wrapping_add(entry.compressed_size);
    }
    writeln!(out, " {RULE}")?;
    write_row(&mut out, "TOTAL", original, compressed)?;
    writeln!(out, " {} file(s)\n", entries.len())?;
    out.flush()
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {}", diagnostic(&err));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_size;

    #[test]
    fn sizes_follow_reference_unit_boundaries() {
        for (size, expected) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KB"),
            (1_048_575, "1024.0 KB"),
            (1_048_576, "1.0 MB"),
            (1_073_741_823, "1024.0 MB"),
            (1_073_741_824, "1.00 GB"),
        ] {
            assert_eq!(format_size(size), expected);
        }
    }
}
