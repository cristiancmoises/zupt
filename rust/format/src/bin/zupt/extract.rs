// SPDX-License-Identifier: AGPL-3.0-or-later
//! Parse CLI credentials and delegate validated extraction to the format library.
use std::{ffi::OsString, fs::File, io, path::Path};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.peekable();
    let mut archive = None;
    let mut output = None;
    let mut verbose = false;
    let mut threads = 0;
    let mut allow_legacy = false;
    let mut password_source = None;
    let mut recipient_file = None;
    while let Some(arg) = args.next() {
        if arg == "-o" || arg == "--output" {
            if output.is_some() {
                return Err(invalid("duplicate output directory"));
            }
            output = Some(
                args.next()
                    .ok_or_else(|| invalid("missing output directory"))?,
            );
        } else if super::credentials::is_option(&arg) {
            if password_source.is_some() || recipient_file.is_some() {
                return Err(invalid("conflicting encryption credentials"));
            }
            password_source = Some(super::credentials::Source::parse(&arg, &mut args)?);
        } else if let Some(mode) = super::recipient_mode(&arg) {
            if recipient_file.is_some() || password_source.is_some() {
                return Err(invalid("conflicting encryption credentials"));
            }
            recipient_file = Some((
                args.next()
                    .ok_or_else(|| invalid("missing recipient key"))?,
                mode,
            ));
        } else if arg == "--allow-legacy-no-ait" {
            allow_legacy = true;
        } else if arg == "-t" || arg == "--threads" {
            threads = args
                .next()
                .and_then(|value| value.to_str()?.parse::<usize>().ok())
                .ok_or_else(|| invalid("expected a nonnegative thread count"))?;
        } else if arg == "-v" || arg == "--verbose" {
            verbose = true;
        } else if arg.as_encoded_bytes().starts_with(b"-") || archive.is_some() {
            return Err(invalid(
                "usage: zupt extract [-v] [-t THREADS] [--pass-file FILE|--pass-fd FD|--password-prompt|--pq KEY|--pq-only KEY|--pq-sdk KEY|--pq-box KEY] [--allow-legacy-no-ait] [-o DIR] ARCHIVE",
            ));
        } else {
            archive = Some(arg);
        }
    }

    let mut file = File::open(archive.ok_or_else(|| invalid("missing archive"))?)?;
    let key = super::archive_key(&mut file, password_source, recipient_file, verbose)?;

    let output = output.as_deref().map_or(Path::new("."), Path::new);
    let result = zupt_format::extract::extract_to_selected_dir(
        &mut file,
        output,
        zupt_format::extract::ExtractOptions {
            threads,
            allow_legacy,
            key: key.as_ref(),
            max_decompressed: 0,
        },
        |entry| {
            if verbose {
                eprintln!("  Restoring: {}", entry.path);
            }
            Ok(())
        },
    )
    .map_err(|err| match err.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::NotADirectory => io::Error::new(
            err.kind(),
            format!("cannot create extraction output: {err}"),
        ),
        _ => err,
    })?;
    super::warn_legacy_disk(result.legacy_disk_integrity);
    if result.legacy_without_trailer {
        eprintln!(
            "Warning: explicitly accepting a trusted legacy archive without\n         an archive-integrity trailer; metadata is unauthenticated."
        );
    }
    eprintln!("  Extracted {} file(s)", result.files);
    if !result.comment.as_bytes().is_empty() {
        eprintln!("\n  Comment: {}", result.comment);
    }
    Ok(())
}
