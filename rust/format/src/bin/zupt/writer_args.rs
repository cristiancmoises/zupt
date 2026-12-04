// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared archive writer option parsing for compression and disk-image commands.
use super::credentials::Selection;
use std::{ffi::OsString, fs::File, io};
use zupt_format::{
    password::PasswordKdf,
    writer::{Compression, Layout, WriteOptions},
    ArchiveComment,
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn default_compression() -> Compression {
    #[cfg(target_arch = "x86_64")]
    let use_vaptvupt = std::is_x86_feature_detected!("avx2");
    #[cfg(not(target_arch = "x86_64"))]
    let use_vaptvupt = cfg!(all(target_arch = "aarch64", target_feature = "neon"));
    if use_vaptvupt {
        Compression::VaptVupt
    } else {
        Compression::Lzhp { level: 7 }
    }
}

pub(super) struct WriterArgs {
    pub(super) options: WriteOptions,
    pub(super) credential: Option<Selection>,
    pub(super) kdf: PasswordKdf,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(super) threads: usize,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(super) force: bool,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(super) verbose: bool,
}

pub(super) fn writer_args(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    disk: bool,
) -> io::Result<WriterArgs> {
    let mut compression = default_compression();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mut force = false;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mut verbose = false;
    let mut comment = ArchiveComment::default();
    let mut layout = Layout::Flat;
    let mut dedup = false;
    let mut threads = 0;
    let mut block_size = None;
    let mut level = None;
    let mut credential = None;
    let mut kdf = None;
    while args
        .peek()
        .is_some_and(|a| a.as_encoded_bytes().starts_with(b"-"))
    {
        let arg = args.next().expect("peeked option");
        if Selection::take_option(&mut credential, &arg, args)? {
            continue;
        }
        match arg.to_str() {
            Some(
                "--solid" | "-S" | "--force" | "-y" | "--comment" | "-c" | "--comment-file"
                | "--fast" | "-f",
            ) if disk => {
                return Err(invalid("unsupported option for disk backup"));
            }
            Some("--kdf") => {
                if kdf.is_some() {
                    return Err(invalid("duplicate KDF option"));
                }
                kdf = Some(match args.next().as_deref().and_then(|arg| arg.to_str()) {
                    Some("pbkdf2") => PasswordKdf::Pbkdf2,
                    Some("argon2id" | "argon2") => PasswordKdf::Argon2id,
                    _ => return Err(invalid("expected --kdf pbkdf2 or argon2id")),
                });
            }
            Some("-c" | "--comment") => {
                let text = args.next().ok_or_else(|| invalid("missing comment text"))?;
                comment = ArchiveComment::from_bytes(text.as_encoded_bytes());
            }
            Some("--comment-file") => {
                let path = args.next().ok_or_else(|| invalid("missing comment file"))?;
                comment = ArchiveComment::from_reader(File::open(path)?)?;
            }
            Some("--verbose" | "-v") => {
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                {
                    verbose = true;
                }
            }
            Some("--solid" | "-S") => layout = Layout::Solid,
            Some("--dedup" | "-D") => dedup = true,
            Some("--fast" | "-f") => compression = Compression::Lz { level: 7 },
            Some("--lzhp") => compression = Compression::Lzhp { level: 7 },
            Some("--vv" | "--vaptvupt") => compression = Compression::VaptVupt,
            Some("--level" | "-l") => {
                let value = args
                    .next()
                    .and_then(|a| a.to_str()?.parse::<i32>().ok())
                    .ok_or_else(|| invalid("expected a numeric compression level"))?;
                level = Some(value.clamp(1, 9) as u8);
            }
            Some("--store" | "-s") => compression = Compression::Store,
            Some("--force" | "-y") => {
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                {
                    force = true;
                }
            }
            Some("--block" | "-b") => {
                block_size = Some(
                    args.next()
                        .and_then(|a| a.to_str()?.parse::<usize>().ok())
                        .ok_or_else(|| invalid("expected block size in bytes"))?
                        .clamp(65536, 256 << 20),
                );
            }
            Some("--threads" | "-t") => {
                threads = args
                    .next()
                    .and_then(|value| value.to_str()?.parse::<usize>().ok())
                    .ok_or_else(|| invalid("expected a nonnegative thread count"))?;
            }
            _ => return Err(invalid("unsupported option for the Rust writer")),
        }
    }
    // C gives solid layout precedence; dedup still selects the smaller default block size.
    if dedup && layout == Layout::Flat {
        layout = Layout::Dedup;
    }
    if disk && threads > 1 {
        return Err(invalid("disk backup supports a single compression thread"));
    }
    if kdf.is_some() && !matches!(credential, Some(Selection::Password(_))) {
        return Err(invalid("--kdf requires a password source"));
    }
    if threads > 1 && (layout != Layout::Flat || credential.is_some()) {
        eprintln!(
            "  Note: solid, deduplicated and encrypted archives use single-threaded compression"
        );
    }
    let level = level.unwrap_or(7);
    compression = match compression {
        Compression::Lz { .. } => Compression::Lz { level },
        Compression::Lzh { .. } => Compression::Lzh { level },
        Compression::Lzhp { .. } => Compression::Lzhp { level },
        Compression::VaptVupt | Compression::VaptVuptLevel { .. } => {
            Compression::VaptVuptLevel { level }
        }
        Compression::Store => Compression::Store,
    };
    let block_size = block_size.unwrap_or(match level {
        _ if disk => 4 << 20,
        1..=2 => 128 << 10,
        _ if dedup => 256 << 10,
        3..=4 => 1 << 20,
        5..=6 => 2 << 20,
        7 => 4 << 20,
        _ => 8 << 20,
    });
    Ok(WriterArgs {
        options: WriteOptions {
            block_size,
            compression,
            layout,
            index_level: level,
            comment,
        },
        credential,
        kdf: kdf.unwrap_or(PasswordKdf::Argon2id),
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        threads,
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        force,
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        verbose,
    })
}
