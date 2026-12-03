// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux compression CLI. Pin the output directory while creating and publishing the archive.
#[path = "collect.rs"]
pub(super) mod collect;

use super::credentials::{Material, Selection};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufWriter, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use zupt_format::{
    password::PasswordKdf,
    writer::{
        write_with_password, write_with_recipient, write_with_threads, Compression, Layout,
        WriteOptions,
    },
    ArchiveComment,
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

pub(super) fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

struct ExistingOutput {
    entry: Metadata,
    target: Option<Metadata>,
}

fn existing(path: &Path) -> io::Result<Option<ExistingOutput>> {
    match fs::symlink_metadata(path) {
        Ok(entry) if entry.file_type().is_symlink() => {
            let target = match fs::metadata(path) {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            Ok(Some(ExistingOutput { entry, target }))
        }
        Ok(entry) if entry.is_file() => Ok(Some(ExistingOutput {
            target: Some(entry.clone()),
            entry,
        })),
        Ok(_) => Err(invalid("output must be a regular file or symlink")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// A staging pathname anchored to an open owner-only directory. Renaming
/// the directory's entry in the output parent cannot redirect publication.
pub(super) struct TempFile(zupt_format::extract::Stage);

impl TempFile {
    fn path(&self) -> PathBuf {
        self.0.tree().join("payload")
    }

    pub(super) fn publish_new(&self, destination: &Path) -> io::Result<()> {
        fs::hard_link(self.path(), destination)
    }

    fn replace(&self, destination: &Path) -> io::Result<()> {
        fs::rename(self.path(), destination)
    }
}

pub(super) fn temporary(parent: &File, reserved: &OsStr) -> io::Result<(TempFile, File)> {
    let staged = TempFile(zupt_format::extract::Stage::new(
        parent,
        reserved.as_encoded_bytes(),
    )?);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staged.path())?;
    Ok((staged, file))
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
    pub(super) threads: usize,
    force: bool,
    pub(super) verbose: bool,
}

pub(super) fn writer_args(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    disk: bool,
) -> io::Result<WriterArgs> {
    let mut compression = default_compression();
    let mut force = false;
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
            Some("--verbose" | "-v") => verbose = true,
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
            Some("--force" | "-y") => force = true,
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
        threads,
        force,
        verbose,
    })
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.peekable();
    let WriterArgs {
        options,
        credential,
        kdf,
        threads,
        force,
        verbose,
    } = writer_args(&mut args, false)?;
    let output = PathBuf::from(
        args.next()
            .ok_or_else(|| invalid("missing output archive"))?,
    );
    let mut roots = Vec::new();
    let mut literal = false;
    for arg in args {
        if !literal && arg == "--" {
            literal = true;
            continue;
        }
        if !literal && arg.as_encoded_bytes().starts_with(b"-") {
            return Err(invalid("compress options must precede the output archive"));
        }
        roots.push(PathBuf::from(arg));
    }
    if roots.is_empty() {
        return Err(invalid("missing input files"));
    }
    let (material, credential_identity) = match credential {
        Some(selection) => {
            let (material, identity) = selection.resolve(true)?;
            (Some(material), identity)
        }
        None => (None, None),
    };

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let leaf = output
        .file_name()
        .ok_or_else(|| invalid("invalid output archive name"))?;
    if !output
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(leaf.as_encoded_bytes())
    {
        return Err(invalid("invalid output archive name"));
    }
    let dir = File::open(parent.join("."))?;
    if !dir.metadata()?.is_dir() {
        return Err(invalid("invalid output directory"));
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let destination = pinned.join(leaf);
    let before = existing(&destination)?;
    let previous_target = before.as_ref().and_then(|output| output.target.as_ref());
    if credential_identity
        .as_ref()
        .zip(previous_target)
        .is_some_and(|(password, output)| same_inode(password, output))
    {
        return Err(invalid("output would overwrite the credential file"));
    }
    if before.is_some() && !force && !leaf.as_encoded_bytes().ends_with(b".zupt") {
        return Err(invalid(
            "existing output has no .zupt suffix; use --force to replace it",
        ));
    }
    let (inputs, metadata) = collect::files(roots, &dir.metadata()?, leaf, previous_target)?;
    let (temp, file) = temporary(&dir, leaf)?;
    let mut output = BufWriter::new(file);
    let codec = options.compression.name();
    let level = options.index_level;
    if verbose {
        for (input, info) in inputs.iter().zip(&metadata) {
            eprintln!("  {} ({})", input.name, super::format_size(info.len()));
        }
    }

    match material {
        Some(Material::Recipient(key)) => {
            write_with_recipient(&mut output, &inputs, Some(&metadata), options, &key)?;
        }
        Some(Material::Password(password)) => {
            let algorithm = match kdf {
                PasswordKdf::Argon2id => "Argon2id",
                PasswordKdf::Pbkdf2 => "PBKDF2-SHA256",
            };
            let _ = writeln!(
                io::stderr().lock(),
                "  Deriving encryption key ({algorithm})..."
            );
            write_with_password(
                &mut output,
                &inputs,
                Some(&metadata),
                options,
                &password,
                kdf,
            )?;
        }
        None => {
            write_with_threads(&mut output, &inputs, Some(&metadata), options, threads)?;
        }
    }
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);
    if let Some(original) = &before {
        if !existing(&destination)?.is_some_and(|now| same_inode(&now.entry, &original.entry)) {
            return Err(invalid("destination changed while writing archive"));
        }
    }
    // An unsuffixed output that appears during compression still needs --force.
    // For .zupt outputs the last complete archive wins, as for the C CLI.
    if before.is_none() && !force && !leaf.as_encoded_bytes().ends_with(b".zupt") {
        temp.publish_new(&destination)?;
    } else {
        temp.replace(&destination)?;
    }
    drop(temp);
    // Publication succeeded; some filesystems do not support directory fsync.
    let _ = dir.sync_all();
    let _ = writeln!(
        io::stderr().lock(),
        "  Codec:        {codec} (level {level})"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishing_uses_the_pinned_stage_after_its_parent_entry_is_renamed() -> io::Result<()> {
        let sandbox = zupt_format::extract::Stage::new(&File::open(std::env::temp_dir())?, b"")?;
        let root = sandbox.tree();
        let directory = File::open(&root)?;
        let (staged, mut file) = temporary(&directory, OsStr::new("result.zupt"))?;
        file.write_all(b"verified archive bytes")?;
        file.sync_all()?;
        drop(file);

        let shell = fs::read_dir(&root)?.next().unwrap()?.path();
        assert_eq!(shell.metadata()?.mode() & 0o777, 0o700);
        fs::rename(&shell, root.join("relocated"))?;
        fs::create_dir(&shell)?;
        fs::write(shell.join("unrelated"), b"keep")?;
        let result = root.join("result.zupt");
        staged.replace(&result)?;
        drop(staged);
        assert_eq!(fs::read(result)?, b"verified archive bytes");
        assert_eq!(fs::read(shell.join("unrelated"))?, b"keep");
        Ok(())
    }
}
