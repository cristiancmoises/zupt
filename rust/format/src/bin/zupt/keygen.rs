// SPDX-License-Identifier: AGPL-3.0-or-later
//! Publish recipient keys with no-replace semantics and private permissions.
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use zupt_format::pq::{Mode, RecipientKey};

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut output = None;
    let mut input = None;
    let mut public = false;
    let mut mode = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-o" | "--output") if output.is_none() => {
                output = Some(args.next().ok_or_else(super::usage)?);
            }
            Some("-k" | "--key") if input.is_none() => {
                input = Some(args.next().ok_or_else(super::usage)?);
            }
            Some("--pub") if !public => public = true,
            Some("--pq-only" | "--pqonly") if mode.is_none() => mode = Some(Mode::PqOnly),
            Some("--sdk" | "--pq-sdk") if mode.is_none() => mode = Some(Mode::Sdk),
            Some("--box" | "--pq-box") if mode.is_none() => mode = Some(Mode::PqBox),
            _ => return Err(super::usage()),
        }
    }
    if public != input.is_some() {
        return Err(super::usage());
    }
    let output = PathBuf::from(output.ok_or_else(super::usage)?);
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let leaf = output.file_name().ok_or_else(super::usage)?;
    if !output
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(leaf.as_encoded_bytes())
        || matches!(leaf.as_encoded_bytes(), b"." | b"..")
    {
        return Err(super::usage());
    }
    let directory = File::open(parent.join("."))?;
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let destination = pinned.join(leaf);
    let mode = mode.unwrap_or(Mode::Hybrid);
    let companion = if matches!(mode, Mode::Sdk | Mode::PqBox) && !public {
        let mut name = leaf.to_owned();
        name.push(".pub");
        Some(pinned.join(name))
    } else {
        None
    };
    for path in std::iter::once(&destination).chain(companion.iter()) {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "key output already exists",
                ))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err),
        }
    }
    let key = if let Some(input) = input {
        RecipientKey::read(File::open(input)?, mode, true)?
    } else {
        RecipientKey::generate(mode)?
    };
    let (temporary, mut file) = super::compress::temporary(&directory, leaf)?;
    // Private keys must remain readable by their owner under a restrictive umask.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    if public {
        file.write_all(&key.public_bytes()?)?;
    } else {
        key.write_private(&mut file)?;
    }
    file.sync_all()?;
    // Stage and flush both key outputs before publishing either path.
    let staged_public = if let Some(companion) = &companion {
        let (stage, mut public_file) = super::compress::temporary(
            &directory,
            companion.file_name().ok_or_else(super::usage)?,
        )?;
        public_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        public_file.write_all(&key.public_bytes()?)?;
        public_file.sync_all()?;
        Some(stage)
    } else {
        None
    };
    temporary.publish_new(&destination)?;
    if let Some((stage, companion)) = staged_public.as_ref().zip(companion.as_ref()) {
        // Two paths cannot be installed atomically. Preserve the recoverable
        // private key if another process claims the public path after preflight.
        stage.publish_new(companion).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("private key created; companion public key publication failed: {err}"),
            )
        })?;
    }
    drop(temporary);
    let _ = directory.sync_all();
    Ok(())
}
