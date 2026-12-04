// SPDX-License-Identifier: AGPL-3.0-or-later
//! Publish recipient keys with no-replace semantics and private permissions.
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};
use zupt_format::pq::{keyfile::KeyDestination, Mode, RecipientKey};

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut output = None;
    let mut input = None;
    let mut public = false;
    let mut mode = None;
    let mut legacy = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-o" | "--output") if output.is_none() => {
                output = Some(args.next().ok_or_else(super::usage)?);
            }
            Some("-k" | "--key") if input.is_none() => {
                input = Some(args.next().ok_or_else(super::usage)?);
            }
            Some("--pub") if !public => public = true,
            Some("--ml-kem-768") if !legacy => legacy = true,
            Some("--pq-only" | "--pqonly") if mode.is_none() => mode = Some(Mode::PqOnly1024),
            Some("--sdk" | "--pq-sdk") if mode.is_none() => mode = Some(Mode::Sdk),
            Some("--box" | "--pq-box") if mode.is_none() => mode = Some(Mode::PqBox),
            _ => return Err(super::usage()),
        }
    }
    if public != input.is_some() {
        return Err(super::usage());
    }
    let output = PathBuf::from(output.ok_or_else(super::usage)?);
    let mode = mode.unwrap_or(Mode::Hybrid1024);
    let mode = if legacy {
        match mode {
            Mode::Hybrid1024 => Mode::Hybrid,
            Mode::PqOnly1024 => Mode::PqOnly,
            _ => return Err(super::usage()),
        }
    } else {
        mode
    };
    let destination = KeyDestination::new(&output, mode, public)?;
    let key = if let Some(input) = input {
        RecipientKey::read(
            super::credentials::open_credential_file(Path::new(&input))?,
            mode,
            true,
        )?
    } else {
        RecipientKey::generate(mode)?
    };
    destination.save(&key)
}
