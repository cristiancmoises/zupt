// SPDX-License-Identifier: AGPL-3.0-or-later
//! Disk image CLI for the platform's supported regular-file backend.
use super::{
    credentials::{Material, Selection},
    writer_args::writer_args,
};
use std::{ffi::OsString, fs::Metadata, io, path::PathBuf};
use zupt_format::{
    disk::OutputPolicy,
    password::{authenticate_recipient, authenticate_with_limits, KdfLimits},
    writer::DiskEncryption,
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn credentials(
    selection: Option<Selection>,
    writing: bool,
) -> io::Result<(Option<Material>, Option<Metadata>)> {
    match selection {
        Some(selection) => {
            let (material, identity) = selection.resolve(writing)?;
            Ok((Some(material), identity))
        }
        None => Ok((None, None)),
    }
}

fn paths(mut args: impl Iterator<Item = OsString>) -> io::Result<(PathBuf, PathBuf)> {
    let archive = args
        .next()
        .ok_or_else(|| invalid("expected an archive and a file image or block device"))?;
    let image = args
        .next()
        .ok_or_else(|| invalid("expected an archive and a file image or block device"))?;
    if args.next().is_some() {
        return Err(invalid("expected exactly two disk command operands"));
    }
    Ok((archive.into(), image.into()))
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let action = args
        .next()
        .ok_or_else(|| invalid("expected disk backup or disk restore"))?;
    let mut args = args.peekable();
    if action == "backup" {
        let options = writer_args(&mut args, true)?;
        let (archive, image) = paths(args)?;
        let (material, identity) = credentials(options.credential, true)?;
        let encryption = match &material {
            None => DiskEncryption::Plain,
            Some(Material::Password(password)) => DiskEncryption::Password(password, options.kdf),
            Some(Material::Recipient(key)) => DiskEncryption::Recipient(key),
        };
        zupt_format::disk::backup(
            &image,
            &archive,
            options.options,
            encryption,
            identity.as_ref(),
            OutputPolicy::ReplaceArchiveEntry,
            |_| Ok(()),
        )?;
        eprintln!("  Backup complete");
        return Ok(());
    }
    if action != "restore" {
        return Err(invalid("expected disk backup or disk restore"));
    }
    let mut selection = None;
    let mut allow_legacy = false;
    while args
        .peek()
        .is_some_and(|o| o.as_encoded_bytes().starts_with(b"-"))
    {
        let option = args.next().expect("peeked option");
        if Selection::take_option(&mut selection, &option, &mut args)? {
            continue;
        }
        if option == "--allow-legacy-no-ait" {
            allow_legacy = true;
        } else {
            return Err(invalid("unsupported option for disk restore"));
        }
    }
    let (archive, image) = paths(args)?;
    let (material, identity) = credentials(selection, false)?;
    let result = zupt_format::disk::restore(
        &archive,
        &image,
        allow_legacy,
        identity.as_ref(),
        OutputPolicy::ReplaceRegular,
        |input| match &material {
            Some(Material::Password(password))
                if zupt_format::read_metadata(input)?.flags & 1 != 0 =>
            {
                authenticate_with_limits(input, password, KdfLimits::STANDARD).map(Some)
            }
            Some(Material::Recipient(recipient)) => {
                authenticate_recipient(input, recipient).map(Some)
            }
            _ => Ok(None),
        },
        |_| Ok(()),
    )?;
    if result.legacy_without_trailer {
        eprintln!("Warning: legacy disk archive has no integrity trailer");
    }
    super::warn_legacy_disk(result.legacy_disk_integrity);
    eprintln!("  Restore complete");
    Ok(())
}
