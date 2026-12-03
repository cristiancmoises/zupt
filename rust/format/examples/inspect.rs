// SPDX-License-Identifier: AGPL-3.0-or-later
//! Structural inspection only. No archive content is authenticated or extracted.
#![forbid(unsafe_code)]

use std::{env, fs::File, io, process::ExitCode};
use zupt_format::{inspect_metadata, MetadataIntegrity};

fn inspect() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "usage: inspect ARCHIVE"))?;
    let (meta, integrity) = inspect_metadata(&mut File::open(path)?)?;
    println!("format=1.{}", meta.minor_version);
    println!("blocks={}", meta.total_blocks);
    println!("flags={}", meta.flags);
    println!("trailer_present={}", meta.integrity_trailer.is_some());
    let status = match integrity {
        MetadataIntegrity::PlaintextChecksumMatched => "metadata_xxh64_match",
        MetadataIntegrity::EncryptedUnverified => "encrypted_unverified",
        MetadataIntegrity::TrailerAbsent => "no_trailer",
    };
    println!("integrity={status}");
    Ok(())
}

fn main() -> ExitCode {
    match inspect() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
