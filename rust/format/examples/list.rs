// SPDX-License-Identifier: AGPL-3.0-or-later
//! List archive paths and their original/compressed byte counts in archive order.
#![forbid(unsafe_code)]
use std::{
    env,
    fs::File,
    io::{self, Write},
};
use zupt_format::index::read_index;

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let first = args.next();
    let legacy = first.as_deref() == Some(std::ffi::OsStr::new("--allow-legacy-no-ait"));
    let path = (if legacy { args.next() } else { first })
        .filter(|_| args.next().is_none())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: list [--allow-legacy-no-ait] ARCHIVE",
            )
        })?;
    let mut file = File::open(path)?;
    let entries = if legacy {
        zupt_format::index::read_trusted_legacy_index(&mut file)?
    } else {
        read_index(&mut file)?
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    for entry in entries {
        writeln!(
            out,
            "{}\t{}\t{}",
            entry.original_size, entry.compressed_size, entry.path
        )?;
    }
    out.flush()
}
