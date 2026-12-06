// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{
    env,
    fs::File,
    io::{self, Write},
};

pub fn print_member(
    usage_text: &'static str,
    read: fn(&mut File, &str, usize) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, usage_text);
    let archive = args.next().ok_or_else(usage)?;
    let member = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or_else(usage)?;
    if args.next().is_some() {
        return Err(usage());
    }
    let bytes = read(&mut File::open(archive)?, &member, 256 * 1024 * 1024)?;
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()
}
