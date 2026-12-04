// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authenticate fixed PBKDF2 metadata. Password bytes arrive on standard input.
#![forbid(unsafe_code)]
use std::{
    fs::File,
    io::{self, Read},
};
use zeroize::Zeroizing;

fn main() -> io::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("archive required"))?;
    let mut password = Zeroizing::new([0; 256]);
    let mut length = 0;
    let mut input = io::stdin().lock();
    while length < password.len() {
        let read = input.read(&mut password[length..])?;
        if read == 0 {
            break;
        }
        length += read;
    }
    zupt_format::password::authenticate_metadata(
        &mut File::open(path)?,
        &password[..length],
        600_000,
    )?;
    println!("Fixed metadata authenticated");
    Ok(())
}
