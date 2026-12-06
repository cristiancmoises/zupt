// SPDX-License-Identifier: AGPL-3.0-or-later
//! Decode one bounded authenticated package for differential format tests.
#![forbid(unsafe_code)]
use std::{
    fs::File,
    io::{self, Read, Write},
};
use zeroize::Zeroizing;
use zupt_format::password::{authenticate, BlockHeader};

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err(io::Error::other("archive, frame and sequence required"));
    }
    let sequence = args[2]
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("invalid sequence"))?;
    let mut password = Zeroizing::new(Vec::new());
    io::stdin().take(256).read_to_end(&mut password)?;
    let keyring = authenticate(&mut File::open(&args[0])?, &password, 600_000)?;
    let mut frame = Vec::new();
    File::open(&args[1])?
        .take(1_048_577)
        .read_to_end(&mut frame)?;
    if !(29..=1_048_576).contains(&frame.len()) {
        return Err(io::Error::other("invalid fixture frame"));
    }
    let header = BlockHeader {
        kind: frame[0],
        codec: u16::from_le_bytes(frame[1..3].try_into().unwrap()),
        flags: u16::from_le_bytes(frame[3..5].try_into().unwrap()),
        raw_size: u64::from_le_bytes(frame[5..13].try_into().unwrap()),
        stored_size: u64::from_le_bytes(frame[13..21].try_into().unwrap()),
        checksum: u64::from_le_bytes(frame[21..29].try_into().unwrap()),
    };
    let (_, plain) =
        keyring.decrypt_block_with_checksum(&header, sequence, &frame[29..], 1_048_576)?;
    io::stdout().lock().write_all(&plain)
}
