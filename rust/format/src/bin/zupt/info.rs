// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::{path::Path, process::Command};
use zupt_format::info::read_info;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use zupt_linux_io::archive_local_time as local_time;

// Other targets that build the metadata reader may have a system date utility.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_time(nanoseconds: u64) -> Option<String> {
    let seconds = nanoseconds / 1_000_000_000;
    if seconds == 0 {
        return None;
    }
    let date = [
        "/run/current-system/profile/bin/date",
        "/usr/bin/date",
        "/bin/date",
    ]
    .iter()
    .map(Path::new)
    .find(|path| path.is_file())?;
    let (opt, epoch) = if cfg!(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        ("-r", seconds.to_string())
    } else {
        ("-d", format!("@{seconds}"))
    };
    let result = Command::new(date)
        .args([opt, &epoch, "+%Y-%m-%d %H:%M:%S"])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    Some(String::from_utf8(result.stdout).ok()?.trim_end().to_owned())
}

pub(super) fn run(path: Option<OsString>) -> io::Result<bool> {
    let Some(path) = path else {
        eprintln!("Error: info requires <archive.zupt>");
        return Ok(false);
    };
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(err) => {
            let message = err.to_string();
            let reason = message
                .rsplit_once(" (os error ")
                .map_or(message.as_str(), |(text, _)| text);
            let mut stderr = io::stderr().lock();
            write!(stderr, "Error: Cannot open '")?;
            stderr.write_all(path.as_encoded_bytes())?;
            writeln!(stderr, "': {reason}")?;
            return Ok(false);
        }
    };
    let info = match read_info(&mut file) {
        Ok(info) => info,
        Err(err) => {
            eprintln!("Error: {err}");
            return Ok(false);
        }
    };
    let hdr = info.header;
    let flags = hdr.flags;
    let encrypted = flags & 1 != 0;
    let mut out = io::BufWriter::new(io::stdout().lock());
    write!(out, "\n  Archive:       ")?;
    out.write_all(path.as_encoded_bytes())?;
    writeln!(
        out,
        "\n  Size:          {} ({} bytes)",
        super::format_size(info.size),
        info.size
    )?;
    writeln!(
        out,
        "  Format:        v{}.{}",
        hdr.major_version, hdr.minor_version
    )?;
    let mac = match (info.has_trailer, encrypted) {
        (false, _) => "no (v1.4 legacy)",
        (true, true) => "YES (HMAC-SHA256)",
        (true, false) => "YES (XXH64)",
    };
    writeln!(out, "  Top-MAC:       {mac}")?;
    write!(out, "  UUID:          ")?;
    for (i, byte) in hdr.archive_id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            write!(out, "-")?;
        }
        write!(out, "{byte:02x}")?;
    }
    writeln!(
        out,
        "\n  Created:       {}",
        local_time(hdr.creation_time)
            .as_deref()
            .unwrap_or("unknown")
    )?;
    if let Some(n) = info.blocks {
        writeln!(out, "  Blocks:        {n}")?;
    }
    writeln!(
        out,
        "  Encrypted:     {}",
        if encrypted { "YES" } else { "no" }
    )?;
    if flags & 8 != 0 {
        let mode = match info.encryption_type {
            Some(7) => "ML-KEM-1024 + X25519, hybrid",
            Some(8) => "ML-KEM-1024 only, no classical layer",
            Some(6) => "ML-KEM-768 only, no classical layer",
            Some(3) => "libvuptsdk SDK-v2 recipient envelope",
            Some(5) => "ML-KEM-768 + X25519, sealed box",
            _ => "ML-KEM-768 + X25519, hybrid",
        };
        writeln!(out, "  Post-quantum:  YES ({mode})")?;
    }
    for (flag, label) in [
        (2, "Solid:         YES"),
        (4, "Multithreaded: YES"),
        (128, "Dedup:         YES (block-level)"),
        (64, "Disk image:    YES"),
    ] {
        if flags & flag != 0 {
            writeln!(out, "  {label}")?;
        }
    }
    if hdr.comment_offset != 0 {
        writeln!(
            out,
            "  Comment:       present (use 'zupt extract' with the right key to read)"
        )?;
    }
    writeln!(out, "  Flags:         0x{flags:04X}\n")?;
    out.flush()?;
    Ok(true)
}
