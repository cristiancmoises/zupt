// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{ffi::OsString, fs::File, io};

use super::{archive_key, credentials::Source, recipient_mode};

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, "invalid vault arguments");
    let mode = args.next().ok_or_else(usage)?;
    let credential = args.next().ok_or_else(usage)?;
    let path = args.next().ok_or_else(usage)?;
    if args.next().is_some() {
        return Err(usage());
    }
    let (password, recipient) = if mode == "--pass-fd" && credential == "0" {
        (Some(Source::VaultStdin), None)
    } else {
        (
            None,
            Some((credential, recipient_mode(&mode).ok_or_else(usage)?)),
        )
    };
    let mut archive = File::open(path)?;
    let key = archive_key(&mut archive, password, recipient, false)?
        .ok_or_else(|| io::Error::other("vault requires an authenticated encrypted archive"))?;
    // Write directly to the pipe. The process-global stdout line buffer could
    // retain a copy of a partial line of member data after a flush.
    #[cfg(unix)]
    let output = {
        use std::os::fd::AsFd;
        File::from(io::stdout().as_fd().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    let output = {
        use std::os::windows::io::AsHandle;
        File::from(io::stdout().as_handle().try_clone_to_owned()?)
    };
    #[cfg(not(any(unix, windows)))]
    let output = io::stdout().lock();
    zupt_format::store::serve_vault(&mut archive, &key, io::stdin().lock(), output)
}
