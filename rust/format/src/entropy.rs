// SPDX-License-Identifier: AGPL-3.0-or-later
//! A reader for the operating system's cryptographic random bytes.
use std::io;

#[cfg(unix)]
pub(crate) type OsEntropy = std::fs::File;

#[cfg(not(unix))]
pub(crate) struct OsEntropy;

pub(crate) fn open() -> io::Result<OsEntropy> {
    #[cfg(unix)]
    {
        OsEntropy::open("/dev/urandom")
    }
    #[cfg(windows)]
    {
        Ok(OsEntropy)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(not(unix))]
impl io::Read for OsEntropy {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            zupt_linux_io::fill_random(output)?;
            Ok(output.len())
        }
        #[cfg(not(windows))]
        {
            let _ = output;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}
