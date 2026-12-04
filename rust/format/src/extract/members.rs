// SPDX-License-Identifier: AGPL-3.0-or-later
//! Verify archive members in private output files before permitting publication.
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
};

struct StagedFile(File);

impl Write for StagedFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

/// Restore a verified archive into a directory, publishing its staged tree only
/// after every member has passed archive integrity checks.
pub struct ExtractOptions<'a, K = crate::password::PasswordKeyring> {
    pub threads: usize,
    pub allow_legacy: bool,
    pub key: Option<&'a K>,
    pub max_decompressed: u64,
}

impl<'a> ExtractOptions<'a> {
    pub(crate) fn into_blocks(self) -> ExtractOptions<'a, crate::password::EncryptedBlocks> {
        ExtractOptions {
            threads: self.threads,
            key: self.key.map(|key| &**key),
            allow_legacy: self.allow_legacy,
            max_decompressed: self.max_decompressed,
        }
    }
}

pub(crate) fn restore(
    input: &mut (impl Read + Seek),
    options: ExtractOptions<'_, crate::password::EncryptedBlocks>,
    mut on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    mut on_progress: impl FnMut(u64, u64) -> io::Result<()>,
    mut create: impl FnMut(&crate::index::Entry) -> io::Result<File>,
) -> io::Result<crate::store::RestoreSummary> {
    let ExtractOptions {
        threads,
        allow_legacy,
        key,
        max_decompressed,
    } = options;
    let mut processed = 0u64;
    let open = |entry: &crate::index::Entry| {
        processed = processed.checked_add(entry.original_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "decompressed size overflow")
        })?;
        if max_decompressed != 0 && processed > max_decompressed {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "decompressed size exceeds limit",
            ));
        }
        on_member(entry)?;
        on_progress(processed, 0)?;
        create(entry).map(StagedFile)
    };
    let result = match key {
        Some(key) => crate::store::restore_with_blocks(input, open, key)?,
        None => crate::store::restore_with_policy(input, open, threads, allow_legacy)?,
    };
    on_progress(processed, processed)?;
    Ok(result)
}
