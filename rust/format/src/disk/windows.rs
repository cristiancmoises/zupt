// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows regular disk images with handle-based alias checks and publication.
use crate::{
    password::{EncryptedBlocks, PasswordKeyring},
    store::restore_disk_blocks,
    writer::{
        disk_image_label, write_disk_image, write_disk_image_with_size, DiskEncryption,
        DiskImageSummary, WriteOptions,
    },
};
use std::{
    fs::File,
    io::{self, BufWriter, Read, Seek, Write},
    path::Path,
};
use zupt_linux_io::{
    file_identity, is_raw_device_namespace, open_raw_device, open_regular, replacement_state,
    scratch_file, FileDestination, FileIdentity, PublishMode,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputPolicy {
    CreateNew,
    ReplaceRegular,
    ReplaceArchiveEntry,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct Input {
    file: File,
    identity: FileIdentity,
    length: u64,
    modified: std::time::SystemTime,
}

impl Input {
    fn open(path: &Path, credential: Option<&FileIdentity>) -> io::Result<Self> {
        let file = open_regular(path)?;
        let identity = file_identity(&file)?;
        if credential == Some(&identity) {
            return Err(invalid("disk input and credential refer to the same file"));
        }
        let metadata = file.metadata()?;
        Ok(Self {
            file,
            identity,
            length: metadata.len(),
            modified: metadata.modified()?,
        })
    }

    fn verify(&self, path: &Path) -> io::Result<()> {
        let held = self.file.metadata()?;
        if self.length != held.len()
            || self.modified != held.modified()?
            || file_identity(&open_regular(path)?)? != self.identity
        {
            return Err(invalid("disk input changed while it was being read"));
        }
        Ok(())
    }
}

fn output_mode(
    target: &FileDestination,
    policy: OutputPolicy,
    input: Option<FileIdentity>,
    credential: Option<&FileIdentity>,
) -> io::Result<PublishMode> {
    let protected = |id: FileIdentity| Some(id) == input || credential == Some(&id);
    if policy == OutputPolicy::ReplaceArchiveEntry {
        return match target.existing_entry()? {
            Some(entry)
                if protected(entry.entry_identity())
                    || entry.referent_identity().is_some_and(protected) =>
            {
                Err(invalid(
                    "disk input, output, or credential refer to the same file",
                ))
            }
            Some(entry) => Ok(PublishMode::ReplaceEntry(entry)),
            None => Ok(PublishMode::CreateNew),
        };
    }
    match target.existing()? {
        Some(file) => {
            let id = file_identity(&file)?;
            if protected(id) {
                return Err(invalid(
                    "disk input, output, or credential refer to the same file",
                ));
            }
            if policy == OutputPolicy::CreateNew {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(PublishMode::Replace(replacement_state(&file)?))
        }
        None => Ok(PublishMode::CreateNew),
    }
}

pub fn backup(
    source: &Path,
    archive: &Path,
    options: WriteOptions,
    encryption: DiskEncryption<'_>,
    credential: Option<&FileIdentity>,
    policy: OutputPolicy,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<()> {
    if is_raw_device_namespace(source) {
        let destination = FileDestination::new(archive)?;
        let mode = output_mode(&destination, policy, None, credential)?;
        let mut input = open_raw_device(source)?;
        let name = source
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("disk-image.raw");
        let capacity = input.capacity();
        return destination.publish(mode, |output| {
            let mut output = BufWriter::new(output);
            let summary = write_disk_image_with_size(
                &mut output,
                &mut input,
                &disk_image_label(name),
                capacity,
                options,
                encryption,
                |device| device.verify_unchanged(),
            )?;
            output.flush()?;
            before_publish(summary.size)?;
            input.verify_unchanged()
        });
    }
    let mut input = Input::open(source, credential)?;
    let destination = FileDestination::new(archive)?;
    let mode = output_mode(&destination, policy, Some(input.identity), credential)?;
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("disk-image.raw");
    destination.publish(mode, |output| {
        let mut output = BufWriter::new(output);
        let summary = write_disk_image(
            &mut output,
            &mut input.file,
            &disk_image_label(name),
            options,
            encryption,
        )?;
        output.flush()?;
        before_publish(summary.size)?;
        input.verify(source)
    })
}

pub fn restore(
    archive: &Path,
    target: &Path,
    allow_legacy: bool,
    credential: Option<&FileIdentity>,
    policy: OutputPolicy,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<PasswordKeyring>>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    restore_with_blocks(
        archive,
        target,
        allow_legacy,
        credential,
        policy,
        |input| unlock(input).map(|key| key.map(PasswordKeyring::into_blocks)),
        before_publish,
    )
}

/// Restore from verified encrypted blocks, or a caller-trusted legacy source.
pub fn restore_with_blocks(
    archive: &Path,
    target: &Path,
    allow_legacy: bool,
    credential: Option<&FileIdentity>,
    policy: OutputPolicy,
    unlock: impl FnOnce(&mut File) -> io::Result<Option<EncryptedBlocks>>,
    before_publish: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<DiskImageSummary> {
    let mut input = Input::open(archive, credential)?;
    let destination = FileDestination::new(target)?;
    let mode = output_mode(&destination, policy, Some(input.identity), credential)?;
    let temp = std::env::var_os("ZUPT_TMPDIR")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let mut snapshot = scratch_file(&temp)?;
    let copied = io::copy(&mut (&mut input.file).take(input.length), &mut snapshot)?;
    if copied != input.length {
        return Err(invalid(
            "disk archive changed while copying restore snapshot",
        ));
    }
    input.verify(archive)?;
    snapshot.rewind()?;
    if crate::read_metadata(&mut snapshot)?.flags & 64 == 0 {
        return Err(invalid("archive does not contain a disk image"));
    }
    let key = unlock(&mut snapshot)?;
    destination.publish(mode, |output| {
        let mut output = BufWriter::new(output);
        let summary = restore_disk_blocks(&mut snapshot, &mut output, allow_legacy, key.as_ref())?;
        output.flush()?;
        before_publish(summary.size)?;
        input.verify(archive)?;
        Ok(summary)
    })
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;
