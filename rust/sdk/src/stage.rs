// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private scratch descriptors and atomic regular-file replacement.
use super::*;
use std::fs::File;
#[cfg(unix)]
use std::{ffi::CString, fs, io::Write, os::unix::fs::PermissionsExt};
#[cfg(unix)]
use zupt_format::private_file::PrivateFile;

#[cfg(unix)]
pub(super) fn scratch() -> Result<File> {
    let directory = File::open(std::env::temp_dir().join("."))?;
    Ok(PrivateFile::scratch(&directory)?)
}

#[cfg(unix)]
pub(super) fn publish_file(
    destination: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let leaf = destination
        .file_name()
        .filter(|leaf| {
            destination
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(leaf.as_encoded_bytes())
        })
        .ok_or_else(|| invalid("invalid output basename"))?;
    let parent = File::open(parent.join("."))?;
    let leaf =
        CString::new(leaf.as_encoded_bytes()).map_err(|_| invalid("invalid output basename"))?;
    let stage = PrivateFile::new(&parent, leaf.to_bytes())?;
    let mut output = stage.file().try_clone()?;
    write(&mut output)?;
    output.flush()?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    output.sync_all()?;
    // Surface delayed writer-close errors before exposing the completed file.
    close(output)?;
    Ok(stage.publish_replace(&parent, &leaf, || Ok(()))?)
}

#[cfg(unix)]
pub(super) fn close(file: File) -> Result<()> {
    use std::os::fd::IntoRawFd;
    if unsafe { libc::close(file.into_raw_fd()) } != 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
pub(super) fn scratch() -> Result<File> {
    Ok(zupt_linux_io::scratch_file(&std::env::temp_dir())?)
}

#[cfg(windows)]
pub(super) fn publish_file(
    destination: &Path,
    _mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    use zupt_linux_io::{replacement_state, FileDestination, PublishMode};
    // Windows protects new key files with a caller-only DACL, including when
    // an existing regular file is replaced. File modes apply on POSIX.
    let destination = FileDestination::new(destination)?;
    let mode = match destination.existing()? {
        Some(original) => PublishMode::Replace(replacement_state(&original)?),
        None => PublishMode::CreateNew,
    };
    destination.publish(mode, |file| write(file).map_err(io::Error::other))?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn close(file: File) -> Result<()> {
    Ok(zupt_linux_io::close_file(file)?)
}
