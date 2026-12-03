// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private scratch descriptors and atomic regular-file replacement.
use super::*;
use std::{
    ffi::CString,
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
};
use zupt_format::private_file::PrivateFile;

pub(super) fn scratch() -> Result<File> {
    let directory = File::open(std::env::temp_dir().join("."))?;
    Ok(PrivateFile::scratch(&directory)?)
}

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

pub(super) fn close(file: File) -> Result<()> {
    use std::os::fd::IntoRawFd;
    if unsafe { libc::close(file.into_raw_fd()) } != 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}
