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
pub(super) struct Destination {
    parent: File,
    leaf: CString,
}

#[cfg(unix)]
impl Destination {
    pub(super) fn new(destination: &Path) -> Result<Self> {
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
        let leaf = CString::new(leaf.as_encoded_bytes())
            .map_err(|_| invalid("invalid output basename"))?;
        Ok(Self { parent, leaf })
    }

    fn stage(&self, mode: u32, write: impl FnOnce(&mut File) -> Result<()>) -> Result<PrivateFile> {
        let stage = PrivateFile::new(&self.parent, self.leaf.to_bytes())?;
        let mut output = stage.file().try_clone()?;
        write(&mut output)?;
        output.flush()?;
        output.set_permissions(fs::Permissions::from_mode(mode))?;
        output.sync_all()?;
        // Surface delayed writer-close errors before exposing the completed file.
        close(output)?;
        Ok(stage)
    }

    #[cfg(feature = "full-sdk-fields")]
    pub(super) fn publish_new(self, data: &[u8]) -> Result<()> {
        let stage = self.stage(0o600, |file| Ok(file.write_all(data)?))?;
        Ok(stage.publish_new(&self.parent, &self.leaf)?)
    }
}

#[cfg(unix)]
pub(super) fn publish_file(
    destination: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let target = Destination::new(destination)?;
    let stage = target.stage(mode, write)?;
    #[cfg(feature = "full-sdk-fields")]
    {
        Ok(stage.publish_new(&target.parent, &target.leaf)?)
    }
    #[cfg(not(feature = "full-sdk-fields"))]
    {
        Ok(stage.publish_replace(&target.parent, &target.leaf, || {
            #[cfg(feature = "libvuptsdk-base")]
            match zupt_linux_io::posix::stat(&target.parent, &target.leaf) {
                Ok(entry) if entry.st_mode & libc::S_IFMT != libc::S_IFREG => {
                    return Err(io::Error::other("base key output must be a regular file"));
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            Ok(())
        })?)
    }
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
    use zupt_linux_io::{FileDestination, PublishMode};
    // Windows protects new key files with a caller-only DACL, including when
    // a prior leaf is a hard link or symlink. Its referent is never written.
    let destination = FileDestination::new(destination)?;
    #[cfg(feature = "full-sdk-fields")]
    let mode = PublishMode::CreateNew;
    #[cfg(not(feature = "full-sdk-fields"))]
    let mode = match destination.existing_entry()? {
        Some(entry)
            if cfg!(feature = "libvuptsdk-base")
                && entry.referent_identity() != Some(entry.entry_identity()) =>
        {
            return Err(Error::new(-3, "base key output must be a regular file"));
        }
        Some(entry) => PublishMode::ReplaceEntry(entry),
        None => PublishMode::CreateNew,
    };
    destination.publish(mode, |file| write(file).map_err(io::Error::other))?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn close(file: File) -> Result<()> {
    Ok(zupt_linux_io::close_file(file)?)
}

#[cfg(all(windows, feature = "full-sdk-fields"))]
pub(super) struct Destination(zupt_linux_io::FileDestination);

#[cfg(all(windows, feature = "full-sdk-fields"))]
impl Destination {
    pub(super) fn new(path: &Path) -> Result<Self> {
        Ok(Self(zupt_linux_io::FileDestination::new(path)?))
    }

    pub(super) fn publish_new(self, data: &[u8]) -> Result<()> {
        use std::io::Write;
        self.0
            .publish(zupt_linux_io::PublishMode::CreateNew, |file| {
                file.write_all(data)
            })?;
        Ok(())
    }
}
