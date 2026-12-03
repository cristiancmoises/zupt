// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private workspaces for plaintext input and atomic regular-file replacement.
use super::*;
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::PathBuf,
};

// The parent descriptor outlives the shared Stage, whose cleanup path uses it.
pub(super) struct Stage {
    _stage: zupt_format::extract::Stage,
    parent: File,
    pub payload: PathBuf,
}
fn pinned(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
impl Stage {
    pub fn new(parent_path: &Path) -> Result<Self> {
        Self::for_leaf(parent_path, b"")
    }
    fn for_leaf(parent_path: &Path, reserved: &[u8]) -> Result<Self> {
        let parent = File::open(parent_path.join("."))?;
        let stage = zupt_format::extract::Stage::new(&parent, reserved)?;
        let payload = stage.tree().join("data");
        Ok(Self {
            _stage: stage,
            parent,
            payload,
        })
    }
    pub fn create(&self) -> Result<File> {
        let f = OpenOptions::new()
            .mode(0o600)
            .read(true)
            .write(true)
            .create_new(true)
            .open(&self.payload)?;
        f.set_permissions(Permissions::from_mode(0o600))?;
        Ok(f)
    }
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
        .ok_or_else(|| invalid("output requires a filename"))?;
    if !destination
        .as_os_str()
        .as_bytes()
        .ends_with(leaf.as_bytes())
    {
        return Err(invalid("invalid output basename"));
    }
    let stage = Stage::for_leaf(parent, leaf.as_bytes())?;
    let mut output = stage.create()?;
    write(&mut output)?;
    output.flush()?;
    output.set_permissions(Permissions::from_mode(mode))?;
    output.sync_all()?;
    // A successful flush/sync does not exempt callers from delayed close errors.
    close(output)?;
    fs::rename(&stage.payload, pinned(&stage.parent).join(leaf))?;
    Ok(())
}
pub(super) fn close(file: File) -> Result<()> {
    use std::os::fd::IntoRawFd;
    if unsafe { libc::close(file.into_raw_fd()) } != 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}
