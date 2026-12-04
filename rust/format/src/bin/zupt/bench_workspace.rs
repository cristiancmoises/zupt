// SPDX-License-Identifier: AGPL-3.0-or-later
//! Checked benchmark workspace adapters.

#[cfg(target_os = "linux")]
pub(super) struct Workspace {
    stage: zupt_format::extract::Stage,
    directory: std::fs::File,
}

#[cfg(target_os = "linux")]
impl Workspace {
    pub(super) fn new() -> std::io::Result<Self> {
        let temporary = std::fs::canonicalize("/tmp")?;
        let parent = std::fs::File::open(temporary.join("."))?;
        let stage = zupt_format::extract::Stage::for_benchmark(&parent)?;
        let directory = std::fs::File::open(stage.tree().join("."))?;
        Ok(Self { stage, directory })
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        self.stage.tree()
    }

    pub(super) fn directory(&self) -> &std::fs::File {
        &self.directory
    }

    pub(super) fn check(&self) -> std::io::Result<()> {
        Ok(())
    }

    pub(super) fn finish(self) -> std::io::Result<()> {
        self.stage.finish()
    }
}

#[cfg(target_os = "macos")]
pub(super) type Workspace = zupt_format::private_file::BenchmarkWorkspace;

#[cfg(windows)]
pub(super) struct Workspace {
    parent: std::fs::File,
    path: std::path::PathBuf,
    directory: std::fs::File,
    identity: zupt_linux_io::FileIdentity,
    owned: bool,
}

#[cfg(windows)]
impl Workspace {
    pub(super) fn new() -> std::io::Result<Self> {
        let parent_path = std::env::temp_dir();
        let parent = zupt_linux_io::open_existing_directory(&parent_path)?;
        loop {
            let mut random = [0u8; 16];
            zupt_linux_io::fill_random(&mut random)?;
            let name = std::ffi::OsString::from(format!(
                "zupt-bench-{:032x}",
                u128::from_ne_bytes(random)
            ));
            let directory = match zupt_linux_io::create_private_directory(&parent, &name) {
                Ok(directory) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            };
            let identity = match zupt_linux_io::file_identity(&directory) {
                Ok(identity) => identity,
                Err(error) => {
                    let _ = zupt_linux_io::delete_by_handle(&directory);
                    return Err(error);
                }
            };
            let path = parent_path.join(&name);
            let workspace = Self {
                parent,
                path,
                directory,
                identity,
                owned: true,
            };
            workspace.check()?;
            return Ok(workspace);
        }
    }

    pub(super) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(super) fn directory(&self) -> &std::fs::File {
        &self.directory
    }

    pub(super) fn check(&self) -> std::io::Result<()> {
        // The create handle holds DELETE and denies delete sharing, so its leaf
        // cannot be renamed or replaced. A strict second open of that leaf
        // would conflict with our own DELETE access. Verify the pathname of
        // its parent and use the held directory for every workspace child.
        let parent_path = self
            .path
            .parent()
            .ok_or_else(|| std::io::Error::other("benchmark workspace has no parent directory"))?;
        let parent = zupt_linux_io::open_existing_directory(parent_path)?;
        if zupt_linux_io::file_identity(&parent)? != zupt_linux_io::file_identity(&self.parent)?
            || zupt_linux_io::file_identity(&self.directory)? != self.identity
        {
            return Err(std::io::Error::other("benchmark workspace path changed"));
        }
        Ok(())
    }

    fn clear(&self) -> std::io::Result<()> {
        clear_workspace_directory(&self.directory)
    }

    pub(super) fn finish(mut self) -> std::io::Result<()> {
        self.check()?;
        self.clear()?;
        self.check()?;
        zupt_linux_io::delete_by_handle(&self.directory)?;
        self.owned = false;
        Ok(())
    }
}

#[cfg(windows)]
fn clear_workspace_directory(directory: &std::fs::File) -> std::io::Result<()> {
    zupt_linux_io::visit_directory_entries(
        directory,
        |name| match zupt_linux_io::open_movable_child(directory, &name, true) {
            Ok(child) => {
                clear_workspace_directory(&child)?;
                zupt_linux_io::delete_by_handle(&child)
            }
            Err(directory_error) => {
                let child = zupt_linux_io::open_movable_child(directory, &name, false)
                    .map_err(|_| directory_error)?;
                zupt_linux_io::delete_by_handle(&child)
            }
        },
    )
}

#[cfg(windows)]
impl Drop for Workspace {
    fn drop(&mut self) {
        if self.owned && self.check().is_ok() && self.clear().is_ok() {
            let _ = zupt_linux_io::delete_by_handle(&self.directory);
        }
    }
}
