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
