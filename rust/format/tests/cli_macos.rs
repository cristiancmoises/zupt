// SPDX-License-Identifier: AGPL-3.0-or-later
//! macOS compression and benchmark CLI regressions.
#![cfg(target_os = "macos")]

use std::{
    fs, io,
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent = fs::canonicalize(std::env::temp_dir())?;
        loop {
            let path = parent.join(format!(
                "zupt-macos-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn zupt(cwd: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_zupt"))
        .current_dir(cwd)
        .args(args)
        .output()
}

#[test]
fn compression_roundtrip_and_rejects_symlink_members() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    fs::create_dir(root.join("nested"))?;
    fs::write(root.join("nested/payload"), b"macOS pinned writer payload")?;

    let output = zupt(root, &["compress", "--store", "archive.zupt", "nested"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::symlink_metadata(root.join("archive.zupt"))?.mode() & 0o777,
        0o600
    );

    let output = zupt(root, &["extract", "-o", "restored", "archive.zupt"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(root.join("restored/nested/payload"))?,
        b"macOS pinned writer payload"
    );

    symlink("payload", root.join("nested/linked"))?;
    let rejected = zupt(root, &["compress", "--store", "rejected.zupt", "nested"])?;
    assert!(!rejected.status.success());
    assert!(!root.join("rejected.zupt").exists());

    fs::write(root.join("same.zupt"), b"preserve this input")?;
    let rejected = zupt(
        root,
        &["compress", "--force", "--store", "same.zupt", "same.zupt"],
    )?;
    assert!(!rejected.status.success());
    assert_eq!(fs::read(root.join("same.zupt"))?, b"preserve this input");
    Ok(())
}

#[test]
fn benchmark_uses_and_cleans_its_selected_private_temp_directory() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    let temporary = root.join("tmp");
    fs::create_dir(&temporary)?;
    fs::write(
        root.join("payload"),
        b"small benchmark payload\n".repeat(32),
    )?;

    let output = Command::new(env!("CARGO_BIN_EXE_zupt"))
        .current_dir(root)
        .env("TMPDIR", &temporary)
        .env("PATH", "")
        .args(["bench", "--compare", "payload"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("Codec Comparison"));
    assert_eq!(
        fs::read_dir(temporary)?.count(),
        0,
        "benchmark leaked scratch files"
    );
    Ok(())
}
