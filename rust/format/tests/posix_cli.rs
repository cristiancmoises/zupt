// SPDX-License-Identifier: AGPL-3.0-or-later
//! Public extraction and regular disk-image commands on Linux and macOS.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use zupt_format::writer::{self, Compression, Layout, StoreInput, WriteOptions};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent = fs::canonicalize(std::env::temp_dir())?;
        loop {
            let path = parent.join(format!(
                "zupt-posix-cli-{}-{}",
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
fn extract_selects_posix_output_and_preserves_conflicting_members() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let source = fixture.0.join("source");
    fs::write(&source, b"verified data")?;
    let input = StoreInput {
        name: "sub/ação.bin".into(),
        path: source,
    };
    writer::write_with_options(
        &mut File::create(fixture.0.join("archive"))?,
        &[input],
        None,
        WriteOptions {
            block_size: 4096,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        },
    )?;
    let target = fixture.0.join("target");
    fs::create_dir(&target)?;
    symlink(&target, fixture.0.join("selected"))?;
    let output = zupt(&fixture.0, &["x", "-v", "-o", "selected/new", "archive"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("Extracted 1 file(s)"));
    assert_eq!(fs::read(target.join("new/sub/ação.bin"))?, b"verified data");

    let output = zupt(&target, &["extract", "../archive"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let existing = target.join("sub/ação.bin");
    fs::write(&existing, b"existing")?;
    assert!(!zupt(&target, &["extract", "../archive"])?.status.success());
    assert_eq!(fs::read(existing)?, b"existing");
    Ok(())
}

#[test]
fn regular_disk_cli_roundtrips_and_rejects_credential_aliases_before_publishing() -> io::Result<()>
{
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    fs::write(root.join("image.raw"), b"disk contents\0including binary")?;
    let output = zupt(
        root,
        &["disk", "backup", "--store", "backup.zupt", "image.raw"],
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(root.join("restored"), b"replace this image")?;
    let restored = zupt(root, &["disk", "restore", "backup.zupt", "restored"])?;
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(
        fs::read(root.join("restored"))?,
        fs::read(root.join("image.raw"))?
    );

    File::create(root.join("credential"))?.write_all(b"test credential\n")?;
    symlink("credential", root.join("alias.zupt"))?;
    let error = zupt(
        root,
        &[
            "disk",
            "backup",
            "--pass-file",
            "credential",
            "alias.zupt",
            "image.raw",
        ],
    )?;
    assert!(!error.status.success());
    assert!(fs::symlink_metadata(root.join("alias.zupt"))?
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(root.join("credential"))?, b"test credential\n");
    fs::write(root.join("damaged.zupt"), b"truncated")?;
    assert!(
        !zupt(root, &["disk", "restore", "damaged.zupt", "restored"])?
            .status
            .success()
    );
    assert_eq!(
        fs::read(root.join("restored"))?,
        fs::read(root.join("image.raw"))?
    );
    Ok(())
}
