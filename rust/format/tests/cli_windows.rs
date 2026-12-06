// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows compression and benchmark CLI regressions.
#![cfg(windows)]

use std::{
    fs, io,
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
                "zupt-windows-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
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
fn compression_roundtrip_and_output_alias_rejection() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    fs::create_dir(root.join("nested"))?;
    fs::write(
        root.join("nested/payload"),
        b"Windows rooted writer payload",
    )?;

    let output = zupt(root, &["compress", "--store", "archive.zupt", "nested"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = zupt(root, &["extract", "-o", "restored", "archive.zupt"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(root.join("restored/nested/payload"))?,
        b"Windows rooted writer payload"
    );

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
fn benchmark_cleans_its_private_temp_workspace() -> io::Result<()> {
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
        .env("TEMP", &temporary)
        .env("TMP", &temporary)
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
        fs::read_dir(&temporary)?.count(),
        0,
        "benchmark leaked workspace entries"
    );
    Ok(())
}
