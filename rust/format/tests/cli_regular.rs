// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exercise the command-line file and inherited-descriptor interfaces on supported hosts.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};
use zupt_format::writer::{self, Compression, DiskEncryption, Layout, WriteOptions};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent = std::env::temp_dir();
        #[cfg(windows)]
        let pinned = zupt_linux_io::open_existing_directory(&parent)?;
        loop {
            let leaf = format!(
                "zupt-cli-regular-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let directory = parent.join(&leaf);
            #[cfg(unix)]
            let create = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&directory)
            };
            #[cfg(windows)]
            let create = zupt_linux_io::create_private_directory(&pinned, leaf.as_ref()).map(drop);
            match create {
                Ok(()) => return Ok(Self(directory)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(directory: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zupt"));
    cmd.current_dir(directory).args(args);
    cmd
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn info_displays_creation_time_in_the_process_timezone() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let mut header = [0u8; 64];
    header[..8].copy_from_slice(b"ZUPT\x1a\0\x01\x06");
    for (nanos, timezone, expected) in [
        (946_684_800_123_456_789u64, "UTC0", "2000-01-01 00:00:00"),
        (946_684_800_123_456_789u64, "EST5", "1999-12-31 19:00:00"),
        (0, "UTC0", "unknown"),
    ] {
        header[12..20].copy_from_slice(&nanos.to_le_bytes());
        fs::write(fixture.0.join("header.zupt"), header)?;
        let output = command(&fixture.0, &["info", "header.zupt"])
            .env("TZ", timezone)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{output:?}");
        assert!(
            stdout
                .lines()
                .any(|line| line.trim() == format!("Created:       {expected}")),
            "{stdout}"
        );
    }
    Ok(())
}

#[test]
fn extract_cli_checks_an_existing_tree_and_late_corruption() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    let payload = b"verified input";
    {
        let mut file = File::create(root.join("archive"))?;
        writer::write_single_reader(
            &mut file,
            "nested/ação",
            payload.len() as u64,
            &mut payload.as_slice(),
            WriteOptions {
                block_size: 4096,
                compression: Compression::Store,
                layout: Layout::Flat,
                index_level: 7,
                comment: Default::default(),
            },
            1,
            DiskEncryption::Plain,
        )?;
    }
    fs::create_dir(root.join("output"))?;
    fs::write(root.join("output/unrelated"), b"preserve")?;
    success(command(root, &["x", "-o", "output", "archive"]).output()?);
    assert_eq!(fs::read(root.join("output/nested/ação"))?, payload);
    fs::write(root.join("output/nested/ação"), b"existing")?;
    assert!(!command(root, &["x", "-o", "output", "archive"])
        .output()?
        .status
        .success());
    assert_eq!(fs::read(root.join("output/nested/ação"))?, b"existing");
    assert_eq!(fs::read(root.join("output/unrelated"))?, b"preserve");
    let mut corrupt = fs::read(root.join("archive"))?;
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(root.join("corrupt"), corrupt)?;
    assert!(!command(root, &["x", "-o", "new", "corrupt"])
        .output()?
        .status
        .success());
    assert!(!root.join("new").exists());
    #[cfg(windows)]
    {
        // Native C rejects reparse points anywhere in an extraction output root.
        // Use a junction so this fixture does not require symbolic-link privileges.
        fs::create_dir(root.join("outside"))?;
        success(
            Command::new("cmd.exe")
                .current_dir(root)
                .args(["/d", "/c", "mklink", "/J", "junction", "outside"])
                .output()?,
        );
        let rejected = command(root, &["extract", "-o", "junction/missing", "archive"]).output()?;
        assert!(!rejected.status.success());
        fs::write(root.join("source-image"), b"regular disk")?;
        let backup = command(
            root,
            &[
                "disk",
                "backup",
                "--store",
                "junction/backup",
                "source-image",
            ],
        )
        .output()?;
        assert!(!backup.status.success());
        assert_eq!(fs::read_dir(root.join("outside"))?.count(), 0);
    }
    Ok(())
}

#[test]
fn disk_backup_reads_an_inherited_pipe_and_restore_requires_its_password() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    let payload = b"disk payload\0including NUL";
    fs::write(root.join("image.raw"), payload)?;
    let mut child = command(
        root,
        &[
            "disk",
            "backup",
            "--store",
            "--pass-fd",
            "0",
            "disk.zupt",
            "image.raw",
        ],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"test password for pipe\n")?;
    success(child.wait_with_output()?);
    fs::write(root.join("password"), b"test password for pipe\n")?;
    fs::write(root.join("wrong"), b"incorrect\n")?;
    fs::write(root.join("restored.raw"), b"preserve first")?;
    let failed = command(
        root,
        &[
            "disk",
            "restore",
            "--pass-file",
            "wrong",
            "disk.zupt",
            "restored.raw",
        ],
    )
    .output()?;
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("test password for pipe"));
    assert_eq!(fs::read(root.join("restored.raw"))?, b"preserve first");
    success(
        command(
            root,
            &[
                "disk",
                "restore",
                "--pass-file",
                "password",
                "disk.zupt",
                "restored.raw",
            ],
        )
        .output()?,
    );
    assert_eq!(fs::read(root.join("restored.raw"))?, payload);
    for option in [&["--pass-fd", "2147483647"][..], &["--password-prompt"][..]] {
        let mut args = vec!["disk", "backup", "--store"];
        args.extend_from_slice(option);
        args.extend(["never.zupt", "image.raw"]);
        let failure = command(root, &args).stdin(Stdio::null()).output()?;
        assert!(failure.status.code().is_some() && !failure.status.success());
        assert!(!root.join("never.zupt").exists());
    }
    Ok(())
}

#[test]
fn archive_replaces_only_unrelated_links_and_restore_requires_a_single_link() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let root = &fixture.0;
    fs::write(root.join("image"), b"source")?;
    fs::write(root.join("unrelated"), b"untouched")?;
    fs::hard_link(root.join("unrelated"), root.join("archive"))?;
    success(command(root, &["disk", "backup", "--store", "archive", "image"]).output()?);
    assert_eq!(fs::read(root.join("unrelated"))?, b"untouched");
    fs::hard_link(root.join("image"), root.join("source-alias"))?;
    assert!(!command(
        root,
        &["disk", "backup", "--store", "source-alias", "image"]
    )
    .output()?
    .status
    .success());
    assert_eq!(fs::read(root.join("source-alias"))?, b"source");
    fs::write(root.join("password"), b"fixture password\n")?;
    fs::hard_link(root.join("password"), root.join("credential-alias"))?;
    assert!(!command(
        root,
        &[
            "disk",
            "backup",
            "--store",
            "--pass-file",
            "password",
            "credential-alias",
            "image"
        ]
    )
    .output()?
    .status
    .success());
    assert_eq!(
        fs::read(root.join("credential-alias"))?,
        b"fixture password\n"
    );
    fs::hard_link(root.join("unrelated"), root.join("restore"))?;
    assert!(!command(root, &["disk", "restore", "archive", "restore"])
        .output()?
        .status
        .success());
    assert_eq!(fs::read(root.join("restore"))?, b"untouched");
    assert_eq!(fs::read(root.join("unrelated"))?, b"untouched");
    Ok(())
}

#[path = "vault/mod.rs"]
mod vault;
