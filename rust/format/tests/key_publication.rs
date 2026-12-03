// SPDX-License-Identifier: AGPL-3.0-or-later
//! CLI publication permissions and no-replace behavior on POSIX filesystems.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir();
        for _ in 0..32 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos();
            let path = root.join(format!(
                "zupt-key-publication-{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create fixture: {error}"),
            }
        }
        panic!("could not allocate unique fixture directory")
    }

    fn path(&self, leaf: &str) -> PathBuf {
        self.0.join(leaf)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn zupt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zupt"))
}

fn run(args: &[&str], cwd: &Path) -> Output {
    zupt()
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run zupt")
}

fn assert_private_file(path: &Path) {
    let metadata = fs::metadata(path).expect("published key file");
    assert!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o600,
            "{}",
            path.display()
        );
    }
    assert!(metadata.len() > 0, "{} is empty", path.display());
}

#[test]
fn generate_and_reexport_all_key_modes_with_private_permissions() {
    let fixture = Fixture::new();
    for (label, mode) in [
        ("hybrid", None),
        ("pq-only", Some("--pq-only")),
        ("sdk", Some("--sdk")),
        ("box", Some("--box")),
    ] {
        let private = fixture.path(&format!("{label}.key"));
        let public = fixture.path(&format!("{label}.pub"));
        let mut generate = vec!["keygen"];
        if let Some(mode) = mode {
            generate.push(mode);
        }
        generate.extend(["-o", private.to_str().unwrap()]);
        let result = run(&generate, &fixture.0);
        assert!(result.status.success(), "generation failed: {:?}", result);
        assert_private_file(&private);
        if matches!(mode, Some("--sdk" | "--box")) {
            assert_private_file(&fixture.path(&format!("{label}.key.pub")));
        }

        let mut export = vec!["keygen"];
        if let Some(mode) = mode {
            export.push(mode);
        }
        export.extend([
            "--pub",
            "-k",
            private.to_str().unwrap(),
            "-o",
            public.to_str().unwrap(),
        ]);
        let result = run(&export, &fixture.0);
        assert!(
            result.status.success(),
            "public re-export failed: {:?}",
            result
        );
        assert_private_file(&public);
        if matches!(mode, Some("--sdk" | "--box")) {
            assert_eq!(
                fs::read(fixture.path(&format!("{label}.key.pub"))).unwrap(),
                fs::read(&public).unwrap(),
                "companion and public re-export differ for {label}"
            );
        }
    }
}

#[test]
fn restrictive_umask_still_publishes_private_files_as_0600() {
    let fixture = Fixture::new();
    // A child-only umask avoids mutating process-global state in the test runner.
    let private = fixture.path("restricted.key");
    let result = Command::new("sh")
        .args(["-c", "umask 0777; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_zupt"))
        .args(["keygen", "--pq-only", "-o"])
        .arg(&private)
        .current_dir(&fixture.0)
        .output()
        .expect("run keygen with restrictive umask");
    assert!(
        result.status.success(),
        "restricted-umask generation failed: {:?}",
        result
    );
    assert_private_file(&private);
}

#[test]
fn box_companion_is_private_and_collisions_preserve_peers() {
    let fixture = Fixture::new();
    let private = fixture.path("box.key");
    let result = run(
        &["keygen", "--box", "-o", private.to_str().unwrap()],
        &fixture.0,
    );
    assert!(
        result.status.success(),
        "box generation failed: {:?}",
        result
    );
    assert_private_file(&private);
    assert_private_file(&fixture.path("box.key.pub"));

    let peer = fixture.path("unrelated.txt");
    fs::write(&peer, b"keep this peer").unwrap();
    let occupied = fixture.path("occupied.key");
    let occupied_public = fixture.path("occupied.key.pub");
    fs::write(&occupied_public, b"existing public peer").unwrap();
    let result = run(
        &["keygen", "--box", "-o", occupied.to_str().unwrap()],
        &fixture.0,
    );
    assert!(
        !result.status.success(),
        "companion collision unexpectedly succeeded"
    );
    assert!(
        !occupied.exists(),
        "partial private key published before companion collision"
    );
    assert_eq!(fs::read(&occupied_public).unwrap(), b"existing public peer");
    assert_eq!(fs::read(&peer).unwrap(), b"keep this peer");

    let existing = fixture.path("existing.key");
    let existing_public = fixture.path("existing.key.pub");
    fs::write(&existing, b"existing private peer").unwrap();
    let result = run(
        &["keygen", "--box", "-o", existing.to_str().unwrap()],
        &fixture.0,
    );
    assert!(
        !result.status.success(),
        "primary collision unexpectedly succeeded"
    );
    assert_eq!(fs::read(&existing).unwrap(), b"existing private peer");
    assert!(
        !existing_public.exists(),
        "companion published despite primary collision"
    );
    assert_eq!(fs::read(&peer).unwrap(), b"keep this peer");
}

#[test]
fn selected_parent_rename_keeps_publication_anchored_to_open_directory() {
    use zupt_format::pq::{keyfile::KeyDestination, Mode, RecipientKey};

    let fixture = Fixture::new();
    let selected = fixture.path("selected");
    let moved = fixture.path("moved");
    fs::create_dir(&selected).unwrap();
    let destination =
        KeyDestination::new(&selected.join("renamed.key"), Mode::Hybrid, false).unwrap();

    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    let key = RecipientKey::generate(Mode::Hybrid).unwrap();
    destination.save(&key).unwrap();

    assert_private_file(&moved.join("renamed.key"));
    assert!(
        !selected.join("renamed.key").exists(),
        "publication followed the replaced parent path"
    );
}
