// SPDX-License-Identifier: AGPL-3.0-or-later
//! CLI publication permissions and no-replace behavior on supported filesystems.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::{
    fs,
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
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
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
    #[cfg(unix)]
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

#[cfg(unix)]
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
fn caller_can_encrypt_and_restore_with_keys_under_the_selected_parent() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.path("keystore")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("keystore", fixture.path("selected")).unwrap();
    #[cfg(windows)]
    {
        let junction = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j", "selected", "keystore"])
            .current_dir(&fixture.0)
            .output()
            .unwrap();
        assert!(junction.status.success(), "{junction:?}");
    }
    let checked = |args: &[&str]| {
        let result = run(args, &fixture.0);
        assert!(result.status.success(), "{result:?}");
    };
    fs::write(fixture.path("payload"), b"selected recipient input").unwrap();
    checked(&["keygen", "-o", "selected/recipient"]);
    checked(&[
        "keygen",
        "--pub",
        "-k",
        "selected/recipient",
        "-o",
        "selected/recipient.pub",
    ]);
    checked(&[
        "compress",
        "--pq",
        "selected/recipient.pub",
        "archive.zupt",
        "payload",
    ]);
    checked(&[
        "extract",
        "--pq",
        "selected/recipient",
        "-o",
        "restored",
        "archive.zupt",
    ]);
    assert_eq!(
        fs::read(fixture.path("restored/payload")).unwrap(),
        b"selected recipient input"
    );

    let public = fixture.path("keystore/recipient.pub");
    let saved = fs::read(&public).unwrap();
    fs::hard_link(&public, fixture.path("alias.zupt")).unwrap();
    let collision = run(
        &[
            "compress",
            "--force",
            "--pq",
            "selected/recipient.pub",
            "alias.zupt",
            "payload",
        ],
        &fixture.0,
    );
    assert!(!collision.status.success(), "{collision:?}");
    assert_eq!(fs::read(fixture.path("alias.zupt")).unwrap(), saved);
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

#[cfg(unix)]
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

#[cfg(windows)]
#[test]
fn published_keys_have_a_protected_dacl_granting_only_the_owner() {
    let fixture = Fixture::new();
    let output = run(&["keygen", "--sdk", "-o", "chave-ação"], &fixture.0);
    assert!(output.status.success(), "{output:?}");
    let result = Command::new("powershell.exe")
        // A PowerShell 7 -> Cargo -> Windows PowerShell chain otherwise inherits
        // incompatible PS7 modules, preventing Get-Acl from loading in PS5.
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $type = [System.Security.Principal.SecurityIdentifier]
            foreach ($name in @(($env:ZUPT_TEST_KEY), ($env:ZUPT_TEST_KEY + '.pub'))) {
                $acl = Get-Acl -LiteralPath $name
                $rules = $acl.GetAccessRules($true, $true, $type)
                if (!$acl.AreAccessRulesProtected -or $acl.GetOwner($type) -ne $sid -or
                    $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or
                    $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited -or
                    $rules[0].FileSystemRights -ne 'FullControl') { exit 1 }
            }
        "#,
        ])
        .env("ZUPT_TEST_KEY", fixture.path("chave-ação"))
        .output()
        .expect("inspect the published keys' Windows ACLs");
    assert!(result.status.success(), "{result:?}");
}

#[cfg(windows)]
#[test]
fn keypair_keeps_selected_junction_target_after_retargeting() {
    use zupt_format::pq::{keyfile::KeyDestination, Mode, RecipientKey};

    let fixture = Fixture::new();
    for name in ["store", "store/original", "replacement"] {
        fs::create_dir(fixture.path(name)).unwrap();
    }
    let junction = |name: &str, target: &str| {
        let result = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j", name, target])
            .current_dir(&fixture.0)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    };
    junction("first", r"store\original");
    junction("selected", "first");
    let normalized = run(
        &["keygen", "--pq-only", "-o", r"selected\..\caller.key"],
        &fixture.0,
    );
    assert!(normalized.status.success(), "{normalized:?}");
    assert_private_file(&fixture.path("caller.key"));
    assert!(!fixture.path("store/caller.key").exists());
    let path = fixture.path("selected/key");
    assert!(zupt_linux_io::FileDestination::new(&path).is_err());
    let destination = KeyDestination::new(&path, Mode::Sdk, false).unwrap();
    fs::remove_dir(fixture.path("selected")).unwrap();
    junction("selected", "replacement");
    assert_eq!(
        fs::canonicalize(fixture.path("selected")).unwrap(),
        fs::canonicalize(fixture.path("replacement")).unwrap()
    );
    let key = RecipientKey::generate(Mode::Sdk).unwrap();
    destination.save(&key).unwrap();
    let loaded = RecipientKey::read(
        fs::File::open(fixture.path("store/original/key")).unwrap(),
        Mode::Sdk,
        true,
    )
    .unwrap();
    assert_eq!(loaded.public_bytes().unwrap(), key.public_bytes().unwrap());
    assert_eq!(
        fs::read(fixture.path("store/original/key.pub")).unwrap(),
        key.public_bytes().unwrap()
    );
    assert_eq!(
        fs::read_dir(fixture.path("replacement")).unwrap().count(),
        0
    );
}

#[cfg(windows)]
#[test]
fn relative_key_directory_symlink_resolves_from_its_containing_directory() -> std::io::Result<()> {
    use std::os::windows::fs::symlink_dir;
    use zupt_linux_io::{file_identity, open_existing_directory, FileDestination};

    let fixture = Fixture::new();
    fs::create_dir(fixture.path("links"))?;
    fs::create_dir(fixture.path("keystore"))?;
    let link = fixture.path("links/choice");
    match symlink_dir(r"..\keystore", &link) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(1314) => {
            eprintln!("SKIP: this account lacks the Windows symbolic-link privilege");
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    let selected = FileDestination::for_key_generation(&link.join("pair.key"))?;
    let expected = open_existing_directory(&fixture.path("keystore"))?;
    assert_eq!(
        file_identity(selected.parent_directory())?,
        file_identity(&expected)?
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn late_companion_collision_retains_the_recoverable_private_key() {
    use zupt_format::pq::{keyfile::KeyDestination, Mode, RecipientKey};

    let fixture = Fixture::new();
    let primary = fixture.path("late.key");
    let companion = fixture.path("late.key.pub");
    let destination = KeyDestination::new(&primary, Mode::Sdk, false).unwrap();
    let key = RecipientKey::generate(Mode::Sdk).unwrap();
    fs::write(&companion, b"concurrent owner").unwrap();
    let failure = destination.save(&key).unwrap_err();
    assert!(failure.to_string().contains("private key created"));
    let restored = RecipientKey::read(fs::File::open(primary).unwrap(), Mode::Sdk, true).unwrap();
    assert!(restored.public_bytes().unwrap() == key.public_bytes().unwrap());
    assert_eq!(fs::read(companion).unwrap(), b"concurrent owner");
}
