// SPDX-License-Identifier: AGPL-3.0-or-later
//! Archive editing against the real CLI. Opt-in: set an absolute ZUPT_BIN.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use zeroize::Zeroizing;
use zupt_gui::capabilities::{Protection, Recipient};
use zupt_gui::discovery::Cli;
use zupt_gui::manage::{
    list_tree, rebuild_archive, Edit, JobRunner, Runner, Source, Step,
};
use zupt_gui::operations::{self, Codec, Compress, Credentials, ReadAction};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zupt-manage-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(root: &Path, name: &str, body: &[u8]) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn runner(cli: &Cli) -> JobRunner {
    JobRunner {
        executable: cli.executable.clone(),
        cancel: Arc::new(AtomicBool::new(false)),
        on_progress: Box::new(|_, _| {}),
    }
}

fn names(tree: &std::collections::BTreeMap<String, u64>) -> BTreeSet<String> {
    tree.keys().cloned().collect()
}

fn binary() -> Vec<u8> {
    (0..=255u8).cycle().take(300_000).collect()
}

/// Build an archive of `source` with the given protection, using the same
/// command builders as the GUI.
fn create(
    cli: &Cli,
    source: &Path,
    archive: &Path,
    protection: Protection,
    public: Option<&Path>,
    password: Option<&Zeroizing<String>>,
) {
    let mut top: Vec<PathBuf> = fs::read_dir(source)
        .unwrap()
        .map(|e| PathBuf::from(e.unwrap().file_name()))
        .collect();
    top.sort();
    let command = Compress {
        sources: &top,
        archive: Some(archive),
        codec: Codec::Auto,
        level: 7,
        dedup: false,
        solid: false,
        key: match protection {
            Protection::Recipient(mode) => Some((mode, public.unwrap())),
            _ => None,
        },
    }
    .command(
        &cli.capabilities,
        password.map(|p| Zeroizing::new(p.to_string())),
    )
    .unwrap();
    runner(cli)
        .run(Step::Compress, command, Some(source))
        .unwrap();
}

fn extract(
    cli: &Cli,
    archive: &Path,
    out: &Path,
    protection: Protection,
    key: Option<&Path>,
    password: Option<&Zeroizing<String>>,
) -> Result<(), String> {
    fs::create_dir_all(out).unwrap();
    let command = ReadAction::Extract(Some(out))
        .command(
            archive,
            protection,
            Credentials {
                password: password.map(|p| Zeroizing::new(p.to_string())),
                key,
                mode: None,
            },
            &cli.capabilities,
        )
        .map_err(str::to_owned)?;
    runner(cli).run(Step::Extract, command, None)
}

fn exercise(kind: &str) {
    let cli = Cli::for_self_test().expect("ZUPT_BIN");
    let scratch = Scratch::new(kind);
    let (source, outside) = (scratch.join("src"), scratch.join("outside"));
    fs::create_dir(&source).unwrap();
    fs::create_dir(&outside).unwrap();
    let accent = "docs/a\u{e7}\u{e3}o.txt";
    let original: Vec<(&str, Vec<u8>)> = vec![
        ("readme.txt", b"hello".to_vec()),
        (accent, "texto \u{e9}".as_bytes().to_vec()),
        ("docs/deep/data.bin", binary()),
        ("empty.txt", Vec::new()),
        ("-dash.txt", b"dash".to_vec()),
    ];
    for (name, body) in &original {
        write(&source, name, body);
    }
    write(&outside, "new file.txt", b"added");
    write(&outside, "pack/a", b"A");
    write(&outside, "pack/sub/b", b"B");

    let password = Zeroizing::new("correct horse battery".to_owned());
    let private = scratch.join("private.key");
    let public = scratch.join("public.key");
    let (protection, key, pass, public_key) = match kind {
        "plain" => (Protection::Plain, None, None, None),
        "password" => (Protection::Password, None, Some(&password), None),
        _ => {
            let pair = operations::generate(
                Recipient::Hybrid,
                &private,
                Some(&public),
                &cli.capabilities,
            )
            .unwrap();
            for command in pair.commands {
                runner(&cli).run(Step::Extract, command, None).unwrap();
            }
            (
                Protection::Recipient(Recipient::Hybrid),
                Some(private.as_path()),
                None,
                Some(public.as_path()),
            )
        }
    };
    let archive = scratch.join("original.zupt");
    create(&cli, &source, &archive, protection, public_key, pass);
    let before = fs::read(&archive).unwrap();

    let catalog = names(&list_tree(&source).unwrap());
    let edits = vec![
        Edit::Rename {
            from: accent.into(),
            to: "docs/renamed.txt".into(),
        },
        Edit::Delete("empty.txt".into()),
        Edit::Duplicate {
            from: "docs/deep".into(),
            to: "backup/deep".into(),
        },
        Edit::Add {
            source: outside.join("new file.txt"),
            to: "added/new file.txt".into(),
        },
        Edit::Add {
            source: outside.join("pack"),
            to: "pack".into(),
        },
    ];
    let parent = scratch.join("work");
    fs::create_dir(&parent).unwrap();
    let output = scratch.join("edited.zupt");
    let origin = Source {
        archive: &archive,
        protection,
        key,
        password: pass,
        caps: &cli.capabilities,
        upgrade: None,
    };
    let mut steps = Vec::new();
    let count = rebuild_archive(
        &origin,
        &output,
        &edits,
        &catalog,
        &parent,
        &mut runner(&cli),
        &mut |step| steps.push(step),
    )
    .unwrap_or_else(|error| panic!("{kind}: {error}"));
    assert_eq!(count, 8);
    assert_eq!(
        steps,
        [
            Step::Extract,
            Step::Edit,
            Step::Compress,
            Step::Test,
            Step::Verify,
            Step::Save
        ]
    );
    assert_eq!(fs::read(&archive).unwrap(), before, "original untouched");
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0, "plaintext removed");
    assert_eq!(
        fs::read_dir(&scratch.0)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("partial"))
            .count(),
        0
    );

    // Independent check: read the new archive back and compare every byte.
    let check = scratch.join("check");
    extract(&cli, &output, &check, protection, key, pass).unwrap();
    let expected: Vec<(&str, Vec<u8>)> = vec![
        ("readme.txt", b"hello".to_vec()),
        ("-dash.txt", b"dash".to_vec()),
        ("docs/renamed.txt", "texto \u{e9}".as_bytes().to_vec()),
        ("docs/deep/data.bin", binary()),
        ("backup/deep/data.bin", binary()),
        ("added/new file.txt", b"added".to_vec()),
        ("pack/a", b"A".to_vec()),
        ("pack/sub/b", b"B".to_vec()),
    ];
    let listed = list_tree(&check).unwrap();
    assert_eq!(
        names(&listed),
        expected.iter().map(|(n, _)| (*n).to_owned()).collect()
    );
    for (name, body) in &expected {
        assert_eq!(&fs::read(check.join(name)).unwrap(), body, "{name}");
    }

    // A wrong credential must fail without leaving anything behind.
    if kind == "password" {
        let wrong = Zeroizing::new("not the password".to_owned());
        let bad = Source {
            password: Some(&wrong),
            ..origin
        };
        let refused = scratch.join("refused.zupt");
        let error = rebuild_archive(
            &bad,
            &refused,
            &edits,
            &catalog,
            &parent,
            &mut runner(&cli),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(!error.is_empty());
        assert!(!refused.exists());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        assert_eq!(fs::read(&archive).unwrap(), before);
    }
}

#[test]
#[ignore = "requires a built Rust CLI; set absolute ZUPT_BIN and run explicitly"]
fn editing_a_plain_archive_rebuilds_and_verifies() {
    exercise("plain");
}

#[test]
#[ignore = "requires a built Rust CLI; set absolute ZUPT_BIN and run explicitly"]
fn editing_a_password_archive_rebuilds_and_rejects_a_wrong_password() {
    exercise("password");
}

#[test]
#[ignore = "requires a built Rust CLI with hybrid keys; set absolute ZUPT_BIN"]
fn editing_a_recipient_archive_rebuilds_with_the_exported_public_key() {
    exercise("hybrid");
}

#[test]
#[ignore = "requires a built Rust CLI; set absolute ZUPT_BIN and run explicitly"]
fn editing_a_legacy_ml_kem_768_recipient_archive_rebuilds_and_verifies() {
    let cli = Cli::for_self_test().expect("ZUPT_BIN");
    let modes: Vec<(Recipient, Option<&str>)> = if cli.capabilities.pq_only {
        vec![
            (Recipient::Hybrid, None),
            (Recipient::Full, Some("--pq-only")),
        ]
    } else {
        vec![(Recipient::Hybrid, None)]
    };
    for (mode, flag) in modes {
        let label = format!("legacy-{mode:?}").to_lowercase();
        let scratch = Scratch::new(&label);
        let source = scratch.join("src");
        fs::create_dir(&source).unwrap();
        write(&source, "secret.bin", &binary());
        let private = scratch.join("legacy.key");
        let public = scratch.join("legacy_pub.key");
        let mut gen_args = vec!["keygen".into(), "--ml-kem-768".into()];
        if let Some(f) = flag {
            gen_args.push(f.into());
        }
        gen_args.extend(["-o".into(), private.as_os_str().to_owned()]);
        runner(&cli)
            .run(
                Step::Extract,
                operations::Command {
                    args: gen_args,
                    password: None,
                },
                None,
            )
            .unwrap();
        assert!(operations::is_legacy_key(&private));
        let export_cmd = operations::export(mode, &private, &public, &cli.capabilities).unwrap();
        assert!(export_cmd.args.iter().any(|a| a == "--ml-kem-768"));
        runner(&cli).run(Step::Extract, export_cmd, None).unwrap();

        let archive = scratch.join("legacy.zupt");
        create(
            &cli,
            &source,
            &archive,
            Protection::Recipient(mode),
            Some(&public),
            None,
        );
        let catalog = names(&list_tree(&source).unwrap());
        let edits = vec![Edit::Duplicate {
            from: "secret.bin".into(),
            to: "copy.bin".into(),
        }];
        let parent = scratch.join("work");
        fs::create_dir(&parent).unwrap();
        let output = scratch.join("rebuilt.zupt");
        let origin = Source {
            archive: &archive,
            protection: Protection::Recipient(mode),
            key: Some(&private),
            password: None,
            caps: &cli.capabilities,
            upgrade: None,
        };
        let count = rebuild_archive(
            &origin,
            &output,
            &edits,
            &catalog,
            &parent,
            &mut runner(&cli),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(count, 2);
        let check = scratch.join("check");
        extract(
            &cli,
            &output,
            &check,
            Protection::Recipient(mode),
            Some(&private),
            None,
        )
        .unwrap();
        assert_eq!(fs::read(check.join("copy.bin")).unwrap(), binary());

        // Recommended path: the new archive moves to a fresh ML-KEM-1024 key and
        // is tested and compared with that key before it is saved.
        let modern = scratch.join("modern.key");
        let pair = operations::generate(
            mode,
            &modern,
            Some(&scratch.join("modern_pub.key")),
            &cli.capabilities,
        )
        .unwrap();
        for command in pair.commands {
            runner(&cli).run(Step::Extract, command, None).unwrap();
        }
        assert!(!operations::is_legacy_key(&modern), "new keys are ML-KEM-1024");
        let upgraded = scratch.join("upgraded.zupt");
        let moved = Source {
            upgrade: Some(&modern),
            ..origin
        };
        rebuild_archive(
            &moved,
            &upgraded,
            &edits,
            &catalog,
            &parent,
            &mut runner(&cli),
            &mut |_| {},
        )
        .unwrap();
        let fresh = scratch.join("check-new");
        extract(&cli, &upgraded, &fresh, Protection::Recipient(mode), Some(&modern), None).unwrap();
        assert_eq!(fs::read(fresh.join("copy.bin")).unwrap(), binary());
        assert!(
            extract(
                &cli,
                &upgraded,
                &scratch.join("check-old"),
                Protection::Recipient(mode),
                Some(&private),
                None
            )
            .is_err(),
            "the legacy key must not open the upgraded archive"
        );
        // A legacy key is never accepted as the upgrade, and nothing is written.
        let refused = scratch.join("refused.zupt");
        let error = rebuild_archive(
            &Source {
                upgrade: Some(&private),
                ..moved
            },
            &refused,
            &edits,
            &catalog,
            &parent,
            &mut runner(&cli),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(error.contains("ML-KEM-1024"), "{error}");
        assert!(!refused.exists());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    }
}

#[test]
#[ignore = "requires a built Rust CLI; set absolute ZUPT_BIN and run explicitly"]
fn vault_session_exports_non_previewable_and_empty_members() {
    use std::time::{Duration, Instant};
    use zupt_gui::desktop::ReadCredentials;
    use zupt_gui::vault::{Event, Session};

    let cli = Arc::new(Cli::for_self_test().expect("ZUPT_BIN"));
    let scratch = Scratch::new("vault-export");
    let source = scratch.join("src");
    fs::create_dir(&source).unwrap();
    let payload = binary();
    write(&source, "blob.bin", &payload);
    write(&source, "empty.dat", b"");
    let password = Zeroizing::new("vault export pass".to_owned());
    let archive = scratch.join("vault.zupt");
    create(
        &cli,
        &source,
        &archive,
        Protection::Password,
        None,
        Some(&password),
    );
    let session = Session::open(
        cli,
        archive,
        ReadCredentials {
            mode: None,
            key: None,
            password: Some(password),
        },
    )
    .unwrap();
    let wait_event = |s: &Session| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match s.poll() {
                Ok(event) => return event,
                Err(std::sync::mpsc::TryRecvError::Empty) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("vault session failed: {err:?}"),
            }
        }
    };
    let members = match wait_event(&session) {
        Event::Opened(m) => m,
        _ => panic!("expected Opened"),
    };
    let bin_idx = members
        .iter()
        .position(|m| m.name.as_str() == "blob.bin")
        .unwrap();
    let empty_idx = members
        .iter()
        .position(|m| m.name.as_str() == "empty.dat")
        .unwrap();
    assert!(!members[bin_idx].previewable(false));
    assert!(!members[empty_idx].previewable(false));

    assert!(session.export(bin_idx));
    match wait_event(&session) {
        Event::Export(idx, data) => {
            assert_eq!(idx, bin_idx);
            assert_eq!(&*data, &payload);
        }
        _ => panic!("expected Export for blob.bin"),
    }
    assert!(session.export(empty_idx));
    match wait_event(&session) {
        Event::Export(idx, data) => {
            assert_eq!(idx, empty_idx);
            assert!(data.is_empty());
        }
        _ => panic!("expected Export for empty.dat"),
    }
}
