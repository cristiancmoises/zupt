// SPDX-License-Identifier: AGPL-3.0-or-later
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use zupt_gui::capabilities::{Capabilities, Protection, Recipient};
use zupt_gui::operations::{self, Codec, Compress, Credentials, ReadAction};

fn words(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn full() -> Capabilities {
    Capabilities::detect(
        "Capabilities: pq-only=enabled pq-sdk=enabled pq-box=enabled\nKDF: Argon2id (default)",
        || panic!("unneeded probe"),
    )
}

#[test]
fn malformed_or_conflicting_explicit_capabilities_override_legacy_hints() {
    let caps = Capabilities::detect("Capabilities: pq-sdk=enabled pq-box pq-only=enabled=extra vv-level=disabled\nBuild integrations: libvuptsdk=enabled libpqvaptvupt=enabled\nCapabilities: pq-sdk=disabled\n--pq-only", || panic!("explicit"));
    assert_eq!(caps.recipients().collect::<Vec<_>>(), [Recipient::Hybrid]);
    assert!(!caps.vv_level);
    assert!(!Codec::Auto.level_enabled(&caps));
    assert!(!Codec::VaptVupt.level_enabled(&caps));
    assert!(Codec::Lzhp.level_enabled(&caps));
}

#[test]
fn legacy_help_and_current_native_kdf_remain_visible() {
    let caps = Capabilities::detect("Build: FULL with libvuptsdk", || "--pq-only".into());
    assert!(caps.supports(Recipient::Sdk));
    assert!(caps.supports(Recipient::Full));
    assert_eq!(caps.default_kdf, "PBKDF2-SHA256");
    assert_eq!(full().default_kdf, "Argon2id");
}

#[test]
fn info_uses_status_and_named_fields_without_using_the_archive_filename() {
    let info = "  Archive:   hybrid sdk-v2.zupt\n  Encrypted:    YES\n";
    assert_eq!(Protection::detect(true, info), Protection::Password);
    assert_eq!(Protection::detect(false, info), Protection::Unknown);
    assert_eq!(Protection::detect(true, "Encrypted: no"), Protection::Plain);
    for (detail, mode) in [
        ("ML-KEM-768 + X25519, hybrid", Recipient::Hybrid),
        ("ML-KEM-1024 + X25519, hybrid", Recipient::Hybrid),
        ("ML-KEM-1024 only, no classical layer", Recipient::Full),
        ("ML-KEM-768 only, no classical layer", Recipient::Full),
        ("libvuptsdk SDK-v2 recipient envelope", Recipient::Sdk),
        ("ML-KEM-768 + X25519, sealed box", Recipient::Box),
    ] {
        let report = format!("{info}Post-quantum: YES ({detail})");
        assert_eq!(
            Protection::detect(true, &report),
            Protection::Recipient(mode)
        );
    }
    assert_eq!(
        Protection::detect(true, "Encrypted: YES\nPost-quantum: YES (future algorithm)"),
        Protection::Unknown
    );
    assert_eq!(
        Protection::detect(true, "Encrypted: no\nEncrypted: YES"),
        Protection::Unknown
    );
}

#[test]
fn compressor_preserves_unicode_and_literal_sources_and_keeps_password_off_argv() {
    let src = [PathBuf::from("ação.txt"), PathBuf::from("-p")];
    let cap = full();
    let job = Compress {
        sources: &src,
        archive: None,
        codec: Codec::VaptVupt,
        level: 6,
        dedup: true,
        solid: true,
        key: None,
    }
    .command(&cap, Some("fixture".to_owned().into()))
    .unwrap();
    assert_eq!(job.args, {
        let mut expected = words(&[
            "compress",
            "-l",
            "6",
            "--vv",
            "--dedup",
            "--solid",
            "ação.txt.zupt",
            "ação.txt",
        ]);
        expected.push(Path::new(".").join("-p").into_os_string());
        expected
    });
    assert_eq!(job.password.as_deref().map(String::as_str), Some("fixture"));
}

#[test]
fn key_headers_select_the_recipient_mode_over_the_menu_choice() {
    let dir = std::env::temp_dir().join(format!("zupt-gui-key-mode-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let cases: [(&str, &[u8], Option<Recipient>); 9] = [
        ("hybrid.pub", b"ZKEY\x02\0\0\0\x11", Some(Recipient::Hybrid)),
        (
            "hybrid.key",
            b"ZKEY\x02\x01\0\0\x11",
            Some(Recipient::Hybrid),
        ),
        (
            "legacy.key",
            b"ZKEY\x01\x01\0\0\x11",
            Some(Recipient::Hybrid),
        ),
        ("full.pub", b"ZPQK\x02\0\0\0\x11", Some(Recipient::Full)),
        ("sdk.pub", b"ZKEY\x01\x01\x8b\x87\x11", Some(Recipient::Sdk)),
        ("sdk.key", b"ZKEY\x01\x02\x8b\x87\x11", Some(Recipient::Sdk)),
        ("box.pub", b"PQVVBOX1P", Some(Recipient::Box)),
        ("other.pub", b"ZKEY\x07\0\0\0\x11", None),
        ("short.pub", b"ZPQK", None),
    ];
    for (name, header, expected) in cases {
        let path = dir.join(name);
        std::fs::write(&path, header).unwrap();
        assert_eq!(operations::key_mode(&path), expected, "{name}");
    }
    let sources = [PathBuf::from("input")];
    let cmd = Compress {
        sources: &sources,
        archive: Some(Path::new("out.zupt")),
        codec: Codec::Auto,
        level: 5,
        dedup: false,
        solid: false,
        key: Some((Recipient::Hybrid, &dir.join("full.pub"))),
    }
    .command(&full(), None)
    .unwrap();
    assert!(cmd.args.contains(&OsString::from("--pq-only")));
    assert!(!cmd.args.contains(&OsString::from("--pq")));
    let export = operations::export(
        Recipient::Hybrid,
        &dir.join("sdk.key"),
        Path::new("x.pub"),
        &full(),
    )
    .unwrap();
    assert!(export.args.contains(&OsString::from("--sdk")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn selected_key_mode_is_validated_and_detected_mode_takes_precedence() {
    let c = Credentials {
        password: None,
        key: Some(Path::new("priv.key")),
        mode: Some(Recipient::Hybrid),
    };
    let cmd = ReadAction::Extract(Some(Path::new("out")))
        .command(
            Path::new("a.zupt"),
            Protection::Recipient(Recipient::Box),
            c,
            &full(),
        )
        .unwrap();
    assert_eq!(
        cmd.args,
        words(&["extract", "-o", "out", "--pq-box", "priv.key", "a.zupt"])
    );
    let unsupported = Capabilities::detect(
        "Capabilities: pq-box=disabled pq-only=disabled",
        String::new,
    );
    assert!(
        operations::generate(Recipient::Box, Path::new("private"), None, &unsupported).is_err()
    );
}

#[test]
fn vault_requires_one_credential_matching_an_encrypted_archive() {
    let caps = full();
    let archive = Path::new("sample.zupt");
    for protection in [
        Protection::Plain,
        Protection::Unknown,
        Protection::Password,
        Protection::Recipient(Recipient::Hybrid),
    ] {
        for (password, key) in [(false, false), (true, true), (true, false), (false, true)] {
            let credentials = Credentials {
                password: password.then(|| "fixture".to_owned().into()),
                key: key.then_some(Path::new("private.key")),
                mode: None,
            };
            let request = ReadAction::Vault.command(archive, protection, credentials, &caps);
            match (protection, password, key) {
                (Protection::Password, true, false) => {
                    let cmd = request.unwrap();
                    assert_eq!(cmd.args, words(&["vault", "sample.zupt"]));
                    assert_eq!(cmd.password.as_deref().map(String::as_str), Some("fixture"));
                }
                (Protection::Recipient(_), false, true) => {
                    let cmd = request.unwrap();
                    assert_eq!(
                        cmd.args,
                        words(&["vault", "--pq", "private.key", "sample.zupt"])
                    );
                    assert!(cmd.password.is_none());
                }
                _ => assert!(request.is_err(), "invalid credentials for {protection:?}"),
            }
        }
    }
}

#[test]
fn plain_verify_ignores_credentials_and_known_missing_credentials_prevent_launch() {
    let arc = Path::new("backup.zupt");
    let cmds = ReadAction::Verify
        .command(
            arc,
            Protection::Plain,
            Credentials {
                password: Some("not needed".to_owned().into()),
                key: Some(Path::new("key")),
                mode: None,
            },
            &full(),
        )
        .unwrap();
    assert!(cmds.password.is_none());
    assert_eq!(cmds.args, words(&["test", "backup.zupt"]));
    assert!(ReadAction::Verify
        .command(arc, Protection::Password, Credentials::default(), &full())
        .is_err());
    assert!(ReadAction::Extract(None)
        .command(
            arc,
            Protection::Recipient(Recipient::Full),
            Credentials::default(),
            &full()
        )
        .is_err());
}

#[test]
fn sdk_companion_and_explicit_public_export_have_distinct_commands() {
    let private = Path::new("keys.v1/private.key");
    let supplied = Path::new("custom.pub");
    let pair = operations::generate(Recipient::Sdk, private, Some(supplied), &full()).unwrap();
    assert_eq!(pair.public_key, Path::new("keys.v1/private.key.pub"));
    assert_eq!(pair.commands.len(), 1);
    assert_eq!(
        pair.commands[0].args,
        words(&["keygen", "--sdk", "-o", "keys.v1/private.key"])
    );
    let pair = operations::generate(Recipient::Full, private, Some(supplied), &full()).unwrap();
    assert_eq!(
        pair.commands[1].args,
        words(&[
            "keygen",
            "--pub",
            "--pq-only",
            "-o",
            "custom.pub",
            "-k",
            "keys.v1/private.key"
        ])
    );
    assert_eq!(
        operations::public_key_path(Path::new("dir.with.dot/private")),
        Path::new("dir.with.dot/private.pub")
    );
}

#[test]
fn existing_box_companion_is_used_without_a_second_no_replace_export() {
    let private = Path::new("private");
    let pair = operations::generate(Recipient::Box, private, None, &full()).unwrap();
    assert_eq!(pair.public_key, Path::new("private.pub"));
    assert_eq!(pair.commands.len(), 1);
    let pair = operations::generate(
        Recipient::Box,
        private,
        Some(Path::new("chosen.key")),
        &full(),
    )
    .unwrap();
    assert_eq!(
        pair.commands[1].args,
        words(&[
            "keygen",
            "--pub",
            "--box",
            "-o",
            "chosen.key",
            "-k",
            "private"
        ])
    );
}

#[test]
fn disk_restore_requires_confirmation_and_disk_backup_preserves_option_order() {
    let archive = Path::new("disk.zupt");
    let image = Path::new("disk.img");
    assert!(operations::disk_restore(archive, image, false, None).is_err());
    assert_eq!(
        operations::disk_restore(archive, image, true, None)
            .unwrap()
            .args,
        words(&["disk", "restore", "disk.zupt", "disk.img"])
    );
    assert_eq!(
        operations::disk_backup(image, archive, true, None)
            .unwrap()
            .args,
        words(&["disk", "backup", "--dedup", "disk.zupt", "disk.img"])
    );
}
