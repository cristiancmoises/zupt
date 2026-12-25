// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in product workflows; the full crypto and disk cases belong on native CI.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;
use zupt_gui::capabilities::{Capabilities, Protection};
use zupt_gui::desktop::{Desktop, DesktopEvent, ReadCredentials, ReadKind, ReadRequest, Slot};
use zupt_gui::discovery::{self, Cli};
use zupt_gui::job::{Job, JobEvent, JoinOutcome};
use zupt_gui::operations::{self, Codec, Command, Compress, Credentials, ReadAction};
use zupt_gui::vault::{Event, Session};

const WORKFLOW_TIMEOUT: Duration = Duration::from_secs(120);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> io::Result<Self> {
        let base = std::env::temp_dir();
        for attempt in 0..100u32 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let directory = base.join(format!(
                "zupt-gui-workflow-{}-{nonce}-{attempt}",
                std::process::id()
            ));
            let builder = DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&directory) {
                Ok(()) => return Ok(Self(directory)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique workflow fixture",
        ))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn verify_vault(
    cli: &Arc<Cli>,
    archive: &Path,
    credentials: ReadCredentials,
    payload: &[u8],
) -> io::Result<()> {
    let session = Session::open(Arc::clone(cli), archive.to_owned(), credentials)?;
    let deadline = Instant::now() + WORKFLOW_TIMEOUT;
    let receive = || loop {
        assert!(Instant::now() < deadline, "vault response timed out");
        match session.poll() {
            Ok(event) => break event,
            Err(std::sync::mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(_) => panic!("vault reader stopped"),
        }
    };
    let Event::Opened(entries) = receive() else {
        panic!("expected an authenticated catalog");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, payload.len() as u64);
    for thumbnail in [true, false] {
        assert!(session.request(0, thumbnail));
        let Event::Media(0, thumb, bytes) = receive() else {
            panic!("expected member data");
        };
        assert_eq!(thumbnail, thumb);
        assert_eq!(bytes.as_slice(), payload);
    }
    Ok(())
}

fn expect_denied(cli: &Arc<Cli>, archive: &Path, credentials: ReadCredentials) -> io::Result<()> {
    let session = Session::open(Arc::clone(cli), archive.to_owned(), credentials)?;
    let deadline = Instant::now() + WORKFLOW_TIMEOUT;
    loop {
        assert!(Instant::now() < deadline, "vault rejection timed out");
        match session.poll() {
            Ok(_) => panic!("a rejected vault returned catalog or media data"),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(()),
            Err(std::sync::mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false)
}

fn cli() -> Arc<Cli> {
    let configured = std::env::var_os("ZUPT_BIN")
        .filter(|value| !value.is_empty())
        .expect("set ZUPT_BIN to the absolute built Rust CLI for this ignored workflow");
    let configured = PathBuf::from(configured);
    assert!(configured.is_absolute(), "ZUPT_BIN must be absolute");
    let executable = configured
        .canonicalize()
        .expect("ZUPT_BIN must resolve to the built CLI");
    assert!(
        regular_file(&executable),
        "ZUPT_BIN must resolve to a regular file"
    );

    let (version_code, version) = run_job(&executable, vec!["version".into()], None);
    assert_eq!(version_code, 0, "could not query CLI version");
    assert!(
        version.lines().any(|line| {
            line.trim() == "Implementation: Rust"
                || line
                    .trim()
                    .split(';')
                    .next()
                    .is_some_and(|field| field.trim() == "Implementation: Rust")
        }),
        "ZUPT_BIN must identify the Rust implementation"
    );
    let (help_code, help) = discovery::probe(
        &executable,
        vec![OsString::from("help")],
        Duration::from_secs(10),
    )
    .expect("could not query CLI capabilities");
    assert_eq!(help_code, 0, "could not query CLI help");
    let capabilities = Capabilities::detect(&version, || help);
    Arc::new(Cli {
        executable,
        version,
        capabilities,
    })
}

fn run_job(
    executable: &Path,
    args: Vec<OsString>,
    password: Option<Zeroizing<String>>,
) -> (i32, String) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut job = Job::start(executable.to_owned(), args, password, sender)
        .expect("could not start CLI child");
    let mut output = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut result = None;
    while Instant::now() < deadline {
        match receiver.recv_timeout(Duration::from_millis(25)) {
            Ok(JobEvent::Log(line)) => {
                output.push_str(&line);
                output.push('\n');
            }
            Ok(JobEvent::Finished { code, error }) => {
                result = Some((code, error));
                break;
            }
            Ok(JobEvent::Command(_) | JobEvent::Progress(_)) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let Some((code, error)) = result else {
        job.cancel();
        let _ = job.join_timeout(Duration::from_secs(3));
        panic!("CLI child did not finish within the bounded probe window");
    };
    assert_eq!(
        job.join_timeout(Duration::from_secs(2)),
        JoinOutcome::Joined
    );
    if let Some(error) = error {
        output.push_str(&error);
    }
    (code, output)
}

fn finish_operation(
    desktop: &Desktop,
    slot: Slot,
    commands: Vec<Command>,
) -> (i32, Option<String>) {
    let (code, error, _) = finish_operation_with_events(desktop, slot, commands);
    (code, error)
}

fn finish_operation_with_events(
    desktop: &Desktop,
    slot: Slot,
    commands: Vec<Command>,
) -> (i32, Option<String>, Vec<DesktopEvent>) {
    desktop
        .start_sequence(slot, commands)
        .expect("could not start desktop operation");
    wait_for_finish_with_events(desktop, slot)
}

fn wait_for_finish(desktop: &Desktop, slot: Slot) -> (i32, Option<String>) {
    let (code, error, _) = wait_for_finish_with_events(desktop, slot);
    (code, error)
}

fn wait_for_finish_with_events(
    desktop: &Desktop,
    slot: Slot,
) -> (i32, Option<String>, Vec<DesktopEvent>) {
    let deadline = Instant::now() + WORKFLOW_TIMEOUT;
    let mut events = Vec::new();
    while Instant::now() < deadline {
        if let Some(event) = desktop.try_recv() {
            match event {
                DesktopEvent::Finished {
                    slot: finished_slot,
                    code,
                    error,
                } => {
                    if finished_slot == slot {
                        events.push(DesktopEvent::Finished {
                            slot: finished_slot,
                            code,
                            error: error.clone(),
                        });
                        return (code, error, events);
                    }
                    events.push(DesktopEvent::Finished {
                        slot: finished_slot,
                        code,
                        error,
                    });
                }
                other => events.push(other),
            }
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }
    let _ = desktop.cancel_and_join_all(Duration::from_secs(3));
    panic!("desktop CLI workflow timed out");
}

fn assert_success(result: (i32, Option<String>), phase: &str) {
    assert_eq!(result.0, 0, "{phase} failed");
    assert!(result.1.is_none(), "{phase} returned an error");
}

fn read_request(
    kind: ReadKind,
    archive: PathBuf,
    output: Option<PathBuf>,
    credentials: ReadCredentials,
) -> ReadRequest {
    ReadRequest {
        kind,
        archive,
        output,
        credentials,
    }
}

fn collect_files(
    root: &Path,
    relative: &Path,
    out: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> io::Result<()> {
    for entry in fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let name = entry.file_name();
        let path = relative.join(name);
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_dir() {
            collect_files(root, &path, out)?;
        } else {
            if !metadata.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "workflow extraction produced a non-regular entry",
                ));
            }
            out.insert(path, fs::read(entry.path())?);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires a built Rust CLI; set absolute ZUPT_BIN and run explicitly"]
fn plaintext_nested_unicode_options_names_info_extract_and_verify() -> io::Result<()> {
    let cli = cli();
    let fixture = Fixture::new()?;
    let tree = fixture.path("source tree");
    let nested_data = b"nested UTF-8 path bytes\0\xff\n";
    let option_data = b"option-looking member\n";
    create_file(&tree.join("nested space/ação-猫.bin"), nested_data)?;
    create_file(&tree.join("--password"), option_data)?;
    let option_path = fixture.path("-p");
    create_file(&option_path, b"option-like top-level file\n")?;
    let archive = fixture.path("plain.zupt");
    let sources = vec![tree.clone(), option_path];
    let compression = Compress {
        sources: &sources,
        archive: Some(&archive),
        codec: Codec::Store,
        level: 1,
        dedup: false,
        solid: false,
        key: None,
    }
    .command(&cli.capabilities, None)
    .expect("could not build compression command");
    let desktop = Desktop::new(Arc::clone(&cli));
    let compression_result =
        finish_operation_with_events(&desktop, Slot::Compress, vec![compression]);
    assert_eq!(
        (compression_result.0, compression_result.1),
        (0, None),
        "plaintext compression failed; synthetic fixture events: {:?}",
        compression_result.2
    );
    assert!(regular_file(&archive));

    let info = operations::info(&archive).expect("could not build info request");
    let (status, report) = discovery::probe(&cli.executable, info.args, Duration::from_secs(15))
        .expect("plaintext info probe failed");
    assert_eq!(status, 0, "plaintext info command failed");
    assert_eq!(Protection::detect(true, &report), Protection::Plain);

    let unknown = fixture.path("unknown.zupt");
    create_file(&unknown, b"not a ZUPT archive")?;
    desktop
        .start_read(
            Slot::Info,
            read_request(ReadKind::Verify, unknown, None, ReadCredentials::default()),
        )
        .expect("could not start unknown-protection check");
    let (unknown_code, _, unknown_events) = wait_for_finish_with_events(&desktop, Slot::Info);
    assert_ne!(
        unknown_code, 0,
        "unknown archive protection must fail closed"
    );
    assert!(unknown_events
        .iter()
        .any(|event| matches!(event, DesktopEvent::Notice { .. })));

    let verify = ReadAction::Verify
        .command(
            &archive,
            Protection::Plain,
            Credentials::default(),
            &cli.capabilities,
        )
        .expect("could not build verify command");
    assert_success(
        finish_operation(&desktop, Slot::Verify, vec![verify]),
        "plaintext verify",
    );

    let output = fixture.path("restored");
    fs::create_dir(&output)?;
    let extract = ReadAction::Extract(Some(&output))
        .command(
            &archive,
            Protection::Plain,
            Credentials::default(),
            &cli.capabilities,
        )
        .expect("could not build extract command");
    assert_success(
        finish_operation(&desktop, Slot::Extract, vec![extract]),
        "plaintext extraction",
    );
    let mut restored = BTreeMap::new();
    collect_files(&output, Path::new(""), &mut restored)?;
    assert_eq!(restored.len(), 3, "unexpected extracted regular-file count");
    let contents = restored.values().collect::<Vec<_>>();
    assert!(contents.iter().any(|bytes| bytes.as_slice() == nested_data));
    assert!(contents.iter().any(|bytes| bytes.as_slice() == option_data));
    assert!(contents
        .iter()
        .any(|bytes| bytes.as_slice() == b"option-like top-level file\n"));
    assert!(restored
        .keys()
        .any(|path| path.to_string_lossy().contains("ação-猫.bin")));
    assert!(restored
        .keys()
        .any(|path| path.to_string_lossy().contains("--password")));
    assert!(restored
        .keys()
        .any(|path| path.file_name().is_some_and(|name| name == "-p")));
    let _ = desktop.cancel_and_join_all(Duration::from_secs(3));
    Ok(())
}

#[test]
#[ignore = "requires a built Rust CLI; full password crypto is for native/CT runs"]
fn password_stdin_roundtrip_never_appears_in_events() -> io::Result<()> {
    let cli = cli();
    let fixture = Fixture::new()?;
    let input = fixture.path("private input.png");
    let payload = b"password-protected GUI workflow\0payload";
    create_file(&input, payload)?;
    let archive = fixture.path("password.zupt");
    let sources = vec![input.clone()];
    const PASSWORD: &str = "gui workflow secret";
    let compression = Compress {
        sources: &sources,
        archive: Some(&archive),
        codec: Codec::Store,
        level: 1,
        dedup: false,
        solid: false,
        key: None,
    }
    .command(&cli.capabilities, Some(Zeroizing::new(PASSWORD.to_owned())))
    .expect("could not build password compression");
    let desktop = Desktop::new(Arc::clone(&cli));
    let compression_result =
        finish_operation_with_events(&desktop, Slot::Compress, vec![compression]);
    assert_success(
        (compression_result.0, compression_result.1.clone()),
        "password compression",
    );
    assert!(
        !events_contain(&compression_result.2, PASSWORD),
        "password leaked in events"
    );

    verify_vault(
        &cli,
        &archive,
        ReadCredentials {
            password: Some(Zeroizing::new(PASSWORD.to_owned())),
            key: None,
            mode: None,
        },
        payload,
    )?;
    let damaged = fixture.path("incomplete.zupt");
    let mut bytes = fs::read(&archive)?;
    bytes.pop().expect("nonempty encrypted fixture");
    create_file(&damaged, &bytes)?;
    expect_denied(
        &cli,
        &damaged,
        ReadCredentials {
            password: Some(Zeroizing::new(PASSWORD.to_owned())),
            ..Default::default()
        },
    )?;
    let output = fixture.path("password-restored");
    fs::create_dir(&output)?;
    desktop
        .start_read(
            Slot::Extract,
            read_request(
                ReadKind::Extract,
                archive,
                Some(output.clone()),
                ReadCredentials {
                    password: Some(Zeroizing::new(PASSWORD.to_owned())),
                    key: None,
                    mode: None,
                },
            ),
        )
        .expect("could not start password extraction");
    let result = wait_for_finish_with_events(&desktop, Slot::Extract);
    assert_success((result.0, result.1.clone()), "password extraction");
    assert!(
        !events_contain(&result.2, PASSWORD),
        "password leaked in events"
    );
    // Absolute inputs retain their normal path components in the archive.
    // Extraction removes the root/drive prefix, rather than flattening to a leaf.
    let expected_path: PathBuf = input
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let mut restored = BTreeMap::new();
    collect_files(&output, Path::new(""), &mut restored)?;
    assert_eq!(
        restored,
        BTreeMap::from([(expected_path, payload.to_vec())]),
        "password extraction changed the member path or contents"
    );
    let _ = desktop.cancel_and_join_all(Duration::from_secs(3));
    Ok(())
}

#[test]
#[ignore = "requires built CLI and full cryptography; run on native/CT only"]
fn all_supported_post_quantum_keypair_compress_and_decrypt_modes() -> io::Result<()> {
    let cli = cli();
    let fixture = Fixture::new()?;
    let source = fixture.path("post-quantum payload.webp");
    let payload = b"GUI recipient workflow\0exact bytes";
    create_file(&source, payload)?;
    let desktop = Desktop::new(Arc::clone(&cli));

    for mode in cli.capabilities.recipients() {
        let private = fixture.path(&format!("private-{mode:?}.key"));
        let pair = operations::generate(mode, &private, None, &cli.capabilities)
            .expect("capability-selected key generation was rejected");
        assert_success(
            finish_operation(&desktop, Slot::Generate, pair.commands),
            "recipient key generation/export",
        );
        assert!(regular_file(&private), "private key was not created");
        assert!(regular_file(&pair.public_key), "public key was not created");

        let archive = fixture.path(&format!("recipient-{mode:?}.zupt"));
        let sources = vec![source.clone()];
        let compression = Compress {
            sources: &sources,
            archive: Some(&archive),
            codec: Codec::Store,
            level: 1,
            dedup: false,
            solid: false,
            key: Some((mode, &pair.public_key)),
        }
        .command(&cli.capabilities, None)
        .expect("could not build recipient compression");
        assert_success(
            finish_operation(&desktop, Slot::Compress, vec![compression]),
            "recipient compression",
        );
        verify_vault(
            &cli,
            &archive,
            ReadCredentials {
                password: None,
                key: Some(private.clone()),
                mode: None,
            },
            payload,
        )?;
        let unrelated = fixture.path(&format!("other-{mode:?}.key"));
        let second = operations::generate(mode, &unrelated, None, &cli.capabilities)
            .expect("could not create second recipient");
        assert_success(
            finish_operation(&desktop, Slot::Generate, second.commands),
            "second recipient generation",
        );
        expect_denied(
            &cli,
            &archive,
            ReadCredentials {
                key: Some(unrelated),
                ..Default::default()
            },
        )?;
        let output = fixture.path(&format!("restored-{mode:?}"));
        fs::create_dir(&output)?;
        desktop
            .start_read(
                Slot::Extract,
                read_request(
                    ReadKind::Extract,
                    archive,
                    Some(output.clone()),
                    ReadCredentials {
                        password: None,
                        key: Some(private),
                        mode: Some(mode),
                    },
                ),
            )
            .expect("could not start recipient extraction");
        assert_success(
            wait_for_finish(&desktop, Slot::Extract),
            "recipient extraction",
        );
        let restored = collect_regular_bytes(&output)?;
        assert_eq!(
            restored,
            vec![payload.to_vec()],
            "recipient plaintext changed"
        );
    }
    let _ = desktop.cancel_and_join_all(Duration::from_secs(3));
    Ok(())
}

#[test]
#[ignore = "requires built Rust CLI; regular-image disk workflow is for native/CT runs"]
fn regular_disk_backup_and_confirmed_restore_roundtrip() -> io::Result<()> {
    let cli = cli();
    let fixture = Fixture::new()?;
    let source = fixture.path("source-image.raw");
    let mut payload = vec![0u8; 1024 * 1024];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = (index.wrapping_mul(37) & 0xff) as u8;
    }
    create_file(&source, &payload)?;
    let archive = fixture.path("disk.zupt");
    let backup = operations::disk_backup(&source, &archive, true, None)
        .expect("could not build disk backup command");
    let desktop = Desktop::new(Arc::clone(&cli));
    assert_success(
        finish_operation(&desktop, Slot::Backup, vec![backup]),
        "regular-file disk backup",
    );
    assert!(regular_file(&archive));
    assert!(
        operations::disk_restore(&archive, &fixture.path("unconfirmed.raw"), false, None).is_err(),
        "disk restore must require explicit overwrite confirmation"
    );
    let target = fixture.path("restored-image.raw");
    let restore = operations::disk_restore(&archive, &target, true, None)
        .expect("could not build confirmed disk restore command");
    assert_success(
        finish_operation(&desktop, Slot::Restore, vec![restore]),
        "regular-file disk restore",
    );
    assert!(regular_file(&target));
    assert_eq!(fs::read(target)?, payload);
    let _ = desktop.cancel_and_join_all(Duration::from_secs(3));
    Ok(())
}

fn events_contain(events: &[DesktopEvent], needle: &str) -> bool {
    events.iter().any(|event| match event {
        DesktopEvent::Process { event, .. } => match event {
            JobEvent::Command(text) | JobEvent::Log(text) => text.contains(needle),
            JobEvent::Finished { error, .. } => {
                error.as_deref().is_some_and(|text| text.contains(needle))
            }
            JobEvent::Progress(_) => false,
        },
        DesktopEvent::Notice { message, .. } => message.contains(needle),
        DesktopEvent::Finished { error, .. } => {
            error.as_deref().is_some_and(|text| text.contains(needle))
        }
    })
}

fn collect_regular_bytes(root: &Path) -> io::Result<Vec<Vec<u8>>> {
    fn visit(path: &Path, files: &mut Vec<Vec<u8>>) -> io::Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_dir() {
                visit(&entry.path(), files)?;
            } else if metadata.file_type().is_file() {
                files.push(fs::read(entry.path())?);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "workflow output contains a non-regular entry",
                ));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(root, &mut files)?;
    Ok(files)
}
