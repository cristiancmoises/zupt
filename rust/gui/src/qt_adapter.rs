// SPDX-License-Identifier: AGPL-3.0-or-later
//! Qt-facing names follow the public QML property, signal and slot conventions.
#![allow(
    non_snake_case,
    reason = "QObject properties and QML slots use Qt naming conventions"
)]

use qmetaobject::{
    qt_base_class, qt_method, qt_property, qt_signal, QObject, QString, QStringList, QUrl, QVariant,
};
use std::{
    cell::Cell,
    io,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
use zupt_gui::{
    capabilities::Recipient,
    desktop::{Desktop, DesktopEvent, ReadCredentials, ReadKind, ReadRequest, Slot},
    discovery::Cli,
    job::JobEvent,
    launch::Selection,
    operations::{self, Codec, Compress},
    vault::{Event, Member, Session},
};

#[path = "qt_manage.rs"]
mod manage_impl;

#[derive(QObject, Default)]
pub struct Backend {
    base: qt_base_class!(trait QObject),
    changed: qt_signal!(),
    jobStarted: qt_signal!(slot:i32),
    jobLog: qt_signal!(slot:i32,line:QString),
    jobProgress: qt_signal!(slot:i32,percent:i32),
    jobFinished: qt_signal!(slot:i32,code:i32,message:QString),
    keysPrepared: qt_signal!(slot:i32,privatePath:QString,publicPath:QString),
    archivePrepared: qt_signal!(archive:QString),
    vaultChanged: qt_signal!(),
    manageChanged: qt_signal!(),
    vaultMedia: qt_signal!(index:i32,thumbnail:bool,success:bool),
    pub(crate) vaultCount: qt_property!(i32; NOTIFY vaultChanged),
    vaultReady: qt_property!(bool; NOTIFY vaultChanged),
    vaultError: qt_property!(QString; NOTIFY vaultChanged),
    vaultNeedsPassword: qt_property!(bool; NOTIFY vaultChanged),
    vaultLegacyKey: qt_property!(bool; NOTIFY vaultChanged),
    manageBusy: qt_property!(bool; NOTIFY manageChanged),
    manageStep: qt_property!(QString; NOTIFY manageChanged),
    manageProgress: qt_property!(i32; NOTIFY manageChanged),
    manageMessage: qt_property!(QString; NOTIFY manageChanged),
    manageSuccess: qt_property!(bool; NOTIFY manageChanged),
    manageCount: qt_property!(i32; NOTIFY manageChanged),
    editDelete: qt_method!(fn(&mut self, index: i32) -> QString),
    editRename: qt_method!(fn(&mut self, index: i32, to: QString) -> QString),
    editDuplicate: qt_method!(fn(&mut self, index: i32, to: QString) -> QString),
    editDeletePath: qt_method!(fn(&mut self, name: QString) -> QString),
    editRenamePath: qt_method!(fn(&mut self, from: QString, to: QString) -> QString),
    editDuplicatePath: qt_method!(fn(&mut self, from: QString, to: QString) -> QString),
    editAdd: qt_method!(fn(&mut self, source: QString, to: QString) -> QString),
    editUndo: qt_method!(fn(&mut self)),
    editClear: qt_method!(fn(&mut self)),
    editText: qt_method!(fn(&self, index: i32) -> QString),
    editResult: qt_method!(fn(&self) -> i32),
    manageStaging: qt_method!(fn(&self, output: QString) -> QString),
    manageStart: qt_method!(
        fn(
            &mut self,
            output: QString,
            password: QString,
            allowDisk: bool,
            newKey: QString,
        ) -> QString
    ),
    manageCancel: qt_method!(fn(&mut self)),
    exportMember: qt_method!(fn(&mut self, index: i32, folder: QString) -> QString),
    openVault:
        qt_method!(fn(&mut self, archive: QString, mode: i32, key: QString, password: QString)),
    lockVault: qt_method!(fn(&mut self)),
    vaultName: qt_method!(fn(&self, index: i32) -> QString),
    vaultKind: qt_method!(fn(&self, index: i32) -> QString),
    vaultSize: qt_method!(fn(&self, index: i32) -> f64),
    requestMedia: qt_method!(fn(&mut self, index: i32, thumbnail: bool) -> bool),
    clearMedia: qt_method!(fn(&mut self, all: bool)),
    mediaFrame: qt_method!(fn(&self) -> i32),
    mediaText: qt_method!(fn(&self) -> QString),
    mediaPages: qt_method!(fn(&self) -> i32),
    mediaPage: qt_method!(fn(&self, page: i32) -> bool),
    playVideo: qt_method!(fn(&self, player: QVariant) -> bool),
    pub engine: std::rc::Weak<qmetaobject::QmlEngine>,
    vault: Option<Session>,
    members: Arc<Vec<Member>>,
    reading: bool,
    discard: bool,
    vaultDeadline: Option<Instant>,
    vaultArchive: PathBuf,
    vaultKey: Option<PathBuf>,
    vaultRecipient: Option<Recipient>,
    edits: Vec<zupt_gui::manage::Edit>,
    manage: Option<manage_impl::ManageRun>,
    export: Option<(usize, PathBuf)>,
    version: qt_property!(QString; NOTIFY changed),
    versionNumber: qt_property!(QString; NOTIFY changed),
    executable: qt_property!(QString; NOTIFY changed),
    defaultKdf: qt_property!(QString; NOTIFY changed),
    ready: qt_property!(bool; NOTIFY changed),
    canFull: qt_property!(bool; NOTIFY changed),
    canBox: qt_property!(bool; NOTIFY changed),
    canSdk: qt_property!(bool; NOTIFY changed),
    vvLevel: qt_property!(bool; NOTIFY changed),
    selfTest: qt_property!(bool; CONST),
    busy: qt_property!(bool; NOTIFY changed),
    status: qt_property!(QString; NOTIFY changed),
    initialTab: qt_property!(i32; CONST),
    initialSources: qt_property!(QStringList; CONST),
    initialArchive: qt_property!(QString; CONST),
    startKeys: qt_method!(
        fn(&mut self, exportOnly: bool, mode: i32, privatePath: QString, publicPath: QString)
    ),
    startCompress: qt_method!(
        fn(
            &mut self,
            sources: QStringList,
            archive: QString,
            codec: i32,
            level: i32,
            dedup: bool,
            solid: bool,
            mode: i32,
            key: QString,
            password: QString,
        )
    ),
    startRead: qt_method!(
        fn(
            &mut self,
            extract: bool,
            archive: QString,
            output: QString,
            mode: i32,
            key: QString,
            password: QString,
        )
    ),
    startInfo: qt_method!(fn(&mut self, archive: QString)),
    startDisk: qt_method!(
        fn(
            &mut self,
            restore: bool,
            archive: QString,
            image: QString,
            dedup: bool,
            confirmed: bool,
            password: QString,
        )
    ),
    localPath: qt_method!(fn(&self, url: QUrl) -> QString),
    poll: qt_method!(fn(&mut self)),
    cancelAll: qt_method!(fn(&mut self)),
    windowReady: qt_method!(fn(&self, tabCount: i32)),
    cli: Option<Arc<Cli>>,
    desktop: Option<Desktop>,
    discovery: Option<mpsc::Receiver<io::Result<Cli>>>,
    active: [bool; 8],
    shown: Rc<Cell<bool>>,
    presented: Cell<bool>,
    close_deadline: Option<Instant>,
    pub unclean_exit: bool,
}

fn path(value: &QString) -> PathBuf {
    #[cfg(windows)]
    let typed: PathBuf = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(value.to_slice()).into()
    };
    #[cfg(not(windows))]
    let typed = PathBuf::from(value.to_string());
    expand_home(typed)
}

/// Fields suggest "~/name"; no shell expands it before the CLI runs.
fn expand_home(typed: PathBuf) -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|home| Path::new(home).is_absolute());
    match (home, typed.strip_prefix("~")) {
        (Some(home), Ok(rest)) => Path::new(&home).join(rest),
        _ => typed,
    }
}

fn optional_path(value: &QString) -> Option<PathBuf> {
    (!value.is_empty()).then(|| path(value))
}

fn display(path: &Path) -> QString {
    path.to_string_lossy().as_ref().into()
}

fn recipient(mode: i32) -> io::Result<Recipient> {
    match mode {
        0 => Ok(Recipient::Hybrid),
        1 => Ok(Recipient::Full),
        2 => Ok(Recipient::Sdk),
        3 => Ok(Recipient::Box),
        _ => Err(io::Error::other("Select a recipient mode.")),
    }
}

fn secret(value: &QString) -> io::Result<Option<Zeroizing<String>>> {
    if value.is_empty() {
        return Ok(None);
    }
    String::from_utf16(value.to_slice())
        .map(|value| Some(Zeroizing::new(value)))
        .map_err(|_| io::Error::other("The password contains invalid Unicode."))
}

impl Backend {
    pub fn new(selection: Selection, selfTest: bool, shown: Rc<Cell<bool>>) -> Self {
        let mut result = Self {
            shown,
            selfTest,
            versionNumber: "?".into(),
            status: "Locating the ZUPT CLI…".into(),
            ..Default::default()
        };
        match selection {
            Selection::Keys => {}
            Selection::Compress(paths) => {
                result.initialTab = 1;
                result.initialSources = paths.iter().map(|p| display(p)).collect();
            }
            Selection::Extract(path) => {
                result.initialTab = 2;
                result.initialArchive = display(&path);
            }
        }
        let (tx, rx) = mpsc::channel();
        match std::thread::Builder::new()
            .name("zupt-gui-discovery".into())
            .spawn(move || {
                let _ = tx.send(if selfTest {
                    Cli::for_self_test()
                } else {
                    Cli::discover()
                });
            }) {
            Ok(_) => result.discovery = Some(rx),
            Err(error) => result.status = format!("Could not start CLI discovery: {error}").into(),
        }
        result
    }

    fn context(&self) -> io::Result<(&Cli, &Desktop)> {
        self.cli
            .as_deref()
            .zip(self.desktop.as_ref())
            .ok_or_else(|| io::Error::other("The ZUPT CLI is unavailable."))
    }

    fn start(&mut self, slot: Slot, run: impl FnOnce(&Self) -> io::Result<()>) {
        let index = slot as usize;
        if self.active[index] {
            self.jobLog(slot as i32, "An operation is already running here.".into());
            return;
        }
        match run(self) {
            Ok(()) => {
                self.active[index] = true;
                self.busy = true;
                self.jobStarted(slot as i32);
                self.changed();
            }
            Err(error) => self.jobFinished(slot as i32, -1, error.to_string().into()),
        }
    }

    fn startKeys(
        &mut self,
        exportOnly: bool,
        mode: i32,
        privatePath: QString,
        publicPath: QString,
    ) {
        let slot = if exportOnly {
            Slot::Export
        } else {
            Slot::Generate
        };
        self.start(slot, |this| {
            let (cli, desktop) = this.context()?;
            let mode = recipient(mode)?;
            let private = match optional_path(&privatePath) {
                Some(path) => path,
                None if exportOnly => return Err(io::Error::other("Select the private key.")),
                None => std::env::home_dir()
                    .ok_or_else(|| io::Error::other("Select a private key output path."))?
                    .join("zupt_private.key"),
            };
            let supplied = optional_path(&publicPath);
            let (commands, public) = if exportOnly {
                let public = supplied.unwrap_or_else(|| operations::public_key_path(&private));
                let command = operations::export(mode, &private, &public, &cli.capabilities)
                    .map_err(io::Error::other)?;
                (vec![command], public)
            } else {
                let pair =
                    operations::generate(mode, &private, supplied.as_deref(), &cli.capabilities)
                        .map_err(io::Error::other)?;
                (pair.commands, pair.public_key)
            };
            desktop.start_sequence(slot, commands)?;
            this.keysPrepared(slot as i32, display(&private), display(&public));
            Ok(())
        });
    }

    // The Qt slot mirrors the fields on the compression form.
    #[allow(clippy::too_many_arguments)]
    fn startCompress(
        &mut self,
        sources: QStringList,
        archive: QString,
        codec: i32,
        level: i32,
        dedup: bool,
        solid: bool,
        mode: i32,
        key: QString,
        password: QString,
    ) {
        self.start(Slot::Compress, |this| {
            let (cli, desktop) = this.context()?;
            let sources: Vec<_> = (&sources).into_iter().map(path).collect();
            let key_path = optional_path(&key);
            let key = key_path
                .as_deref()
                .map(|p| recipient(mode).map(|m| (m, p)))
                .transpose()?;
            let archive = optional_path(&archive);
            let codec = match codec {
                0 => Codec::Auto,
                1 => Codec::VaptVupt,
                2 => Codec::Lzhp,
                3 => Codec::Store,
                _ => return Err(io::Error::other("Choose a compression codec.")),
            };
            let level = u8::try_from(level)
                .map_err(|_| io::Error::other("Choose a compression level from 1 to 9."))?;
            let command = Compress {
                sources: &sources,
                archive: archive.as_deref(),
                codec,
                level,
                dedup,
                solid,
                key,
            }
            .command(&cli.capabilities, secret(&password)?)
            .map_err(io::Error::other)?;
            let archive = archive.unwrap_or_else(|| {
                let mut p = sources[0].as_os_str().to_owned();
                p.push(".zupt");
                p.into()
            });
            desktop.start_sequence(Slot::Compress, vec![command])?;
            this.archivePrepared(display(&archive));
            Ok(())
        });
    }

    fn startRead(
        &mut self,
        extract: bool,
        archive: QString,
        output: QString,
        mode: i32,
        key: QString,
        password: QString,
    ) {
        let slot = if extract { Slot::Extract } else { Slot::Verify };
        self.start(slot, |this| {
            let (_, desktop) = this.context()?;
            let credentials = ReadCredentials {
                mode: if mode == -1 {
                    None
                } else {
                    Some(recipient(mode)?)
                },
                key: optional_path(&key),
                password: secret(&password)?,
            };
            let request = ReadRequest {
                kind: if extract {
                    ReadKind::Extract
                } else {
                    ReadKind::Verify
                },
                archive: path(&archive),
                output: optional_path(&output),
                credentials,
            };
            desktop.start_read(slot, request)
        });
    }

    fn startInfo(&mut self, archive: QString) {
        self.start(Slot::Info, |this| {
            let (_, desktop) = this.context()?;
            desktop.start_sequence(
                Slot::Info,
                vec![operations::info(&path(&archive)).map_err(io::Error::other)?],
            )
        });
    }

    fn startDisk(
        &mut self,
        restore: bool,
        archive: QString,
        image: QString,
        dedup: bool,
        confirmed: bool,
        password: QString,
    ) {
        let slot = if restore { Slot::Restore } else { Slot::Backup };
        self.start(slot, |this| {
            let (_, desktop) = this.context()?;
            let archive = path(&archive);
            let image = path(&image);
            let pw = secret(&password)?;
            let command = if restore {
                operations::disk_restore(&archive, &image, confirmed, pw)
            } else {
                operations::disk_backup(&image, &archive, dedup, pw)
            }
            .map_err(io::Error::other)?;
            desktop.start_sequence(slot, vec![command])
        });
    }

    fn localPath(&self, url: QUrl) -> QString {
        super::qt_platform::local_path(url)
    }

    fn openVault(&mut self, archive: QString, mode: i32, key: QString, password: QString) {
        self.lockVault();
        let session = (|| {
            let cli = self
                .cli
                .as_ref()
                .ok_or_else(|| io::Error::other("CLI unavailable"))?;
            let credentials = ReadCredentials {
                mode: if mode == -1 {
                    None
                } else {
                    Some(recipient(mode)?)
                },
                key: optional_path(&key),
                password: secret(&password)?,
            };
            Session::open(Arc::clone(cli), path(&archive), credentials)
        })();
        match session {
            Ok(session) => {
                self.vaultArchive = path(&archive);
                self.vaultKey = optional_path(&key);
                self.vaultRecipient = recipient(mode).ok();
                self.vaultNeedsPassword = !password.is_empty();
                self.vaultLegacyKey = optional_path(&key).is_some_and(|k| operations::is_legacy_key(&k));
                self.vault = Some(session);
                self.vaultDeadline = Some(Instant::now() + Duration::from_secs(7200));
            }
            Err(error) => self.vaultError = error.to_string().into(),
        }
        self.vaultChanged();
    }

    fn lockVault(&mut self) {
        self.reset_manage();
        self.vault = None;
        self.vaultDeadline = None;
        self.members = Arc::default();
        self.vaultReady = false;
        self.vaultCount = 0;
        self.vaultError = QString::default();
        self.reading = false;
        self.clearMedia(true);
        self.vaultChanged();
    }

    fn vaultName(&self, index: i32) -> QString {
        self.members
            .get(index as usize)
            .map(|m| m.name.as_str().into())
            .unwrap_or_default()
    }

    fn vaultKind(&self, index: i32) -> QString {
        self.members
            .get(index as usize)
            .map(|m| m.kind().into())
            .unwrap_or_default()
    }

    fn vaultSize(&self, index: i32) -> f64 {
        self.members
            .get(index as usize)
            .map_or(0.0, |m| m.size as f64)
    }

    fn requestMedia(&mut self, index: i32, thumbnail: bool) -> bool {
        if self.reading
            || !self
                .members
                .get(index as usize)
                .is_some_and(|m| m.previewable(thumbnail))
        {
            return false;
        }
        self.discard = false;
        self.reading = self
            .vault
            .as_ref()
            .is_some_and(|s| s.request(index as usize, thumbnail));
        self.reading
    }

    fn clearMedia(&mut self, all: bool) {
        self.discard = self.reading;
        if let Some(engine) = self.engine.upgrade() {
            super::qt_platform::vault_clear(&engine, all);
        }
    }

    fn playVideo(&self, player: QVariant) -> bool {
        self.engine
            .upgrade()
            .is_some_and(|engine| super::qt_platform::vault_video(&engine, player))
    }

    fn mediaFrame(&self) -> i32 {
        self.engine
            .upgrade()
            .map_or(-1, |engine| super::qt_platform::vault_frame(&engine))
    }

    fn mediaText(&self) -> QString {
        self.engine
            .upgrade()
            .map_or_else(QString::default, |engine| {
                super::qt_platform::vault_text(&engine)
            })
    }

    fn mediaPages(&self) -> i32 {
        self.engine
            .upgrade()
            .map_or(0, |engine| super::qt_platform::vault_pages(&engine))
    }

    fn mediaPage(&self, page: i32) -> bool {
        self.engine
            .upgrade()
            .is_some_and(|engine| super::qt_platform::vault_page(&engine, page))
    }

    fn pollVault(&mut self) {
        let Some(session) = &self.vault else { return };
        if self
            .vaultDeadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.lockVault();
            self.vaultError = "Session expired. Unlock the vault again.".into();
            self.vaultChanged();
            return;
        }
        match session.poll() {
            Ok(Event::Opened(members)) => {
                self.members = members;
                self.vaultCount = self.members.len() as i32;
                self.vaultReady = true;
                self.vaultChanged();
            }
            Ok(Event::Export(index, data)) => {
                if self.finish_export(index, &data).is_none() {
                    self.reading = false;
                }
            }
            Ok(Event::Media(index, thumbnail, data)) => {
                self.reading = false;
                let ok = !self.discard
                    && self.engine.upgrade().is_some_and(|engine| {
                        let kind = self.members[index].kind();
                        // Office documents are rendered to plain text in memory
                        // and shown by the text viewer.
                        let office = (kind == "office")
                            .then(|| zupt_gui::office::render(&self.members[index].name, &data));
                        let (kind, bytes): (&str, &[u8]) = match &office {
                            Some(Some(text)) => ("text", text.as_bytes()),
                            Some(None) => return false,
                            None => (kind, &data),
                        };
                        let valid = match kind {
                            "video" => zupt_gui::vault::video_container(bytes),
                            "audio" => zupt_gui::vault::audio_container(bytes),
                            "pdf" => zupt_gui::vault::pdf_document(bytes),
                            "text" => zupt_gui::vault::text_document(bytes).is_some(),
                            _ => true,
                        };
                        valid
                            && super::qt_platform::vault_load(
                                &engine,
                                index as i32,
                                thumbnail,
                                kind,
                                bytes,
                            )
                    });
                self.vaultMedia(index as i32, thumbnail, ok);
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                let message = if self.vaultReady {
                    "Vault locked. The file could not be verified or the reader stopped."
                } else {
                    "Unable to unlock. Check the encrypted archive, credentials and CLI version."
                };
                self.lockVault();
                self.vaultError = message.into();
                self.vaultChanged();
            }
        }
    }

    fn poll(&mut self) {
        self.pollVault();
        self.pollManage();
        if let Some(rx) = self.discovery.as_ref() {
            let result = match rx.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(io::Error::other("CLI discovery stopped.")))
                }
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                self.discovery = None;
                match result {
                    Ok(cli) => {
                        self.versionNumber = cli.version_number().into();
                        self.version = cli.version.as_str().into();
                        self.executable = display(&cli.executable);
                        self.defaultKdf = cli.capabilities.default_kdf.into();
                        self.canFull = cli.capabilities.pq_only;
                        self.canSdk = cli.capabilities.sdk;
                        self.canBox = cli.capabilities.pq_box;
                        self.vvLevel = cli.capabilities.vv_level;
                        let cli = Arc::new(cli);
                        self.desktop = Some(Desktop::new(Arc::clone(&cli)));
                        self.cli = Some(cli);
                        self.ready = true;
                        self.status = QString::default();
                    }
                    Err(error) => self.status = error.to_string().into(),
                }
                self.changed();
                self.finish_self_test();
            }
        }
        if let (Some(deadline), Some(desktop)) = (self.close_deadline, &self.desktop) {
            // Join only coordinators already finished; preserve UI events during cancellation.
            let outcome = desktop.cancel_and_join_all(Duration::ZERO);
            if outcome.joined || Instant::now() >= deadline {
                self.close_deadline = None;
                self.busy = false;
                self.unclean_exit = !outcome.joined;
                if self.unclean_exit {
                    eprintln!("An active GUI worker did not stop within three seconds.");
                }
                self.changed();
                super::qt_platform::quit_after_frame();
            }
            return;
        }
        // Return to the event loop regularly even when the CLI emits many lines.
        for _ in 0..128 {
            let Some(event) = self.desktop.as_ref().and_then(Desktop::try_recv) else {
                break;
            };
            match event {
                DesktopEvent::Process {
                    slot,
                    event: JobEvent::Command(line) | JobEvent::Log(line),
                    ..
                } => self.jobLog(slot as i32, line.into()),
                DesktopEvent::Process {
                    slot,
                    event: JobEvent::Progress(n),
                    ..
                } => self.jobProgress(slot as i32, n.into()),
                DesktopEvent::Process {
                    event: JobEvent::Finished { .. },
                    ..
                } => {}
                DesktopEvent::Notice { slot, message } => self.jobLog(slot as i32, message.into()),
                DesktopEvent::Finished { slot, code, error } => {
                    self.active[slot as usize] = false;
                    self.busy = self.active.iter().any(|v| *v);
                    let status = error.unwrap_or_else(|| {
                        if code == 0 {
                            if slot == Slot::Verify {
                                "All checksums passed.".into()
                            } else {
                                "Done.".into()
                            }
                        } else {
                            format!("Operation failed (exit {code}).")
                        }
                    });
                    self.jobFinished(slot as i32, code, status.into());
                    self.changed();
                }
            }
        }
    }

    fn cancelAll(&mut self) {
        self.manageCancel();
        if let Some(desktop) = &self.desktop {
            desktop.request_cancel_all();
            self.close_deadline
                .get_or_insert_with(|| Instant::now() + Duration::from_secs(3));
        }
    }

    fn windowReady(&self, tabCount: i32) {
        self.presented.set(tabCount == 6);
        self.finish_self_test();
    }

    fn finish_self_test(&self) {
        if self.selfTest && self.discovery.is_none() && (self.presented.get() || !self.ready) {
            self.shown.set(self.ready && self.presented.get());
            super::qt_platform::quit_after_frame();
        }
    }
}

#[cfg(test)]
mod signal_tests {
    use super::*;
    use std::{ffi::c_void, ptr};

    #[test]
    fn generated_signal_lookup_matches_live_field_offsets() {
        let backend = Backend::default();
        let base = ptr::from_ref(&backend) as usize;
        let fields = [
            ptr::addr_of!(backend.changed).cast::<u8>(),
            ptr::addr_of!(backend.jobStarted).cast::<u8>(),
            ptr::addr_of!(backend.jobLog).cast::<u8>(),
            ptr::addr_of!(backend.jobProgress).cast::<u8>(),
            ptr::addr_of!(backend.jobFinished).cast::<u8>(),
            ptr::addr_of!(backend.keysPrepared).cast::<u8>(),
            ptr::addr_of!(backend.archivePrepared).cast::<u8>(),
            ptr::addr_of!(backend.vaultChanged).cast::<u8>(),
            ptr::addr_of!(backend.manageChanged).cast::<u8>(),
            ptr::addr_of!(backend.vaultMedia).cast::<u8>(),
        ];
        // QObject's derive returns an immutable static meta-object. IndexOfMethod
        // needs only the two live argument slots and does not access an object.
        let call = unsafe { (*Backend::static_meta_object()).static_metacall.unwrap() };
        for (index, field) in fields.iter().enumerate() {
            let mut offset = *field as usize - base;
            let mut result = -1i32;
            let args = [
                ptr::from_mut(&mut result).cast::<c_void>(),
                ptr::from_mut(&mut offset).cast::<c_void>(),
            ];
            call(
                ptr::null_mut(),
                crate::qt_platform::index_of_method_call(),
                0,
                args.as_ptr(),
            );
            assert_eq!(result, index as i32);
        }
    }
}
