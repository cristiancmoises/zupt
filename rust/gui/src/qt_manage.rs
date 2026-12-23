// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vault actions that change or export files: queued edits, the rebuild into a
//! new archive, and copying one member out. Child of `qt_adapter` so it can
//! reach the private `Backend` state.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use zupt_gui::capabilities::Protection;
use zupt_gui::manage::{
    self, choose_staging, rebuild_archive, simulate, Edit, JobRunner, Source, StagingChoice, Step,
};

pub(super) enum ManageEvent {
    Step(Step),
    Progress(u8),
    Done(Result<usize, String>),
}

pub(super) struct ManageRun {
    events: mpsc::Receiver<ManageEvent>,
    cancel: Arc<AtomicBool>,
    output: PathBuf,
}

const MIB: u64 = 1024 * 1024;

fn canonical_target(target: &Path) -> Option<PathBuf> {
    let name = target.file_name()?;
    let parent = target
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Some(std::fs::canonicalize(parent).ok()?.join(name))
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        return ca == cb;
    }
    if let (Some(ta), Some(tb)) = (canonical_target(a), canonical_target(b)) {
        return ta == tb;
    }
    false
}

impl Backend {
    fn catalog(&self) -> BTreeSet<String> {
        self.members.iter().map(|m| m.name.to_string()).collect()
    }

    fn member_name(&self, index: i32) -> Option<String> {
        self.members
            .get(usize::try_from(index).ok()?)
            .map(|m| m.name.to_string())
    }

    fn queue(&mut self, edit: Edit) -> QString {
        if !self.vaultReady || self.manageBusy {
            return "The vault is not ready for changes.".into();
        }
        let mut candidate = self.edits.clone();
        candidate.push(edit);
        match simulate(&self.catalog(), &candidate) {
            Ok(_) => {
                self.edits = candidate;
                self.manageCount = self.edits.len() as i32;
                self.manageMessage = QString::default();
                self.manageChanged();
                QString::default()
            }
            Err(message) => message.as_str().into(),
        }
    }

    pub(super) fn editDelete(&mut self, index: i32) -> QString {
        match self.member_name(index) {
            Some(name) => self.queue(Edit::Delete(name)),
            None => "Select a file first.".into(),
        }
    }

    pub(super) fn editRename(&mut self, index: i32, to: QString) -> QString {
        match self.member_name(index) {
            Some(from) => self.queue(Edit::Rename {
                from,
                to: to.to_string().trim().to_owned(),
            }),
            None => "Select a file first.".into(),
        }
    }

    pub(super) fn editDuplicate(&mut self, index: i32, to: QString) -> QString {
        match self.member_name(index) {
            Some(from) => self.queue(Edit::Duplicate {
                from,
                to: to.to_string().trim().to_owned(),
            }),
            None => "Select a file first.".into(),
        }
    }

    pub(super) fn editDeletePath(&mut self, name: QString) -> QString {
        self.queue(Edit::Delete(name.to_string().trim().to_owned()))
    }

    pub(super) fn editRenamePath(&mut self, from: QString, to: QString) -> QString {
        self.queue(Edit::Rename {
            from: from.to_string().trim().to_owned(),
            to: to.to_string().trim().to_owned(),
        })
    }

    pub(super) fn editDuplicatePath(&mut self, from: QString, to: QString) -> QString {
        self.queue(Edit::Duplicate {
            from: from.to_string().trim().to_owned(),
            to: to.to_string().trim().to_owned(),
        })
    }

    pub(super) fn editAdd(&mut self, source: QString, to: QString) -> QString {
        let source = path(&source);
        let to = to.to_string().trim().to_owned();
        let to = if to.is_empty() {
            source
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            to
        };
        self.queue(Edit::Add { source, to })
    }

    pub(super) fn editUndo(&mut self) {
        if !self.manageBusy && self.edits.pop().is_some() {
            self.manageCount = self.edits.len() as i32;
            self.manageChanged();
        }
    }

    pub(super) fn editClear(&mut self) {
        if !self.manageBusy {
            self.edits.clear();
            self.manageCount = 0;
            self.manageChanged();
        }
    }

    pub(super) fn editText(&self, index: i32) -> QString {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.edits.get(i))
            .map(|edit| edit.describe().as_str().into())
            .unwrap_or_default()
    }

    /// Files the new archive would hold, or -1 if the queue is invalid.
    pub(super) fn editResult(&self) -> i32 {
        simulate(&self.catalog(), &self.edits).map_or(-1, |set| set.len() as i32)
    }

    fn expected_bytes(&self) -> u64 {
        let catalog: BTreeMap<String, u64> = self
            .members
            .iter()
            .map(|m| (m.name.to_string(), m.size))
            .collect();
        manage::peak_bytes(&catalog, &self.edits)
    }

    /// "" when the temporary copy stays in the runtime directory, "disk:<dir>"
    /// when it would be written next to the new archive, otherwise an error.
    pub(super) fn manageStaging(&self, output: QString) -> QString {
        let output = path(&output);
        let dir = output
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match choose_staging(self.expected_bytes(), dir) {
            StagingChoice::Runtime(_) => QString::default(),
            StagingChoice::Disk(dir) => format!("disk:{}", dir.display()).as_str().into(),
            StagingChoice::NoSpace { needed } => format!(
                "Not enough free space: about {} MiB are needed for the temporary copy.",
                needed / MIB + 1
            )
            .as_str()
            .into(),
        }
    }

    pub(super) fn manageStart(
        &mut self,
        output: QString,
        password: QString,
        allowDisk: bool,
        newKey: QString,
    ) -> QString {
        let result = (|| -> Result<(), String> {
            if self.manageBusy || self.manage.is_some() {
                return Err("A change is already in progress.".into());
            }
            if !self.vaultReady || self.vault.is_none() {
                return Err("Unlock the vault first.".into());
            }
            if self.edits.is_empty() {
                return Err("There are no changes to save.".into());
            }
            let cli = self.cli.clone().ok_or("The CLI is unavailable.")?;
            let output = path(&output);
            if output.as_os_str().is_empty() {
                return Err("Choose a name for the new archive.".into());
            }
            if same_path(&output, &self.vaultArchive) {
                return Err("Choose a different file: the original is never replaced.".into());
            }
            let password = secret(&password).map_err(|e| e.to_string())?;
            let key = self.vaultKey.clone();
            let protection = match (&key, &password) {
                (Some(_), None) => Protection::Recipient(
                    key.as_deref()
                        .and_then(operations::key_mode)
                        .or(self.vaultRecipient)
                        .unwrap_or(Recipient::Hybrid),
                ),
                (None, Some(_)) => Protection::Password,
                (Some(_), Some(_)) => return Err("Use either a password or a key.".into()),
                (None, None) => return Err("Enter the archive password.".into()),
            };
            // Optional ML-KEM-1024 key for the new archive; checked again, before
            // any extraction, by the rebuild itself.
            let upgrade = optional_path(&newKey);
            if upgrade.is_some() && !matches!(protection, Protection::Recipient(_)) {
                return Err("A new key applies only to key-protected archives.".into());
            }
            let parent = output
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_owned);
            let staging = match choose_staging(self.expected_bytes(), &parent) {
                StagingChoice::Runtime(dir) => dir,
                StagingChoice::Disk(dir) if allowDisk => dir,
                StagingChoice::Disk(_) => {
                    return Err("Confirm that the temporary copy may be written to disk.".into())
                }
                StagingChoice::NoSpace { needed } => {
                    return Err(format!(
                        "Not enough free space: about {} MiB are needed for the temporary copy.",
                        needed / MIB + 1
                    ))
                }
            };
            let (events, receiver) = mpsc::channel();
            let cancel = Arc::new(AtomicBool::new(false));
            let worker = (
                self.vaultArchive.clone(),
                self.edits.clone(),
                self.catalog(),
                output.clone(),
                Arc::clone(&cancel),
            );
            std::thread::Builder::new()
                .name("zupt-manage".into())
                .spawn(move || {
                    let (archive, edits, catalog, output, cancel) = worker;
                    let progress = events.clone();
                    let mut runner = JobRunner {
                        executable: cli.executable.clone(),
                        cancel,
                        on_progress: Box::new(move |_, percent| {
                            let _ = progress.send(ManageEvent::Progress(percent));
                        }),
                    };
                    let source = Source {
                        archive: &archive,
                        protection,
                        key: key.as_deref(),
                        password: password.as_ref(),
                        caps: &cli.capabilities,
                        upgrade: upgrade.as_deref(),
                    };
                    let step_events = events.clone();
                    let result = rebuild_archive(
                        &source,
                        &output,
                        &edits,
                        &catalog,
                        &staging,
                        &mut runner,
                        &mut |step| {
                            let _ = step_events.send(ManageEvent::Step(step));
                        },
                    );
                    let _ = events.send(ManageEvent::Done(result));
                })
                .map_err(|e| format!("Could not start ({})", e.kind()))?;
            self.manage = Some(ManageRun {
                events: receiver,
                cancel,
                output,
            });
            self.manageBusy = true;
            self.manageSuccess = false;
            self.manageStep = "Starting".into();
            self.manageProgress = 0;
            self.manageMessage = QString::default();
            self.manageChanged();
            Ok(())
        })();
        match result {
            Ok(()) => QString::default(),
            Err(message) => message.as_str().into(),
        }
    }

    pub(super) fn manageCancel(&mut self) {
        if let Some(run) = &self.manage {
            run.cancel.store(true, Ordering::Release);
        }
    }

    pub(super) fn pollManage(&mut self) {
        let Some(run) = &self.manage else { return };
        let mut finished = None;
        loop {
            match run.events.try_recv() {
                Ok(ManageEvent::Step(step)) => {
                    self.manageStep = step.label().into();
                    self.manageProgress = 0;
                }
                Ok(ManageEvent::Progress(percent)) => self.manageProgress = i32::from(percent),
                Ok(ManageEvent::Done(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    finished = Some(Err("The change stopped unexpectedly.".into()));
                    break;
                }
            }
        }
        if let Some(result) = finished {
            let output = self
                .manage
                .take()
                .map(|run| run.output)
                .unwrap_or_default();
            self.manageBusy = false;
            match result {
                Ok(count) => {
                    self.manageSuccess = true;
                    self.edits.clear();
                    self.manageCount = 0;
                    self.manageMessage = format!(
                        "Saved {count} file{} to {}",
                        if count == 1 { "" } else { "s" },
                        output.display()
                    )
                    .as_str()
                    .into();
                }
                Err(message) => {
                    self.manageSuccess = false;
                    self.manageMessage = message.as_str().into();
                }
            }
        }
        self.manageChanged();
    }

    /// Copy one member to `folder` without overwriting anything.
    pub(super) fn exportMember(&mut self, index: i32, folder: QString) -> QString {
        let result = (|| -> Result<(), String> {
            if self.reading || self.export.is_some() || self.manageBusy {
                return Err("Another file is being read. Try again in a moment.".into());
            }
            let member = self
                .members
                .get(usize::try_from(index).map_err(|_| "Select a file first.")?)
                .ok_or("Select a file first.")?;
            let name = member.name.to_string();
            if !manage::valid_name(&name) {
                return Err("This file name cannot be copied safely.".into());
            }
            if !member.exportable() {
                return Err("Only files up to 512 MiB can be copied here; use Extract.".into());
            }
            let folder = path(&folder);
            if !folder.is_dir() {
                return Err("Choose an existing folder.".into());
            }
            let target = folder.join(name.rsplit('/').next().unwrap_or(&name));
            if std::fs::symlink_metadata(&target).is_ok() {
                return Err("A file with that name already exists there.".into());
            }
            let session = self.vault.as_ref().ok_or("Unlock the vault first.")?;
            if !session.export(index as usize) {
                return Err("The vault is busy. Try again in a moment.".into());
            }
            self.reading = true;
            self.export = Some((index as usize, target));
            self.manageMessage = QString::default();
            self.manageSuccess = false;
            Ok(())
        })();
        match result {
            Ok(()) => QString::default(),
            Err(message) => message.as_str().into(),
        }
    }

    /// Called with the payload of an export request. `None` when the event is
    /// an ordinary preview.
    pub(super) fn finish_export(&mut self, index: usize, data: &[u8]) -> Option<()> {
        if self.export.as_ref().map(|(i, _)| *i) != Some(index) {
            return None;
        }
        let (_, target) = self.export.take()?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options
            .open(&target)
            .and_then(|mut file| file.write_all(data).and_then(|()| file.sync_all()));
        self.reading = false;
        match written {
            Ok(()) => {
                self.manageSuccess = true;
                self.manageMessage = format!("Copied to {}", target.display()).as_str().into();
            }
            Err(error) => {
                let _ = std::fs::remove_file(&target);
                self.manageSuccess = false;
                self.manageMessage = format!("Could not copy the file ({})", error.kind())
                    .as_str()
                    .into();
            }
        }
        self.manageChanged();
        Some(())
    }

    /// Forget everything tied to the unlocked archive.
    pub(super) fn reset_manage(&mut self) {
        self.manageCancel();
        self.edits.clear();
        self.export = None;
        self.manageCount = 0;
        self.vaultNeedsPassword = false;
        self.vaultLegacyKey = false;
        self.manageChanged();
    }
}
