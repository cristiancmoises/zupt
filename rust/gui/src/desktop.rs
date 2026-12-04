// SPDX-License-Identifier: AGPL-3.0-or-later
//! Toolkit-independent desktop job coordination.

use crate::capabilities::{Protection, Recipient};
use crate::discovery::{self, Cli};
use crate::job::{Job, JobEvent, JoinOutcome};
use crate::operations::{self, Command, Credentials, ReadAction};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(u8)]
pub enum Slot {
    Generate = 0,
    Export = 1,
    Compress = 2,
    Extract = 3,
    Verify = 4,
    Info = 5,
    Backup = 6,
    Restore = 7,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopEvent {
    Process {
        slot: Slot,
        step: usize,
        event: JobEvent,
    },
    Notice {
        slot: Slot,
        message: String,
    },
    Finished {
        slot: Slot,
        code: i32,
        error: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadKind {
    Extract,
    Verify,
}

#[derive(Default)]
pub struct ReadCredentials {
    pub password: Option<Zeroizing<String>>,
    pub key: Option<PathBuf>,
    pub mode: Option<Recipient>,
}

pub struct ReadRequest {
    pub kind: ReadKind,
    pub archive: PathBuf,
    pub output: Option<PathBuf>,
    pub credentials: ReadCredentials,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseOutcome {
    pub joined: bool,
    pub remaining: Vec<Slot>,
}

struct Active {
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

/// Owns one independent operation per UI slot and a shared tagged event queue.
pub struct Desktop {
    cli: Arc<Cli>,
    active: Mutex<HashMap<Slot, Active>>,
    sender: mpsc::Sender<DesktopEvent>,
    receiver: Mutex<mpsc::Receiver<DesktopEvent>>,
    closed: AtomicBool,
}

impl Desktop {
    pub fn new(cli: Arc<Cli>) -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            cli,
            active: Mutex::new(HashMap::new()),
            sender,
            receiver: Mutex::new(receiver),
            closed: AtomicBool::new(false),
        }
    }

    /// Run commands in order. A later command starts only when the prior one
    /// exits successfully; this supports key generation followed by export.
    pub fn start_sequence(&self, slot: Slot, commands: Vec<Command>) -> io::Result<()> {
        self.launch(slot, move |cli, cancel, sender| {
            run_sequence(cli, slot, commands, cancel, sender)
        })
    }

    /// Inspect archive protection off-thread before building a read command.
    pub fn start_read(&self, slot: Slot, request: ReadRequest) -> io::Result<()> {
        self.launch(slot, move |cli, cancel, sender| {
            let info = match operations::info(&request.archive) {
                Ok(command) => command,
                Err(message) => {
                    finish_notice(&sender, slot, message);
                    return;
                }
            };
            let (status, report) = match discovery::probe_cancellable(
                &cli.executable,
                info.args,
                Duration::from_secs(15),
                &cancel,
            ) {
                Ok(result) => result,
                Err(_) => {
                    if cancel.load(Ordering::Acquire) {
                        finish_cancelled(&sender, slot);
                    } else {
                        finish_notice(
                            &sender,
                            slot,
                            "Unable to inspect archive protection; the operation was not started.",
                        );
                    }
                    return;
                }
            };
            let protection = Protection::detect(status == 0, &report);
            if protection == Protection::Unknown {
                finish_notice(
                    &sender,
                    slot,
                    "Archive protection could not be determined; the operation was not started.",
                );
                return;
            }
            let password = request.credentials.password;
            let key = request.credentials.key;
            let mode = request.credentials.mode;
            let supplied = Credentials {
                password,
                key: key.as_deref(),
                mode,
            };
            let action = match request.kind {
                ReadKind::Extract => ReadAction::Extract(request.output.as_deref()),
                ReadKind::Verify => ReadAction::Verify,
            };
            let command =
                match action.command(&request.archive, protection, supplied, &cli.capabilities) {
                    Ok(command) => command,
                    Err(message) => {
                        finish_notice(&sender, slot, message);
                        return;
                    }
                };
            run_sequence(cli, slot, vec![command], cancel, sender);
        })
    }

    pub fn try_recv(&self) -> Option<DesktopEvent> {
        self.receiver.lock().ok()?.try_recv().ok()
    }

    pub fn busy(&self, slot: Slot) -> bool {
        self.active
            .lock()
            .ok()
            .and_then(|active| active.get(&slot).map(|job| !job.thread.is_finished()))
            .unwrap_or(false)
    }

    /// Stop accepting work, request cancellation for all slots, and wait no
    /// longer than the supplied total duration.
    pub fn cancel_and_join_all(&self, timeout: Duration) -> CloseOutcome {
        self.request_cancel_all();
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = self
                .active
                .lock()
                .map(|active| {
                    active
                        .iter()
                        .filter_map(|(slot, job)| (!job.thread.is_finished()).then_some(*slot))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_else(|_| vec![]);
            if remaining.is_empty() {
                if let Ok(mut active) = self.active.lock() {
                    for (_, job) in active.drain() {
                        let _ = job.thread.join();
                    }
                }
                return CloseOutcome {
                    joined: true,
                    remaining,
                };
            }
            if Instant::now() >= deadline {
                return CloseOutcome {
                    joined: false,
                    remaining,
                };
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Stop accepting work and signal active operations to cancel without
    /// waiting for their worker threads to exit.
    pub fn request_cancel_all(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(active) = self.active.lock() {
            for job in active.values() {
                job.cancel.store(true, Ordering::Release);
            }
        }
    }

    fn launch<F>(&self, slot: Slot, operation: F) -> io::Result<()>
    where
        F: FnOnce(Arc<Cli>, Arc<AtomicBool>, mpsc::Sender<DesktopEvent>) + Send + 'static,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "desktop controller is closing",
            ));
        }
        let mut active = self
            .active
            .lock()
            .map_err(|_| io::Error::other("desktop job table unavailable"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "desktop controller is closing",
            ));
        }
        if let Some(previous) = active.get(&slot) {
            if !previous.thread.is_finished() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "this UI slot already has an active job",
                ));
            }
        }
        if let Some(previous) = active.remove(&slot) {
            let _ = previous.thread.join();
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let thread_cancel = Arc::clone(&cancel);
        let sender = self.sender.clone();
        let cli = Arc::clone(&self.cli);
        let thread = thread::Builder::new()
            .name(format!("zupt-gui-slot-{}", slot as u8))
            .spawn(move || operation(cli, thread_cancel, sender))?;
        active.insert(slot, Active { cancel, thread });
        Ok(())
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(active) = self.active.lock() {
            for job in active.values() {
                job.cancel.store(true, Ordering::Release);
            }
        }
    }
}

fn run_sequence(
    cli: Arc<Cli>,
    slot: Slot,
    commands: Vec<Command>,
    cancel: Arc<AtomicBool>,
    events: mpsc::Sender<DesktopEvent>,
) {
    if commands.is_empty() {
        finish_notice(&events, slot, "No command was supplied.");
        return;
    }
    let mut result = (0, None);
    for (step, command) in commands.into_iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            result = (-1, Some("Cancelled".to_owned()));
            break;
        }
        let (job_sender, job_receiver) = mpsc::channel();
        let mut job = match Job::start(
            cli.executable.clone(),
            command.args,
            command.password,
            job_sender,
        ) {
            Ok(job) => job,
            Err(error) => {
                let message = error.to_string();
                let _ = events.send(DesktopEvent::Notice {
                    slot,
                    message: message.clone(),
                });
                result = (-1, Some(message));
                break;
            }
        };
        let mut process_result = None;
        loop {
            if cancel.load(Ordering::Acquire) {
                job.cancel();
            }
            match job_receiver.recv_timeout(Duration::from_millis(25)) {
                Ok(event) => {
                    if let JobEvent::Finished { code, error } = &event {
                        process_result = Some((*code, error.clone()));
                    }
                    let _ = events.send(DesktopEvent::Process { slot, step, event });
                    if process_result.is_some() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    job.cancel();
                    process_result = Some((-1, Some("CLI event stream closed".to_owned())));
                    break;
                }
            }
        }
        if job.join_timeout(Duration::from_secs(1)) != JoinOutcome::Joined {
            job.cancel();
            let _ = job.join_timeout(Duration::from_secs(1));
            result = (-1, Some("CLI worker did not stop".to_owned()));
            break;
        }
        result = process_result.unwrap_or((-1, Some("CLI ended without a result".to_owned())));
        if result.0 != 0 || result.1.is_some() {
            break;
        }
    }
    let _ = events.send(DesktopEvent::Finished {
        slot,
        code: result.0,
        error: result.1,
    });
}

fn finish_notice(events: &mpsc::Sender<DesktopEvent>, slot: Slot, message: &str) {
    let _ = events.send(DesktopEvent::Notice {
        slot,
        message: message.to_owned(),
    });
    let _ = events.send(DesktopEvent::Finished {
        slot,
        code: -1,
        error: Some(message.to_owned()),
    });
}

fn finish_cancelled(events: &mpsc::Sender<DesktopEvent>, slot: Slot) {
    let _ = events.send(DesktopEvent::Finished {
        slot,
        code: -1,
        error: Some("Cancelled".to_owned()),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::Capabilities;

    fn controller() -> Desktop {
        Desktop::new(Arc::new(Cli {
            executable: std::env::current_exe().unwrap(),
            version: "test".into(),
            capabilities: Capabilities {
                pq_only: false,
                sdk: false,
                pq_box: false,
                vv_level: true,
                default_kdf: "test",
            },
        }))
    }

    fn command(args: &[&str]) -> Command {
        Command {
            args: args.iter().map(Into::into).collect(),
            password: None,
        }
    }

    #[test]
    fn sequence_stops_after_first_failed_process() {
        let desktop = controller();
        desktop
            .start_sequence(
                Slot::Generate,
                vec![
                    command(&["--not-a-test-harness-option"]),
                    command(&["--help"]),
                ],
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut starts = 0;
        let mut final_code = None;
        while Instant::now() < deadline {
            if let Some(event) = desktop.try_recv() {
                match event {
                    DesktopEvent::Process {
                        event: JobEvent::Command(_),
                        ..
                    } => starts += 1,
                    DesktopEvent::Finished { code, .. } => {
                        final_code = Some(code);
                        break;
                    }
                    _ => {}
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(starts, 1);
        assert!(final_code.is_some_and(|code| code != 0));
    }

    #[test]
    fn slots_run_independently_and_close_cancels_both() {
        let desktop = controller();
        let sleeper = command(&["--ignored", "sleeping_child_probe", "--nocapture"]);
        desktop
            .start_sequence(Slot::Compress, vec![sleeper])
            .unwrap();
        desktop
            .start_sequence(
                Slot::Verify,
                vec![command(&[
                    "--ignored",
                    "sleeping_child_probe",
                    "--nocapture",
                ])],
            )
            .unwrap();
        assert!(desktop.busy(Slot::Compress));
        assert!(desktop.busy(Slot::Verify));
        assert_eq!(
            desktop
                .start_sequence(Slot::Compress, vec![command(&["--help"])])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let outcome = desktop.cancel_and_join_all(Duration::from_secs(3));
        assert!(outcome.joined, "{outcome:?}");
        assert!(outcome.remaining.is_empty());
        assert!(desktop
            .start_sequence(Slot::Info, vec![command(&["--help"])])
            .is_err());
    }

    #[test]
    fn cancel_request_returns_without_joining_and_rejects_new_work() {
        let desktop = controller();
        desktop
            .start_sequence(
                Slot::Compress,
                vec![command(&[
                    "--ignored",
                    "sleeping_child_probe",
                    "--nocapture",
                ])],
            )
            .unwrap();

        let started = Instant::now();
        desktop.request_cancel_all();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(desktop
            .start_sequence(Slot::Info, vec![command(&["--help"])])
            .is_err());

        let outcome = desktop.cancel_and_join_all(Duration::from_secs(3));
        assert!(outcome.joined, "{outcome:?}");
    }

    #[test]
    #[ignore = "invoked as a child process by the desktop cancellation regression"]
    fn sleeping_child_probe() {
        thread::sleep(Duration::from_secs(30));
    }
}
