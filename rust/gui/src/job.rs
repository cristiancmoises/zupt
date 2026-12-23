// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded child-process runner used by the GUI controller.
//!
//! The runner never invokes a shell. Passwords travel through the child's
//! anonymous stdin pipe and are excluded from command and diagnostic events.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const JOB_TIMEOUT: Duration = Duration::from_secs(7_200);
const OUTPUT_GRACE: Duration = Duration::from_secs(5);
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
const MAX_LINE: usize = 1024 * 1024;
const MAX_LOG_LINES: usize = 100_000;
const CREDENTIAL_OPTIONS: &[&str] = &[
    "-p",
    "--password",
    "--pass-fd",
    "--pass-file",
    "--password-prompt",
    "--pq",
    "--pq-only",
    "--pq-sdk",
    "--pq-box",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEvent {
    Command(String),
    Log(String),
    Progress(u8),
    Finished { code: i32, error: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinOutcome {
    Joined,
    TimedOut,
}

struct Shared {
    child: Mutex<Option<Child>>,
    cancelled: AtomicBool,
    timed_out: AtomicBool,
    finished: AtomicBool,
}

/// A running CLI job. Dropping it requests cancellation; callers that need to
/// know cleanup completed should use `join_timeout` or `cancel_and_join`.
pub struct Job {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
    watchdog: Option<JoinHandle<()>>,
}

impl Job {
    /// Start the CLI directly with its exact argument vector.
    pub fn start(
        executable: PathBuf,
        args: Vec<OsString>,
        password: Option<Zeroizing<String>>,
        events: mpsc::Sender<JobEvent>,
    ) -> io::Result<Self> {
        Self::start_with_timeout(executable, args, password, events, JOB_TIMEOUT)
    }

    /// Start the CLI with `dir` as its working directory, so relative inputs
    /// are stored under exactly the names they have inside `dir`.
    pub fn start_in(
        dir: PathBuf,
        executable: PathBuf,
        args: Vec<OsString>,
        password: Option<Zeroizing<String>>,
        events: mpsc::Sender<JobEvent>,
    ) -> io::Result<Self> {
        Self::start_inner(executable, args, password, events, JOB_TIMEOUT, Some(dir))
    }

    pub(crate) fn start_with_timeout(
        executable: PathBuf,
        args: Vec<OsString>,
        password: Option<Zeroizing<String>>,
        events: mpsc::Sender<JobEvent>,
        timeout: Duration,
    ) -> io::Result<Self> {
        Self::start_inner(executable, args, password, events, timeout, None)
    }

    fn start_inner(
        executable: PathBuf,
        args: Vec<OsString>,
        password: Option<Zeroizing<String>>,
        events: mpsc::Sender<JobEvent>,
        timeout: Duration,
        dir: Option<PathBuf>,
    ) -> io::Result<Self> {
        let args = prepare_args(args, password.is_some())?;
        if let Some(secret) = password.as_ref() {
            validate_password(secret)?;
        }
        let shared = Arc::new(Shared {
            child: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            timed_out: AtomicBool::new(false),
            finished: AtomicBool::new(false),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("zupt-gui-job".into())
            .spawn(move || {
                run_job(
                    executable,
                    args,
                    password,
                    events,
                    worker_shared,
                    timeout,
                    dir,
                )
            })?;

        let watchdog_shared = Arc::clone(&shared);
        let watchdog = match thread::Builder::new()
            .name("zupt-gui-watchdog".into())
            .spawn(move || watchdog(watchdog_shared, timeout))
        {
            Ok(thread) => thread,
            Err(error) => {
                shared.cancelled.store(true, Ordering::Release);
                kill_child(&shared);
                let mut worker = Some(worker);
                if !wait_thread(&mut worker, Instant::now() + OUTPUT_GRACE) {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "could not start CLI watchdog ({}); worker cleanup exceeded the output grace period and was detached",
                            error.kind()
                        ),
                    ));
                }
                return Err(error);
            }
        };
        Ok(Self {
            shared,
            worker: Some(worker),
            watchdog: Some(watchdog),
        })
    }

    /// Request termination. Safe to call before the process has been spawned.
    pub fn cancel(&self) {
        self.shared.cancelled.store(true, Ordering::Release);
        kill_child(&self.shared);
    }

    pub fn join_timeout(&mut self, timeout: Duration) -> JoinOutcome {
        let deadline = Instant::now() + timeout;
        if !wait_thread(&mut self.worker, deadline) {
            return JoinOutcome::TimedOut;
        }
        if !wait_thread(&mut self.watchdog, deadline) {
            return JoinOutcome::TimedOut;
        }
        JoinOutcome::Joined
    }

    pub fn cancel_and_join(&mut self, timeout: Duration) -> JoinOutcome {
        self.cancel();
        self.join_timeout(timeout)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn wait_thread(handle: &mut Option<JoinHandle<()>>, deadline: Instant) -> bool {
    let Some(thread) = handle.as_ref() else {
        return true;
    };
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if let Some(thread) = handle.take() {
        let _ = thread.join();
    }
    true
}

fn watchdog(shared: Arc<Shared>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if shared.finished.load(Ordering::Acquire) || shared.cancelled.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            if !shared.finished.load(Ordering::Acquire) && !shared.cancelled.load(Ordering::Acquire)
            {
                shared.timed_out.store(true, Ordering::Release);
                kill_child(&shared);
            }
            return;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(25)));
    }
}

fn kill_child(shared: &Shared) {
    if let Ok(mut guard) = shared.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
}

/// Return the portion that could contain CLI options. ZUPT compression accepts
/// a literal-input delimiter only after the archive argument. A delimiter
/// supplied as an option value (for example a comment) cannot hide credentials.
fn options_before_literal_inputs(args: &[OsString]) -> &[OsString] {
    if !matches!(
        args.first().and_then(|s| s.to_str()),
        Some("compress" | "c")
    ) {
        return args;
    }
    let mut position = 1;
    while let Some(arg) = args.get(position) {
        if !arg.as_encoded_bytes().starts_with(b"-") {
            let after_archive = position + 1;
            if let Some(marker) = args[after_archive..].iter().position(|s| s == "--") {
                return &args[..after_archive + marker];
            }
            break;
        }
        match arg.to_str() {
            Some(
                "-l" | "--level" | "-t" | "--threads" | "-b" | "--block" | "-c" | "--comment"
                | "--comment-file" | "--kdf" | "--pass-fd" | "--pass-file" | "--pq" | "--pq-only"
                | "--pq-sdk" | "--pq-box",
            ) => position += 2,
            Some(
                "-S" | "--solid" | "-D" | "--dedup" | "-s" | "--store" | "--vv" | "--vaptvupt"
                | "--lzhp" | "-f" | "--fast" | "-v" | "--verbose" | "-y" | "--force"
                | "--password-prompt",
            ) => position += 1,
            _ => break,
        }
    }
    args
}

pub(crate) fn prepare_args(
    mut args: Vec<OsString>,
    with_password: bool,
) -> io::Result<Vec<OsString>> {
    for arg in options_before_literal_inputs(&args) {
        let text = arg.to_string_lossy();
        let flag = text.split_once('=').map_or(text.as_ref(), |(flag, _)| flag);
        if matches!(flag, "-p" | "--password") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Supply passwords through the separate password field.",
            ));
        }
        if with_password && CREDENTIAL_OPTIONS.contains(&flag) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose only one password or recipient credential.",
            ));
        }
    }
    if !with_password {
        return Ok(args);
    }
    let offset = if args.first().is_some_and(|arg| arg == OsStr::new("disk")) {
        2.min(args.len())
    } else {
        1.min(args.len())
    };
    args.splice(
        offset..offset,
        [OsString::from("--pass-fd"), OsString::from("0")],
    );
    Ok(args)
}

pub(crate) fn validate_password(password: &str) -> io::Result<()> {
    let bytes = password.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 255
        || bytes.iter().any(|byte| matches!(*byte, 0 | b'\r' | b'\n'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Password must be 1..255 UTF-8 bytes without NUL, CR or LF",
        ));
    }
    Ok(())
}

fn display_args(args: &[OsString]) -> String {
    let mut output = Vec::new();
    let mut redact_next = false;
    for arg in args {
        let value = arg.to_string_lossy();
        if redact_next {
            output.push("[redacted]".to_owned());
            redact_next = false;
        } else if value == "-p" || value == "--password" {
            output.push(value.into_owned());
            redact_next = true;
        } else if let Some((name, _)) = value.split_once('=') {
            if name == "-p" || name == "--password" {
                output.push(format!("{name}=[redacted]"));
            } else {
                output.push(value.into_owned());
            }
        } else {
            output.push(value.into_owned());
        }
    }
    output.join(" ")
}

fn run_job(
    executable: PathBuf,
    args: Vec<OsString>,
    mut password: Option<Zeroizing<String>>,
    events: mpsc::Sender<JobEvent>,
    shared: Arc<Shared>,
    timeout: Duration,
    dir: Option<PathBuf>,
) {
    let result = run_child(
        &executable,
        &args,
        &mut password,
        &events,
        &shared,
        timeout,
        dir.as_deref(),
    );
    password.take();
    shared.finished.store(true, Ordering::Release);
    let (code, error) = match result {
        Ok(code) => (code, None),
        Err((code, message)) => (code, Some(message)),
    };
    let _ = events.send(JobEvent::Finished { code, error });
}

fn run_child(
    executable: &PathBuf,
    args: &[OsString],
    password: &mut Option<Zeroizing<String>>,
    events: &mpsc::Sender<JobEvent>,
    shared: &Arc<Shared>,
    timeout: Duration,
    dir: Option<&std::path::Path>,
) -> Result<i32, (i32, String)> {
    let name = executable
        .file_name()
        .unwrap_or_else(|| executable.as_os_str());
    let display = display_args(args);
    send(
        events,
        JobEvent::Command(format!("$ {} {display}", name.to_string_lossy())),
    );

    let mut command = Command::new(executable);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.args(args);
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    command.stdin(if password.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| (-1, format!("Unable to start CLI ({})", error.kind())))?;

    let secret_for_output = password
        .as_ref()
        .map(|secret| Zeroizing::new(secret.to_string()));
    if let Some(mut secret) = password.take() {
        let mut input = Zeroizing::new(secret.as_bytes().to_vec());
        input.push(b'\n');
        secret.zeroize();
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err((-1, "CLI password pipe unavailable".to_owned()));
        };
        let write_result = stdin.write_all(&input);
        drop(stdin);
        input.zeroize();
        if write_result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err((-1, "Unable to send password to CLI".to_owned()));
        }
    }

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err((-1, "CLI output pipe unavailable".to_owned()));
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err((-1, "CLI error pipe unavailable".to_owned()));
    };
    if let Ok(mut guard) = shared.child.lock() {
        *guard = Some(child);
    } else {
        return Err((-1, "CLI process state unavailable".to_owned()));
    }
    let (output_tx, output_rx) = mpsc::sync_channel::<ReaderMessage>(32);
    let out_thread = match spawn_reader(stdout, Stream::Stdout, output_tx.clone()) {
        Ok(thread) => thread,
        Err(_) => {
            let cleanup = stop_child(shared).err();
            let message = cleanup.map_or_else(
                || "Unable to start CLI stdout reader".to_owned(),
                |cleanup| format!("Unable to start CLI stdout reader; {cleanup}"),
            );
            return Err((-1, message));
        }
    };
    let err_thread = match spawn_reader(stderr, Stream::Stderr, output_tx.clone()) {
        Ok(thread) => thread,
        Err(_) => {
            drop(output_rx);
            let cleanup = stop_child(shared).err();
            let mut out_thread = Some(out_thread);
            let reader_stopped = wait_thread(&mut out_thread, Instant::now() + OUTPUT_GRACE);
            let mut message = "Unable to start CLI stderr reader".to_owned();
            if let Some(cleanup) = cleanup {
                message.push_str(&format!("; {cleanup}"));
            }
            if !reader_stopped {
                message.push_str(
                    "; stdout reader did not stop within the output grace period and was detached",
                );
            }
            return Err((-1, message));
        }
    };
    drop(output_tx);
    if shared.cancelled.load(Ordering::Acquire) {
        kill_child(shared);
    }

    let deadline = Instant::now() + timeout;
    let secret = secret_for_output.as_deref().map(String::as_str);
    let mut stdout_parser = OutputParser::default();
    let mut stderr_parser = OutputParser::default();
    let mut total = 0usize;
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut process_code = None;
    let mut post_exit_deadline = None;
    let mut output_error = None;

    loop {
        if Instant::now() >= deadline {
            shared.timed_out.store(true, Ordering::Release);
            kill_child(shared);
            output_error = Some("Timed out".to_owned());
            break;
        }
        if let Ok(mut guard) = shared.child.lock() {
            if let Some(child) = guard.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    process_code = Some(status.code().unwrap_or(-1));
                    post_exit_deadline.get_or_insert_with(|| Instant::now() + OUTPUT_GRACE);
                }
            }
        }
        if post_exit_deadline.is_some_and(|limit| Instant::now() >= limit) {
            output_error = Some("CLI output reader did not close".to_owned());
            break;
        }
        match output_rx.recv_timeout(Duration::from_millis(20)) {
            Ok(ReaderMessage::Data(stream, chunk)) => {
                total = total.saturating_add(chunk.len());
                if total > MAX_OUTPUT {
                    output_error = Some("CLI output exceeded the 16 MiB limit".to_owned());
                    kill_child(shared);
                    break;
                }
                let parser = match stream {
                    Stream::Stdout => &mut stdout_parser,
                    Stream::Stderr => &mut stderr_parser,
                };
                if let Err(message) = parser.push(&chunk, secret, events) {
                    output_error = Some(message);
                    kill_child(shared);
                    break;
                }
            }
            Ok(ReaderMessage::Eof(stream)) => match stream {
                Stream::Stdout => stdout_closed = true,
                Stream::Stderr => stderr_closed = true,
            },
            Ok(ReaderMessage::Failed(stream)) => {
                output_error = Some(match stream {
                    Stream::Stdout => "CLI stdout reader failed".to_owned(),
                    Stream::Stderr => "CLI stderr reader failed".to_owned(),
                });
                kill_child(shared);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                stdout_closed = true;
                stderr_closed = true;
            }
        }
        if process_code.is_some() && stdout_closed && stderr_closed {
            break;
        }
    }

    if let Ok(mut guard) = shared.child.lock() {
        if let Some(child) = guard.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
    // Do not block on reader threads: a descendant may have inherited a pipe.
    // Their data channel is bounded by the overall output cap and is detached
    // if EOF did not arrive within the grace period.
    let reader_eof =
        (stdout_closed && stderr_closed) || (out_thread.is_finished() && err_thread.is_finished());
    if reader_eof {
        let _ = out_thread.join();
        let _ = err_thread.join();
    }
    let mut code = process_code.unwrap_or(-1);
    if let Some(message) = output_error {
        code = if shared.timed_out.load(Ordering::Acquire) {
            -1
        } else {
            code
        };
        return Err((code, message));
    }
    if !reader_eof {
        return Err((code, "CLI output reader did not stop".to_owned()));
    }
    if let Err(message) = stdout_parser.finish(secret, events) {
        return Err((code, message));
    }
    if let Err(message) = stderr_parser.finish(secret, events) {
        return Err((code, message));
    }
    if shared.cancelled.load(Ordering::Acquire) {
        return Err((-1, "Cancelled".to_owned()));
    }
    if shared.timed_out.load(Ordering::Acquire) {
        return Err((-1, "Timed out".to_owned()));
    }
    Ok(code)
}

fn stop_child(shared: &Shared) -> Result<(), String> {
    let mut guard = shared
        .child
        .lock()
        .map_err(|_| "CLI process state lock is unavailable".to_owned())?;
    let Some(child) = guard.as_mut() else {
        return Ok(());
    };
    let kill_error = child.kill().err();
    child.wait().map(|_| ()).map_err(|wait_error| {
        let mut message = format!("could not reap direct CLI process ({})", wait_error.kind());
        if let Some(kill_error) = kill_error {
            message.push_str(&format!("; terminate failed ({})", kill_error.kind()));
        }
        message
    })
}

#[derive(Clone, Copy)]
enum Stream {
    Stdout,
    Stderr,
}

enum ReaderMessage {
    Data(Stream, Vec<u8>),
    Eof(Stream),
    Failed(Stream),
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    stream: Stream,
    sender: mpsc::SyncSender<ReaderMessage>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("zupt-gui-output".into())
        .spawn(move || {
            let mut buffer = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        let _ = sender.send(ReaderMessage::Eof(stream));
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = sender.send(ReaderMessage::Failed(stream));
                        break;
                    }
                    Ok(count) => {
                        if sender
                            .send(ReaderMessage::Data(stream, buffer[..count].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        })
}

fn send(events: &mpsc::Sender<JobEvent>, event: JobEvent) {
    let _ = events.send(event);
}

#[derive(Default)]
struct OutputParser {
    partial: Zeroizing<Vec<u8>>,
    last_progress: Option<u8>,
    log_lines: usize,
}

impl OutputParser {
    fn push(
        &mut self,
        bytes: &[u8],
        secret: Option<&str>,
        events: &mpsc::Sender<JobEvent>,
    ) -> Result<(), String> {
        for &byte in bytes {
            if byte == b'\r' {
                self.emit_line(true, secret, events)?;
            } else if byte == b'\n' {
                self.emit_line(false, secret, events)?;
            } else {
                self.partial.push(byte);
                if self.partial.len() > MAX_LINE {
                    return Err("CLI output line exceeded the 1 MiB limit".to_owned());
                }
            }
        }
        Ok(())
    }

    fn emit_line(
        &mut self,
        carriage_frame: bool,
        secret: Option<&str>,
        events: &mpsc::Sender<JobEvent>,
    ) -> Result<(), String> {
        if self.partial.is_empty() {
            return Ok(());
        }
        let line = Zeroizing::new(String::from_utf8_lossy(&self.partial).into_owned());
        self.partial.zeroize();
        let clean = Zeroizing::new(redact(&line, secret));
        if carriage_frame {
            if let Some(progress) = parse_progress(&clean) {
                if self.last_progress != Some(progress) {
                    self.last_progress = Some(progress);
                    send(events, JobEvent::Progress(progress));
                }
            }
        } else if clean.contains('[') {
            if let Some(progress) = parse_progress(&clean) {
                if self.last_progress != Some(progress) {
                    self.last_progress = Some(progress);
                    send(events, JobEvent::Progress(progress));
                }
            } else if !clean.trim().is_empty() {
                self.log_lines += 1;
                if self.log_lines > MAX_LOG_LINES {
                    return Err("CLI output exceeded the 100,000-line limit".to_owned());
                }
                send(events, JobEvent::Log(clean.to_string()));
            }
        } else if !clean.trim().is_empty() {
            self.log_lines += 1;
            if self.log_lines > MAX_LOG_LINES {
                return Err("CLI output exceeded the 100,000-line limit".to_owned());
            }
            send(events, JobEvent::Log(clean.to_string()));
        }
        Ok(())
    }

    fn finish(
        &mut self,
        secret: Option<&str>,
        events: &mpsc::Sender<JobEvent>,
    ) -> Result<(), String> {
        self.emit_line(false, secret, events)
    }
}

fn parse_progress(line: &str) -> Option<u8> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('%') {
        return None;
    }
    let digits = trimmed
        .strip_suffix('%')?
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .count();
    if digits == 0 || digits > 3 {
        return None;
    }
    let number = &trimmed[trimmed.len() - digits - 1..trimmed.len() - 1];
    let value = number.parse::<u16>().ok()?;
    Some(value.min(100) as u8)
}

fn redact(line: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => line.replace(secret, "[redacted]"),
        _ => line.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn password_validation_is_bounded_and_rejects_line_breaks() {
        assert!(validate_password("ok").is_ok());
        assert!(validate_password(&"é".repeat(127)).is_ok());
        assert!(validate_password(&"é".repeat(128)).is_err());
        for invalid in ["", "a\nb", "a\rb", "a\0b"] {
            assert!(validate_password(invalid).is_err());
        }
    }

    #[test]
    fn password_option_is_inserted_after_subcommand_and_conflicts_rejected() {
        assert_eq!(
            prepare_args(strings(&["compress", "a file"]), true).unwrap(),
            strings(&["compress", "--pass-fd", "0", "a file"])
        );
        assert_eq!(
            prepare_args(strings(&["disk", "backup", "in", "out"]), true).unwrap(),
            strings(&["disk", "backup", "--pass-fd", "0", "in", "out"])
        );
        for option in CREDENTIAL_OPTIONS {
            assert!(prepare_args(strings(&["compress", option]), true).is_err());
        }
        assert!(prepare_args(strings(&["compress", "--password=hidden"]), true).is_err());
    }

    #[test]
    fn credentials_are_options_only_before_a_valid_literal_input_boundary() {
        for flag in ["-p", "--password", "--password=secret"] {
            assert!(prepare_args(strings(&["test", flag, "fixture"]), false).is_err());
        }
        let literal = strings(&[
            "compress",
            "--comment",
            "header",
            "-l",
            "7",
            "a.zupt",
            "--",
            "-p",
            "--pq",
        ]);
        let with_secret = prepare_args(literal.clone(), true).unwrap();
        assert_eq!(&with_secret[3..], &literal[1..]);
        assert_eq!(&with_secret[1..3], strings(&["--pass-fd", "0"]));
        for malformed in [
            strings(&[
                "compress",
                "--comment",
                "--",
                "--password",
                "secret",
                "a.zupt",
                "in",
            ]),
            strings(&[
                "compress",
                "--comment",
                "text",
                "--",
                "--password",
                "secret",
                "a.zupt",
            ]),
            strings(&["extract", "--", "--password", "secret", "a.zupt"]),
        ] {
            assert!(prepare_args(malformed, false).is_err());
        }
    }

    #[test]
    fn command_log_redacts_explicit_password_values() {
        assert_eq!(
            display_args(&strings(&["compress", "-p", "secret", "x"])),
            "compress -p [redacted] x"
        );
        assert_eq!(
            display_args(&strings(&["--password=secret"])),
            "--password=[redacted]"
        );
    }

    #[test]
    fn output_parser_handles_carriage_returns_and_utf8_and_redacts_secret() {
        assert_eq!(parse_progress("x [###] 42%"), Some(42));
        let (tx, rx) = mpsc::channel();
        let mut parser = OutputParser::default();
        parser
            .push("  x [###] 42%\rsecret=top".as_bytes(), Some("top"), &tx)
            .unwrap();
        parser.finish(Some("top"), &tx).unwrap();
        let events: Vec<_> = rx.try_iter().collect();
        assert_eq!(
            events,
            vec![
                JobEvent::Progress(42),
                JobEvent::Log("secret=[redacted]".into())
            ]
        );
    }

    #[test]
    fn ordinary_percent_line_is_not_misreported_as_progress() {
        let (tx, rx) = mpsc::channel();
        let mut parser = OutputParser::default();
        parser.push(b"finished 100%\n", None, &tx).unwrap();
        parser.finish(None, &tx).unwrap();
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            vec![JobEvent::Log("finished 100%".into())]
        );
    }

    #[test]
    fn stdout_and_stderr_partial_lines_never_share_a_parser() {
        let (tx, rx) = mpsc::channel();
        let mut stdout = OutputParser::default();
        let mut stderr = OutputParser::default();
        stdout.push(b"out top", Some("topsecret"), &tx).unwrap();
        stderr.push(b"err top", Some("topsecret"), &tx).unwrap();
        stdout.push(b"secret\n", Some("topsecret"), &tx).unwrap();
        stderr.push(b"secret\n", Some("topsecret"), &tx).unwrap();
        stdout.finish(Some("topsecret"), &tx).unwrap();
        stderr.finish(Some("topsecret"), &tx).unwrap();
        let logs: Vec<_> = rx
            .try_iter()
            .filter_map(|event| match event {
                JobEvent::Log(line) => Some(line),
                _ => None,
            })
            .collect();
        assert_eq!(logs, vec!["out [redacted]", "err [redacted]"]);
    }

    #[test]
    fn reader_retries_interrupted_io_before_data_and_eof() {
        struct InterruptedThenBytes(u8);

        impl Read for InterruptedThenBytes {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                match self.0 {
                    0 => {
                        self.0 = 1;
                        Err(io::ErrorKind::Interrupted.into())
                    }
                    1 => {
                        self.0 = 2;
                        output[0] = b'x';
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }

        let (tx, rx) = mpsc::sync_channel(4);
        let reader = spawn_reader(InterruptedThenBytes(0), Stream::Stdout, tx).unwrap();
        let messages = [
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
        ];
        reader.join().unwrap();
        assert!(matches!(messages.as_slice(), [
            ReaderMessage::Data(Stream::Stdout, bytes),
            ReaderMessage::Eof(Stream::Stdout)
        ] if bytes == b"x"));
    }

    #[test]
    fn bounded_thread_join_returns_without_waiting_for_a_blocked_reader() {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let mut thread = Some(thread::spawn(move || {
            let _ = release_rx.recv();
        }));
        assert!(!wait_thread(
            &mut thread,
            Instant::now() + Duration::from_millis(20)
        ));
        release_tx.send(()).unwrap();
        assert!(wait_thread(
            &mut thread,
            Instant::now() + Duration::from_secs(1)
        ));
    }

    #[test]
    fn arguments_are_not_shell_split() {
        let value = OsString::from("a; touch /tmp/nope $(id)");
        let args = prepare_args(vec![OsString::from("compress"), value.clone()], false).unwrap();
        assert_eq!(args[1], value);
    }

    #[test]
    fn child_process_output_and_status_are_reported() {
        let (tx, rx) = mpsc::channel();
        let executable = std::env::current_exe().unwrap();
        let mut job = Job::start_with_timeout(
            executable,
            strings(&["--help"]),
            None,
            tx,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            job.join_timeout(Duration::from_secs(5)),
            JoinOutcome::Joined
        );
        let events: Vec<_> = rx.try_iter().collect();
        assert!(events
            .iter()
            .any(|event| matches!(event, JobEvent::Log(line) if line.contains("Usage:"))));
        assert!(events.iter().any(|event| matches!(
            event,
            JobEvent::Finished {
                code: 0,
                error: None
            }
        )));
    }

    #[test]
    fn child_timeout_kills_and_reaps_the_direct_process() {
        let (tx, rx) = mpsc::channel();
        let executable = std::env::current_exe().unwrap();
        let mut job = Job::start_with_timeout(
            executable,
            strings(&["--ignored", "sleeping_child_probe", "--nocapture"]),
            None,
            tx,
            Duration::from_millis(150),
        )
        .unwrap();
        assert_eq!(
            job.join_timeout(Duration::from_secs(5)),
            JoinOutcome::Joined
        );
        assert!(rx.try_iter().any(|event| matches!(event, JobEvent::Finished { code: -1, error: Some(message) } if message == "Timed out")));
    }

    #[test]
    fn cancellation_during_startup_is_observed_after_spawn() {
        let (tx, rx) = mpsc::channel();
        let executable = std::env::current_exe().unwrap();
        let mut job = Job::start_with_timeout(
            executable,
            strings(&["--ignored", "sleeping_child_probe", "--nocapture"]),
            None,
            tx,
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(
            job.cancel_and_join(Duration::from_secs(5)),
            JoinOutcome::Joined
        );
        assert!(rx.try_iter().any(|event| matches!(event, JobEvent::Finished { code: -1, error: Some(message) } if message == "Cancelled")));
    }

    #[test]
    #[ignore = "invoked as a child by the bounded timeout regression"]
    fn sleeping_child_probe() {
        thread::sleep(Duration::from_secs(30));
    }
}
