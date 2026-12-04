// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::capabilities::Capabilities;
use crate::job::{Job, JobEvent, JoinOutcome};
use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Cli {
    pub executable: PathBuf,
    pub version: String,
    pub capabilities: Capabilities,
}

impl Cli {
    /// Call from a background thread. A broken executable cannot block GUI startup.
    pub fn discover() -> io::Result<Self> {
        Self::discover_from(candidates())
    }

    /// In a self-test an explicit backend must itself work; a nearby fallback
    /// would give a false positive for an incorrectly packaged executable.
    pub fn for_self_test() -> io::Result<Self> {
        let explicit = env::var_os("ZUPT_BIN").filter(|p| !p.is_empty());
        let paths = explicit
            .map(|path| vec![PathBuf::from(path)])
            .unwrap_or_else(candidates);
        Self::discover_from(paths)
    }

    fn discover_from(paths: Vec<PathBuf>) -> io::Result<Self> {
        let debug = ["ZUPT_DEBUG", "VAPTVUPT_DEBUG"]
            .iter()
            .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()));
        let report = |path: &Path, message: &str| {
            if debug {
                eprintln!("  [discovery] {path:?}: {message}");
            }
        };
        let mut seen = HashSet::new();
        for candidate in paths {
            let path = match candidate.canonicalize() {
                Ok(path) => path,
                Err(error) => {
                    report(
                        &candidate,
                        &format!("cannot resolve executable ({})", error.kind()),
                    );
                    continue;
                }
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            if !path.is_file() {
                report(&path, "not a regular file");
                continue;
            }
            let version = match probe(&path, vec!["version".into()], Duration::from_secs(3)) {
                Ok((0, version)) => version,
                Ok((status, _)) => {
                    report(&path, &format!("version exited with status {status}"));
                    continue;
                }
                Err(error) => {
                    report(&path, &format!("version probe failed ({})", error.kind()));
                    continue;
                }
            };
            if Self::parse_version_number(&version) == "?"
                || !version.lines().any(|line| {
                    line.split(';')
                        .next()
                        .is_some_and(|field| field.trim() == "Implementation: Rust")
                })
            {
                report(&path, "missing Rust CLI identity or ZUPT version banner");
                continue;
            }
            let capabilities = Capabilities::detect(&version, || {
                probe(&path, vec!["help".into()], Duration::from_secs(5))
                    .map(|(_, s)| s)
                    .unwrap_or_default()
            });
            report(&path, "selected CLI");
            return Ok(Self {
                executable: path,
                version,
                capabilities,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No runnable ZUPT CLI found. Install the Rust CLI or select its executable with ZUPT_BIN.",
        ))
    }

    pub fn version_number(&self) -> &str {
        Self::parse_version_number(&self.version)
    }

    fn parse_version_number(version: &str) -> &str {
        let mut words = version
            .lines()
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let (Some("zupt" | "vaptvupt"), Some(version)) = (words.next(), words.next()) else {
            return "?";
        };
        let mut parts = version.splitn(3, '.');
        let (Some(major), Some(minor), Some(patch)) = (parts.next(), parts.next(), parts.next())
        else {
            return "?";
        };
        if [major, minor]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            && patch.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && patch
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            version
        } else {
            "?"
        }
    }
}

fn candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for key in ["ZUPT_BIN", "VAPTVUPT_BIN"] {
        if let Some(value) = env::var_os(key).filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(value));
        }
    }
    let names = if cfg!(windows) {
        ["zupt.exe", "vaptvupt.exe"]
    } else {
        ["zupt", "vaptvupt"]
    };
    if let Some(dir) = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_owned))
    {
        paths.extend(names.map(|name| dir.join(name)));
        // From an ordinary Cargo source checkout: rust/gui/target/{debug,release}.
        if let Some(target) = dir.parent().filter(|p| p.ends_with("rust/gui/target")) {
            if let Some(root) = target.ancestors().nth(3) {
                paths.extend(names.map(|name| root.join(name)));
            }
        }
    }
    if let Some(search) = env::var_os("PATH") {
        let dirs = env::split_paths(&search).collect::<Vec<_>>();
        for name in names {
            paths.extend(
                dirs.iter()
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(|dir| dir.join(name)),
            );
        }
    }
    #[cfg(unix)]
    for dir in [
        "/usr/local/bin",
        "/usr/bin",
        "/opt/zupt/bin",
        "/opt/vaptvupt/bin",
        "/opt/homebrew/bin",
        "/data/data/com.termux/files/usr/bin",
        "/app/bin",
    ] {
        paths.extend(names.map(|name| Path::new(dir).join(name)));
    }
    paths
}

pub fn probe(
    executable: &Path,
    args: Vec<OsString>,
    timeout: Duration,
) -> io::Result<(i32, String)> {
    probe_cancellable(executable, args, timeout, &AtomicBool::new(false))
}

pub(crate) fn probe_cancellable(
    executable: &Path,
    args: Vec<OsString>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> io::Result<(i32, String)> {
    if cancel.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "CLI probe cancelled",
        ));
    }
    let (sender, receiver) = mpsc::channel();
    let mut job = Job::start_with_timeout(executable.to_owned(), args, None, sender, timeout)?;
    let deadline = Instant::now() + timeout + Duration::from_secs(1);
    let result = read_report(&receiver, deadline, cancel);
    let joined = if result.is_ok() {
        job.join_timeout(Duration::from_secs(1))
    } else {
        job.cancel_and_join(Duration::from_secs(1))
    };
    match (joined, result) {
        (JoinOutcome::Joined, result) => result,
        (JoinOutcome::TimedOut, Err(error)) => Err(io::Error::new(
            error.kind(),
            format!("{error}; CLI probe cleanup timed out"),
        )),
        (JoinOutcome::TimedOut, Ok(_)) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "CLI probe did not close",
        )),
    }
}

fn read_report(
    receiver: &mpsc::Receiver<JobEvent>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> io::Result<(i32, String)> {
    let mut output = String::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "CLI probe cancelled",
            ));
        }
        let event = match receiver.recv_timeout(remaining.min(Duration::from_millis(25))) {
            Ok(event) => event,
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "CLI probe did not finish in time",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "CLI probe stopped without a result",
                ))
            }
        };
        match event {
            JobEvent::Command(_) | JobEvent::Progress(_) => {}
            JobEvent::Log(line) => {
                if line.len() + 1 > (128 * 1024usize).saturating_sub(output.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CLI probe output exceeded 128 KiB",
                    ));
                }
                output.push_str(&line);
                output.push('\n');
            }
            JobEvent::Finished { code, error } => {
                if let Some(error) = error {
                    return Err(io::Error::other(error));
                }
                return Ok((code, output));
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn skips_legacy_cli_and_requires_successful_rust_version() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("zupt-discovery-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let make_cli = |name: &str, version: &str, status: u8| {
            let path = dir.join(name);
            let script = format!("#!/bin/sh\n[ \"$1\" = version ] || exit 2\nprintf '%s\\n' '{version}'\nexit {status}\n");
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        };
        let old = make_cli("zupt", "zupt 5.2.10", 0);
        let malformed = make_cli("unknown", "other 5.2.10\nImplementation: Rust", 0);
        let report = "zupt 5.2.10 (Rust)\nImplementation: Rust\nCapabilities: pq-only=enabled";
        let broken = make_cli("broken", report, 1);
        let rust = make_cli("vaptvupt", report, 0);
        let rejected = vec![old, malformed, broken];
        let mut candidates = rejected.clone();
        candidates.push(rust.clone());
        let selected = Cli::discover_from(candidates).unwrap();
        let error = Cli::discover_from(rejected).err();
        let expected = rust.canonicalize().unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(selected.executable, expected);
        assert_eq!(error.map(|e| e.kind()), Some(io::ErrorKind::NotFound));
    }
}
