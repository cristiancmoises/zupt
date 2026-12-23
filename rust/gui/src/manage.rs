// SPDX-License-Identifier: AGPL-3.0-or-later
//! Edit an archive by rebuilding it into a new one.
//!
//! The CLI has no add, delete or rename operation, so an edit extracts the
//! archive into a private temporary directory, changes that tree, compresses
//! it into a new archive, tests the result and compares a fresh extraction
//! with the edited tree before the new file appears under its final name. The
//! original archive is never modified and an existing file is never replaced.
//! The temporary plaintext is removed on every exit path; deleting a file does
//! not guarantee that the storage forgets it, so the runtime directory (normally
//! memory-backed) is preferred and disk use is reported to the caller.

use crate::job::{Job, JobEvent};
use crate::capabilities::{Capabilities, Protection, Recipient};
use crate::operations::{self, Codec, Command, Compress, Credentials, ReadAction};
use zeroize::Zeroizing;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Edits accepted in one rebuild.
pub const MAX_EDITS: usize = 1024;
/// Files taken from one added folder, or found in any extracted tree.
pub const MAX_FILES: usize = 500_000;
const MAX_DEPTH: usize = 128;
const MARGIN: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    Delete(String),
    Rename { from: String, to: String },
    Duplicate { from: String, to: String },
    Add { source: PathBuf, to: String },
}

impl Edit {
    /// One line for the pending-changes list.
    pub fn describe(&self) -> String {
        match self {
            Self::Delete(name) => format!("Delete {name}"),
            Self::Rename { from, to } => format!("Rename {from} to {to}"),
            Self::Duplicate { from, to } => format!("Duplicate {from} as {to}"),
            Self::Add { source, to } => format!(
                "Add {} as {to}",
                source.file_name().unwrap_or_default().to_string_lossy()
            ),
        }
    }
}

/// Archive member path: relative, `/`-separated, no empty, `.` or `..` part.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 4095
        && !name.starts_with('/')
        && !name.ends_with('/')
        && name.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.len() <= 255
                && !part.chars().any(|c| c.is_control() || c == '\\')
        })
}

fn under(name: &str, parent: &str) -> bool {
    name.strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Members named `name` or inside the directory `name`.
fn matching(set: &BTreeSet<String>, name: &str) -> Vec<String> {
    set.iter()
        .filter(|m| *m == name || under(m, name))
        .cloned()
        .collect()
}

/// A new path may not equal, hide or sit inside an existing member.
fn conflicts(set: &BTreeSet<String>, name: &str) -> bool {
    set.iter().any(|m| m == name || under(name, m) || under(m, name))
}

/// Files of a regular tree with their sizes. Links and special files are
/// refused: the archive format cannot store them.
pub fn list_tree(root: &Path) -> Result<BTreeMap<String, u64>, String> {
    fn walk(
        dir: &Path,
        prefix: &str,
        depth: usize,
        files: &mut BTreeMap<String, u64>,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("The folder is nested too deeply.".into());
        }
        let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read a folder ({})", e.kind()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Cannot read a folder ({})", e.kind()))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "A file name is not valid UTF-8.".to_owned())?;
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if !valid_name(&path) {
                return Err("A file name cannot be stored in an archive.".into());
            }
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|e| format!("Cannot read a file ({})", e.kind()))?;
            if meta.is_dir() {
                walk(&entry.path(), &path, depth + 1, files)?;
            } else if meta.is_file() {
                if files.len() >= MAX_FILES {
                    return Err("Too many files.".into());
                }
                files.insert(path, meta.len());
            } else {
                return Err("Links and special files cannot be stored in an archive.".into());
            }
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    walk(root, "", 0, &mut files)?;
    Ok(files)
}

/// The member set that results from `edits`, or why they cannot be applied.
pub fn simulate(catalog: &BTreeSet<String>, edits: &[Edit]) -> Result<BTreeSet<String>, String> {
    if edits.len() > MAX_EDITS {
        return Err("Too many pending changes.".into());
    }
    let mut set = catalog.clone();
    for edit in edits {
        match edit {
            Edit::Delete(name) => {
                let found = matching(&set, name);
                if !valid_name(name) || found.is_empty() {
                    return Err(format!("{name} is not in the archive."));
                }
                for member in found {
                    set.remove(&member);
                }
            }
            Edit::Rename { from, to } | Edit::Duplicate { from, to } => {
                if !valid_name(from) || !valid_name(to) {
                    return Err("Enter a relative path without . or .. parts.".into());
                }
                let found = matching(&set, from);
                if found.is_empty() {
                    return Err(format!("{from} is not in the archive."));
                }
                if from == to || under(to, from) {
                    return Err("Choose a different name outside the original.".into());
                }
                let keep = matches!(edit, Edit::Duplicate { .. });
                let mut next = set.clone();
                if !keep {
                    for member in &found {
                        next.remove(member);
                    }
                }
                if conflicts(&next, to) {
                    return Err(format!("{to} already exists."));
                }
                for member in found {
                    next.insert(format!("{to}{}", &member[from.len()..]));
                }
                set = next;
            }
            Edit::Add { source, to } => {
                if !valid_name(to) {
                    return Err("Enter a relative path without . or .. parts.".into());
                }
                let meta = fs::symlink_metadata(source)
                    .map_err(|e| format!("Cannot read the file to add ({})", e.kind()))?;
                let added: Vec<String> = if meta.is_file() {
                    vec![to.clone()]
                } else if meta.is_dir() {
                    list_tree(source)?
                        .into_keys()
                        .map(|rel| format!("{to}/{rel}"))
                        .collect()
                } else {
                    return Err("Only regular files and folders can be added.".into());
                };
                if added.is_empty() {
                    return Err("The folder contains no files.".into());
                }
                if added.iter().any(|name| conflicts(&set, name)) {
                    return Err(format!("{to} already exists."));
                }
                set.extend(added);
            }
        }
    }
    Ok(set)
}

/// Peak uncompressed tree size while applying `edits` in order starting from
/// `catalog` (member name -> byte size). Accounts for deletes, duplicates and adds.
pub fn peak_bytes(catalog: &BTreeMap<String, u64>, edits: &[Edit]) -> u64 {
    let mut tree = catalog.clone();
    let mut peak = tree.values().fold(0u64, |acc, &n| acc.saturating_add(n));
    for edit in edits {
        match edit {
            Edit::Delete(name) => {
                tree.retain(|k, _| k != name && !under(k, name));
            }
            Edit::Rename { from, to } => {
                if !valid_name(from) || !valid_name(to) || from == to || under(to, from) {
                    continue;
                }
                let moved: Vec<(String, u64)> = tree
                    .iter()
                    .filter(|(k, _)| *k == from || under(k, from))
                    .map(|(k, &v)| (format!("{to}{}", &k[from.len()..]), v))
                    .collect();
                tree.retain(|k, _| k != from && !under(k, from));
                for (k, v) in moved {
                    tree.insert(k, v);
                }
            }
            Edit::Duplicate { from, to } => {
                if !valid_name(from) || !valid_name(to) || from == to || under(to, from) {
                    continue;
                }
                let copied: Vec<(String, u64)> = tree
                    .iter()
                    .filter(|(k, _)| *k == from || under(k, from))
                    .map(|(k, &v)| (format!("{to}{}", &k[from.len()..]), v))
                    .collect();
                for (k, v) in copied {
                    tree.insert(k, v);
                }
            }
            Edit::Add { source, to } => {
                if !valid_name(to) {
                    continue;
                }
                match fs::symlink_metadata(source) {
                    Ok(meta) if meta.is_file() => {
                        tree.insert(to.clone(), meta.len());
                    }
                    Ok(meta) if meta.is_dir() => {
                        if let Ok(files) = list_tree(source) {
                            for (rel, size) in files {
                                tree.insert(format!("{to}/{rel}"), size);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let current = tree.values().fold(0u64, |acc, &n| acc.saturating_add(n));
        peak = peak.max(current);
    }
    peak
}

// ------------------------------------------------------------ file system

/// `root` plus a validated member name, refusing paths that cross a link.
fn join_safe(root: &Path, name: &str) -> Result<PathBuf, String> {
    if !valid_name(name) {
        return Err("Invalid name.".into());
    }
    let mut path = root.to_owned();
    for part in name.split('/') {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("The archive contains a link.".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot read a file ({})", e.kind())),
        }
    }
    Ok(path)
}

fn copy_tree(from: &Path, to: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("nested too deeply"));
    }
    let meta = fs::symlink_metadata(from)?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()), depth + 1)?;
        }
        Ok(())
    } else if meta.is_file() {
        // `create_new` through copy: refuse to follow or overwrite anything.
        let mut input = fs::File::open(from)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut output = options.open(to)?;
        io::copy(&mut input, &mut output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o700;
            fs::set_permissions(to, fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        fs::set_permissions(to, meta.permissions())?;
        Ok(())
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

/// Remove directories left empty by an edit so they cannot block a new name.
fn prune(root: &Path, mut path: PathBuf) {
    while path != root && path.starts_with(root) {
        if fs::remove_dir(&path).is_err() {
            break;
        }
        if !path.pop() {
            break;
        }
    }
}

fn io_message(error: io::Error) -> String {
    format!("Cannot change the files ({})", error.kind())
}

/// Apply `edits` to the extracted tree in `root`.
pub fn apply(root: &Path, edits: &[Edit]) -> Result<(), String> {
    for edit in edits {
        match edit {
            Edit::Delete(name) => {
                let path = join_safe(root, name)?;
                let meta = fs::symlink_metadata(&path).map_err(io_message)?;
                if meta.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                }
                .map_err(io_message)?;
                if let Some(parent) = path.parent() {
                    prune(root, parent.to_owned());
                }
            }
            Edit::Rename { from, to } => {
                let (source, target) = (join_safe(root, from)?, join_safe(root, to)?);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(io_message)?;
                }
                fs::rename(&source, &target).map_err(io_message)?;
                if let Some(parent) = source.parent() {
                    prune(root, parent.to_owned());
                }
            }
            Edit::Duplicate { from, to } => {
                let (source, target) = (join_safe(root, from)?, join_safe(root, to)?);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(io_message)?;
                }
                copy_tree(&source, &target, 0).map_err(io_message)?;
            }
            Edit::Add { source, to } => {
                let target = join_safe(root, to)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(io_message)?;
                }
                copy_tree(source, &target, 0).map_err(io_message)?;
            }
        }
    }
    Ok(())
}

fn same_contents(a: &Path, b: &Path) -> io::Result<bool> {
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut left, mut right) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = a.read(&mut left)?;
        if n == 0 {
            return Ok(b.read(&mut right)? == 0);
        }
        b.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
    }
}

/// `Ok(())` when both trees hold the same files with the same bytes.
pub fn compare_trees(expected: &Path, actual: &Path) -> Result<(), String> {
    let (left, right) = (list_tree(expected)?, list_tree(actual)?);
    if left != right {
        return Err("The rebuilt archive lists different files than expected.".into());
    }
    for name in left.keys() {
        let same = same_contents(&expected.join(name), &actual.join(name))
            .map_err(|e| format!("Cannot compare a file ({})", e.kind()))?;
        if !same {
            return Err("The rebuilt archive differs from the edited files.".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- staging

fn available_bytes(path: &Path) -> Option<u64> {
    let output = std::process::Command::new("df")
        .arg("-Pk")
        .arg("--")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let fields: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    fields.get(3)?.parse::<u64>().ok()?.checked_mul(1024)
}

#[derive(Debug, PartialEq, Eq)]
pub enum StagingChoice {
    /// The per-user runtime directory, normally memory-backed.
    Runtime(PathBuf),
    /// The folder of the new archive: plaintext is written to that disk.
    Disk(PathBuf),
    NoSpace { needed: u64 },
}

/// Space for the extracted tree and for the verification extraction.
pub fn staging_need(expected: u64) -> u64 {
    expected.saturating_mul(2).saturating_add(MARGIN)
}

pub fn choose_staging(expected: u64, output_dir: &Path) -> StagingChoice {
    let needed = staging_need(expected);
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        if runtime.is_dir() && available_bytes(&runtime).is_some_and(|free| free >= needed) {
            return StagingChoice::Runtime(runtime);
        }
    }
    match available_bytes(output_dir) {
        Some(free) if free < needed => StagingChoice::NoSpace { needed },
        _ => StagingChoice::Disk(output_dir.to_owned()),
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A private directory that is removed, with everything in it, on drop.
pub struct Staging {
    root: PathBuf,
}

impl Staging {
    pub fn create(parent: &Path) -> io::Result<Self> {
        for _ in 0..16 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let root = parent.join(format!(
                ".zupt-gui-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&root) {
                Ok(()) => return Ok(Self { root }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("cannot create a private folder"))
    }

    pub fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Partial {
    path: PathBuf,
}

impl Drop for Partial {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------- rebuild

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Extract,
    Edit,
    Compress,
    Test,
    Verify,
    Save,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Self::Extract => "Reading the archive",
            Self::Edit => "Applying changes",
            Self::Compress => "Compressing the new archive",
            Self::Test => "Testing the new archive",
            Self::Verify => "Comparing with the edited files",
            Self::Save => "Saving",
        }
    }
}

pub trait Runner {
    /// Run one CLI command to completion, with `dir` as its working directory.
    fn run(&mut self, step: Step, command: Command, dir: Option<&Path>) -> Result<(), String>;
    fn cancelled(&self) -> bool;
}

type Build<'a, T> = &'a dyn Fn(&Path) -> Result<T, String>;

pub struct Plan<'a> {
    pub output: &'a Path,
    pub edits: &'a [Edit],
    /// Member names of the archive being edited.
    pub catalog: &'a BTreeSet<String>,
    /// Parent of the private directory; see `choose_staging`.
    pub staging_parent: &'a Path,
    /// Extract the original archive into the directory.
    pub extract: Build<'a, Command>,
    /// Commands that create the archive at `.1` from the top-level names `.2`,
    /// run with the edited tree as working directory. `.0` is a private folder
    /// for helper files such as an exported public key.
    #[allow(clippy::type_complexity)]
    pub compress: &'a dyn Fn(&Path, &Path, &[String]) -> Result<Vec<Command>, String>,
    /// Test an archive.
    pub test: Build<'a, Command>,
    /// Extract the new archive into a directory, given the archive path first.
    #[allow(clippy::type_complexity)]
    pub restore: &'a dyn Fn(&Path, &Path) -> Result<Command, String>,
}

fn stop(runner: &dyn Runner) -> Result<(), String> {
    if runner.cancelled() {
        Err("Cancelled.".into())
    } else {
        Ok(())
    }
}

fn top_level(names: &BTreeSet<String>) -> Vec<String> {
    let tops: BTreeSet<&str> = names
        .iter()
        .map(|n| n.split('/').next().unwrap_or(n))
        .collect();
    tops.into_iter().map(str::to_owned).collect()
}

/// Rebuild into `plan.output`; returns the number of files in the new archive.
pub fn rebuild(
    plan: &Plan,
    runner: &mut dyn Runner,
    progress: &mut dyn FnMut(Step),
) -> Result<usize, String> {
    let expected = simulate(plan.catalog, plan.edits)?;
    if expected.is_empty() {
        return Err("The archive would be empty.".into());
    }
    let output_dir = plan
        .output
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = plan
        .output
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.starts_with('-'))
        .ok_or("Choose a name for the new archive.")?;
    if !output_dir.is_dir() {
        return Err("The destination folder does not exist.".into());
    }
    if fs::symlink_metadata(plan.output).is_ok() {
        return Err("A file with that name already exists. Choose a new name.".into());
    }

    let staging = Staging::create(plan.staging_parent)
        .map_err(|e| format!("Cannot create a private working folder ({})", e.kind()))?;
    let (content, verify, helpers) = (
        staging.path().join("content"),
        staging.path().join("verify"),
        staging.path().join("helpers"),
    );
    for dir in [&content, &verify, &helpers] {
        fs::create_dir(dir).map_err(io_message)?;
    }

    progress(Step::Extract);
    runner.run(Step::Extract, (plan.extract)(&content)?, None)?;
    stop(runner)?;
    let original: BTreeSet<String> = list_tree(&content)?.into_keys().collect();
    if &original != plan.catalog {
        return Err("The archive no longer matches the list that was opened.".into());
    }

    progress(Step::Edit);
    apply(&content, plan.edits)?;
    let edited: BTreeSet<String> = list_tree(&content)?.into_keys().collect();
    if edited != expected {
        return Err("The changes did not produce the expected files.".into());
    }
    stop(runner)?;

    let partial = Partial {
        path: output_dir.join(format!(
            ".{file_name}.partial-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )),
    };
    progress(Step::Compress);
    for command in (plan.compress)(&helpers, &partial.path, &top_level(&edited))? {
        runner.run(Step::Compress, command, Some(&content))?;
        stop(runner)?;
    }

    progress(Step::Test);
    runner.run(Step::Test, (plan.test)(&partial.path)?, None)?;
    stop(runner)?;

    progress(Step::Verify);
    runner.run(
        Step::Verify,
        (plan.restore)(&partial.path, &verify)?,
        None,
    )?;
    stop(runner)?;
    compare_trees(&content, &verify)?;

    progress(Step::Save);
    match fs::hard_link(&partial.path, plan.output) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err("A file with that name already exists. Choose a new name.".into());
        }
        // Some file systems have no hard links; the earlier check makes a plain
        // rename safe enough there.
        Err(_) => {
            if fs::symlink_metadata(plan.output).is_ok() {
                return Err("A file with that name already exists. Choose a new name.".into());
            }
            fs::rename(&partial.path, plan.output).map_err(io_message)?;
        }
    }
    Ok(edited.len())
}

// ------------------------------------------------------------ CLI runner

/// Runs each command as a CLI job, polling `cancel` while it works.
pub struct JobRunner {
    pub executable: PathBuf,
    pub cancel: Arc<AtomicBool>,
    pub on_progress: Box<dyn FnMut(Step, u8) + Send>,
}

impl Runner for JobRunner {
    fn run(&mut self, step: Step, command: Command, dir: Option<&Path>) -> Result<(), String> {
        let (events, receiver) = mpsc::channel();
        let job = match dir {
            Some(dir) => Job::start_in(
                dir.to_owned(),
                self.executable.clone(),
                command.args,
                command.password,
                events,
            ),
            None => Job::start(
                self.executable.clone(),
                command.args,
                command.password,
                events,
            ),
        }
        .map_err(|e| format!("Unable to start the CLI ({})", e.kind()))?;
        let mut last = String::new();
        loop {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(JobEvent::Finished { code: 0, error: None }) => return Ok(()),
                Ok(JobEvent::Finished { code, error }) => {
                    let detail = error.unwrap_or(last);
                    let detail: String = detail.chars().take(200).collect();
                    return Err(format!("{} failed ({code}). {detail}", step.label()));
                }
                Ok(JobEvent::Progress(percent)) => (self.on_progress)(step, percent),
                Ok(JobEvent::Log(line)) if !line.trim().is_empty() => last = line,
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.cancel.load(Ordering::Acquire) {
                        job.cancel();
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("The CLI stopped unexpectedly.".into());
                }
            }
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
}

// -------------------------------------------------------- CLI commands

/// How the archive being edited is read, and how the new one is written: the
/// same protection with the same credentials.
pub struct Source<'a> {
    pub archive: &'a Path,
    pub protection: Protection,
    /// Private key for a recipient archive.
    pub key: Option<&'a Path>,
    pub password: Option<&'a Zeroizing<String>>,
    pub caps: &'a Capabilities,
    /// Private ML-KEM-1024 key for the new archive. `None` keeps the key of the
    /// original, whose profile (ML-KEM-1024, or a legacy ML-KEM-768 key) is kept.
    pub upgrade: Option<&'a Path>,
}

impl Source<'_> {
    /// Protection and private key of the archive being written.
    fn writer(&self) -> (Protection, Option<&Path>) {
        match self.upgrade.and_then(|key| Some((operations::key_mode(key)?, key))) {
            Some((mode, key)) => (Protection::Recipient(mode), Some(key)),
            None => (self.protection, self.key),
        }
    }

    /// Read the NEW archive: with the upgrade key when one was chosen.
    fn read_new(&self, action: ReadAction<'_>, archive: &Path) -> Result<Command, String> {
        let (protection, key) = self.writer();
        action
            .command(
                archive,
                protection,
                Credentials {
                    password: self.password.map(|p| Zeroizing::new(p.to_string())),
                    key,
                    mode: None,
                },
                self.caps,
            )
            .map_err(str::to_owned)
    }

    fn credentials(&self) -> Credentials<'_> {
        Credentials {
            password: self.password.map(|p| Zeroizing::new(p.to_string())),
            key: self.key,
            mode: None,
        }
    }

    fn read(&self, action: ReadAction<'_>, archive: &Path) -> Result<Command, String> {
        action
            .command(archive, self.protection, self.credentials(), self.caps)
            .map_err(str::to_owned)
    }

    fn compress(
        &self,
        helpers: &Path,
        archive: &Path,
        names: &[String],
    ) -> Result<Vec<Command>, String> {
        let sources: Vec<PathBuf> = names.iter().map(PathBuf::from).collect();
        let mut commands = Vec::new();
        let (protection, private) = self.writer();
        let (key, password) = match protection {
            Protection::Plain => (None, None),
            Protection::Password => (
                None,
                Some(
                    self.password
                        .map(|p| Zeroizing::new(p.to_string()))
                        .ok_or("Enter the archive password.")?,
                ),
            ),
            Protection::Recipient(mode) => {
                let private = private.ok_or("Select the matching private key.")?;
                let public = helpers.join("recipient.key");
                commands.push(operations::export(mode, private, &public, self.caps).map_err(str::to_owned)?);
                (Some((mode, public)), None)
            }
            Protection::Unknown => return Err("The archive protection is unknown.".into()),
        };
        commands.push(
            Compress {
                sources: &sources,
                archive: Some(archive),
                codec: Codec::Auto,
                level: 7,
                dedup: false,
                solid: false,
                key: key.as_ref().map(|(mode, path)| (*mode, path.as_path())),
            }
            .command(self.caps, password)
            .map_err(str::to_owned)?,
        );
        Ok(commands)
    }
}

/// Edit `source` into the new archive `output`; returns its file count.
#[allow(clippy::too_many_arguments)]
pub fn rebuild_archive(
    source: &Source,
    output: &Path,
    edits: &[Edit],
    catalog: &BTreeSet<String>,
    staging_parent: &Path,
    runner: &mut dyn Runner,
    progress: &mut dyn FnMut(Step),
) -> Result<usize, String> {
    if let Some(key) = source.upgrade {
        // Checked before anything is extracted.
        if !matches!(source.protection, Protection::Recipient(_)) {
            return Err("A new key applies only to key-protected archives.".into());
        }
        let mode = operations::key_mode(key)
            .filter(|m| matches!(m, Recipient::Hybrid | Recipient::Full))
            .ok_or("Choose a hybrid or full post-quantum private key for the new archive.")?;
        if operations::is_legacy_key(key) {
            return Err("The new key is a legacy ML-KEM-768 key. Choose an ML-KEM-1024 key.".into());
        }
        if !source.caps.supports(mode) {
            return Err("The selected CLI does not support this key type.".into());
        }
    }
    let plan = Plan {
        output,
        edits,
        catalog,
        staging_parent,
        extract: &|dir| source.read(ReadAction::Extract(Some(dir)), source.archive),
        compress: &|helpers, archive, names| source.compress(helpers, archive, names),
        test: &|archive| source.read_new(ReadAction::Verify, archive),
        restore: &|archive, dir| source.read_new(ReadAction::Extract(Some(dir)), archive),
    };
    rebuild(&plan, runner, progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn rename(from: &str, to: &str) -> Edit {
        Edit::Rename {
            from: from.into(),
            to: to.into(),
        }
    }

    #[test]
    fn names_must_be_relative_and_clean() {
        for good in ["a", "dir/a.txt", "a b/c d", "é/ç"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "", "/a", "a/", "a//b", "./a", "a/./b", "../a", "a/..", "a\\b", "a\nb", "a\u{7}",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(!valid_name(&"x".repeat(256)));
        assert!(valid_name(&"x".repeat(255)));
    }

    #[test]
    fn delete_removes_files_and_whole_folders() {
        let catalog = set(&["a", "d/x", "d/y", "dd"]);
        assert_eq!(
            simulate(&catalog, &[Edit::Delete("d".into())]).unwrap(),
            set(&["a", "dd"])
        );
        assert_eq!(
            simulate(&catalog, &[Edit::Delete("a".into())]).unwrap(),
            set(&["d/x", "d/y", "dd"])
        );
        assert!(simulate(&catalog, &[Edit::Delete("missing".into())]).is_err());
        assert!(simulate(&catalog, &[Edit::Delete("../a".into())]).is_err());
    }

    #[test]
    fn rename_moves_folders_and_refuses_collisions() {
        let catalog = set(&["a", "d/x", "d/y"]);
        assert_eq!(
            simulate(&catalog, &[rename("d", "e/f")]).unwrap(),
            set(&["a", "e/f/x", "e/f/y"])
        );
        assert_eq!(
            simulate(&catalog, &[rename("a", "A")]).unwrap(),
            set(&["A", "d/x", "d/y"])
        );
        for (from, to) in [("a", "d"), ("a", "d/x"), ("d", "a"), ("d", "d/in"), ("a", "a")] {
            assert!(simulate(&catalog, &[rename(from, to)]).is_err(), "{from}->{to}");
        }
        assert!(simulate(&catalog, &[rename("zz", "q")]).is_err());
        assert!(simulate(&catalog, &[rename("a", "a/b")]).is_err());
    }

    #[test]
    fn duplicate_keeps_the_original() {
        let catalog = set(&["a", "d/x"]);
        assert_eq!(
            simulate(
                &catalog,
                &[Edit::Duplicate {
                    from: "d".into(),
                    to: "copy".into()
                }]
            )
            .unwrap(),
            set(&["a", "d/x", "copy/x"])
        );
        assert!(simulate(
            &catalog,
            &[Edit::Duplicate {
                from: "a".into(),
                to: "d".into()
            }]
        )
        .is_err());
    }

    #[test]
    fn edits_apply_in_order_against_the_changing_set() {
        let catalog = set(&["a"]);
        let edits = [rename("a", "b"), rename("b", "c"), Edit::Delete("c".into())];
        assert!(simulate(&catalog, &edits).unwrap().is_empty());
        assert!(simulate(&catalog, &[rename("b", "c")]).is_err());
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zupt-manage-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, name: &str, body: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    #[test]
    fn tree_edits_match_the_simulation_and_prune_empty_folders() {
        let root = scratch("apply");
        for (name, body) in [("a", "1"), ("d/x", "2"), ("d/y", "3"), ("e/z", "4")] {
            write(&root, name, body);
        }
        let outside = scratch("outside");
        write(&outside, "added.txt", "5");
        write(&outside, "pack/one", "6");
        let edits = [
            Edit::Delete("e/z".into()),
            Edit::Add {
                source: outside.join("added.txt"),
                to: "e".into(),
            },
            rename("d/x", "moved/x2"),
            Edit::Duplicate {
                from: "d".into(),
                to: "d2".into(),
            },
            Edit::Add {
                source: outside.join("pack"),
                to: "deep/pack".into(),
            },
        ];
        let catalog = set(&["a", "d/x", "d/y", "e/z"]);
        let expected = simulate(&catalog, &edits).unwrap();
        apply(&root, &edits).unwrap();
        assert_eq!(list_tree(&root).unwrap().into_keys().collect::<BTreeSet<_>>(), expected);
        assert_eq!(fs::read_to_string(root.join("e")).unwrap(), "5");
        assert_eq!(fs::read_to_string(root.join("moved/x2")).unwrap(), "2");
        assert_eq!(fs::read_to_string(root.join("d2/y")).unwrap(), "3");
        assert_eq!(fs::read_to_string(root.join("deep/pack/one")).unwrap(), "6");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_never_followed_or_accepted() {
        let root = scratch("links");
        let outside = scratch("target");
        write(&outside, "secret", "s");
        write(&root, "real", "r");
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        assert!(list_tree(&root).is_err());
        assert!(apply(&root, &[Edit::Delete("escape/secret".into())]).is_err());
        assert!(apply(&root, &[rename("real", "escape/x")]).is_err());
        assert!(outside.join("secret").exists());
        let added = scratch("added");
        std::os::unix::fs::symlink(&outside, added.join("link")).unwrap();
        let catalog = set(&["real"]);
        let edit = Edit::Add {
            source: added.join("link"),
            to: "n".into(),
        };
        assert!(simulate(&catalog, &[edit]).is_err());
        for dir in [&root, &outside, &added] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn tree_comparison_detects_changed_bytes_and_missing_files() {
        let (a, b) = (scratch("cmp-a"), scratch("cmp-b"));
        for root in [&a, &b] {
            write(root, "x/y", "same");
            write(root, "z", "also");
        }
        assert!(compare_trees(&a, &b).is_ok());
        write(&b, "z", "ALSO");
        let error = compare_trees(&a, &b).unwrap_err();
        assert!(error.contains("differs"), "same size, different bytes: {error}");
        write(&b, "z", "also");
        write(&b, "extra", "1");
        assert!(compare_trees(&a, &b).is_err());
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[cfg(unix)]
    #[test]
    fn staging_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let parent = scratch("stage");
        let path;
        {
            let staging = Staging::create(&parent).unwrap();
            path = staging.path().to_owned();
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700);
            write(&path, "plain/secret", "x");
        }
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&parent);
    }

    /// Stands in for the CLI: "extract" materialises a tree, "compress" records
    /// what it was given and writes a marker, the others only count calls.
    struct Fake {
        tree: Vec<(&'static str, &'static str)>,
        calls: RefCell<Vec<Step>>,
        corrupt_verify: bool,
        fail_at: Option<Step>,
        cancel_after: Option<Step>,
        compress_dir: RefCell<Option<PathBuf>>,
        sources: RefCell<Vec<String>>,
    }

    impl Runner for Fake {
        fn run(&mut self, step: Step, command: Command, dir: Option<&Path>) -> Result<(), String> {
            self.calls.borrow_mut().push(step);
            if self.fail_at == Some(step) {
                return Err(format!("{} failed", step.label()));
            }
            let arg = |i: usize| PathBuf::from(&command.args[i]);
            match step {
                Step::Extract => {
                    let out = arg(0);
                    for (name, body) in &self.tree {
                        write(&out, name, body);
                    }
                }
                Step::Compress => {
                    *self.compress_dir.borrow_mut() = dir.map(Path::to_owned);
                    *self.sources.borrow_mut() = command.args[1..]
                        .iter()
                        .map(|a| a.to_string_lossy().into_owned())
                        .collect();
                    // Keep the tree the "archive" would hold.
                    fs::write(arg(0), b"archive").unwrap();
                    let snapshot = dir.unwrap().parent().unwrap().join("snapshot");
                    copy_tree(dir.unwrap(), &snapshot, 0).unwrap();
                }
                Step::Verify => {
                    let snapshot = arg(1).parent().unwrap().join("snapshot");
                    copy_tree(&snapshot, &arg(1).join("t"), 0).unwrap();
                    // The runner extracts into the directory itself: flatten.
                    let nested = arg(1).join("t");
                    for entry in fs::read_dir(&nested).unwrap() {
                        let entry = entry.unwrap();
                        fs::rename(entry.path(), arg(1).join(entry.file_name())).unwrap();
                    }
                    fs::remove_dir(&nested).unwrap();
                    if self.corrupt_verify {
                        let first = list_tree(&arg(1)).unwrap().into_keys().next().unwrap();
                        fs::write(arg(1).join(first), "tampered").unwrap();
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn cancelled(&self) -> bool {
            self.cancel_after
                .is_some_and(|step| self.calls.borrow().contains(&step))
        }
    }

    fn fake(tree: Vec<(&'static str, &'static str)>) -> Fake {
        Fake {
            tree,
            calls: RefCell::default(),
            corrupt_verify: false,
            fail_at: None,
            cancel_after: None,
            compress_dir: RefCell::default(),
            sources: RefCell::default(),
        }
    }

    fn command(path: &Path) -> Command {
        Command {
            args: vec![path.as_os_str().to_owned()],
            password: None,
        }
    }

    fn run_plan(
        fake: &mut Fake,
        output: &Path,
        edits: &[Edit],
        catalog: &BTreeSet<String>,
        staging_parent: &Path,
    ) -> Result<usize, String> {
        let plan = Plan {
            output,
            edits,
            catalog,
            staging_parent,
            extract: &|dir| Ok(command(dir)),
            compress: &|_, archive, names| {
                let mut args = vec![archive.as_os_str().to_owned()];
                args.extend(names.iter().map(Into::into));
                Ok(vec![Command {
                    args,
                    password: None,
                }])
            },
            test: &|archive| Ok(command(archive)),
            restore: &|archive, dir| {
                Ok(Command {
                    args: vec![archive.as_os_str().to_owned(), dir.as_os_str().to_owned()],
                    password: None,
                })
            },
        };
        rebuild(&plan, fake, &mut |_| {})
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn rebuild_runs_every_stage_saves_atomically_and_cleans_up() {
        let (out_dir, stage) = (scratch("out"), scratch("stage-parent"));
        let output = out_dir.join("new.zupt");
        let mut runner = fake(vec![("a.txt", "1"), ("d/b.txt", "2")]);
        let catalog = set(&["a.txt", "d/b.txt"]);
        let edits = [rename("a.txt", "z/renamed.txt"), Edit::Delete("d/b.txt".into())];
        let files = run_plan(&mut runner, &output, &edits, &catalog, &stage).unwrap();
        assert_eq!(files, 1);
        assert_eq!(
            *runner.calls.borrow(),
            [Step::Extract, Step::Compress, Step::Test, Step::Verify]
        );
        assert_eq!(*runner.sources.borrow(), ["z"], "only top-level names, relative");
        assert!(runner.compress_dir.borrow().as_ref().unwrap().ends_with("content"));
        assert_eq!(fs::read(&output).unwrap(), b"archive");
        assert_eq!(leftovers(&out_dir), ["new.zupt"], "no partial file left");
        assert!(leftovers(&stage).is_empty(), "plaintext working folder removed");
        for dir in [&out_dir, &stage] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn failures_leave_no_archive_and_no_plaintext() {
        for failing in [Step::Extract, Step::Compress, Step::Test, Step::Verify] {
            let (out_dir, stage) = (scratch("fail-out"), scratch("fail-stage"));
            let output = out_dir.join("new.zupt");
            let mut runner = fake(vec![("a", "1"), ("b", "2")]);
            runner.fail_at = Some(failing);
            let catalog = set(&["a", "b"]);
            let result = run_plan(&mut runner, &output, &[Edit::Delete("b".into())], &catalog, &stage);
            assert!(result.is_err(), "{failing:?}");
            assert!(leftovers(&out_dir).is_empty(), "{failing:?}: {:?}", leftovers(&out_dir));
            assert!(leftovers(&stage).is_empty(), "{failing:?}");
            for dir in [&out_dir, &stage] {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn a_rebuilt_archive_that_differs_is_never_saved() {
        let (out_dir, stage) = (scratch("bad-out"), scratch("bad-stage"));
        let output = out_dir.join("new.zupt");
        let mut runner = fake(vec![("a", "1"), ("b", "2")]);
        runner.corrupt_verify = true;
        let catalog = set(&["a", "b"]);
        let error = run_plan(&mut runner, &output, &[Edit::Delete("b".into())], &catalog, &stage)
            .unwrap_err();
        assert!(error.contains("rebuilt archive"), "{error}");
        assert!(leftovers(&out_dir).is_empty());
        assert!(leftovers(&stage).is_empty());
        for dir in [&out_dir, &stage] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn cancellation_stops_before_the_next_stage() {
        let (out_dir, stage) = (scratch("cancel-out"), scratch("cancel-stage"));
        let output = out_dir.join("new.zupt");
        let mut runner = fake(vec![("a", "1"), ("b", "2")]);
        runner.cancel_after = Some(Step::Extract);
        let catalog = set(&["a", "b"]);
        let error = run_plan(&mut runner, &output, &[Edit::Delete("b".into())], &catalog, &stage)
            .unwrap_err();
        assert_eq!(error, "Cancelled.");
        assert_eq!(*runner.calls.borrow(), [Step::Extract]);
        assert!(leftovers(&out_dir).is_empty() && leftovers(&stage).is_empty());
        for dir in [&out_dir, &stage] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn existing_output_and_changed_archives_are_refused_before_any_write() {
        let (out_dir, stage) = (scratch("ref-out"), scratch("ref-stage"));
        let output = out_dir.join("new.zupt");
        fs::write(&output, "keep me").unwrap();
        let catalog = set(&["a", "b"]);
        let mut runner = fake(vec![("a", "1"), ("b", "2")]);
        let error = run_plan(&mut runner, &output, &[Edit::Delete("b".into())], &catalog, &stage)
            .unwrap_err();
        assert!(error.contains("already exists"));
        assert!(runner.calls.borrow().is_empty(), "nothing was extracted");
        assert_eq!(fs::read_to_string(&output).unwrap(), "keep me");
        fs::remove_file(&output).unwrap();
        // The archive on disk no longer lists what the user was shown.
        let mut runner = fake(vec![("a", "1")]);
        let error = run_plan(&mut runner, &output, &[Edit::Delete("b".into())], &catalog, &stage)
            .unwrap_err();
        assert!(error.contains("no longer matches"), "{error}");
        assert!(leftovers(&out_dir).is_empty() && leftovers(&stage).is_empty());
        // Deleting everything is not an archive.
        let mut runner = fake(vec![("a", "1")]);
        let only = set(&["a"]);
        assert!(run_plan(&mut runner, &output, &[Edit::Delete("a".into())], &only, &stage).is_err());
        for dir in [&out_dir, &stage] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn staging_prefers_the_runtime_directory_only_when_it_fits() {
        let output_dir = scratch("choose");
        // An absurd need can never fit anywhere that reports its space.
        match choose_staging(u64::MAX / 4, &output_dir) {
            StagingChoice::NoSpace { .. } => {}
            StagingChoice::Disk(_) => assert!(available_bytes(&output_dir).is_none()),
            StagingChoice::Runtime(_) => panic!("an impossible size fit"),
        }
        assert!(matches!(
            choose_staging(0, &output_dir),
            StagingChoice::Runtime(_) | StagingChoice::Disk(_)
        ));
        let _ = fs::remove_dir_all(&output_dir);
    }

    #[test]
    fn peak_bytes_accounts_for_duplicates_deletes_and_adds() {
        let outside = scratch("peak");
        let added = outside.join("extra.bin");
        fs::write(&added, vec![0u8; 50]).unwrap();
        let mut catalog = BTreeMap::new();
        catalog.insert("a".to_owned(), 100);
        catalog.insert("dir/b".to_owned(), 200);
        // Duplicate doubles dir/b (300 -> 500), then delete reduces to 300, add adds 50 -> peak stays 500.
        let edits = [
            Edit::Duplicate {
                from: "dir".into(),
                to: "copy".into(),
            },
            Edit::Delete("dir".into()),
            Edit::Add {
                source: added,
                to: "extra.bin".into(),
            },
        ];
        assert_eq!(peak_bytes(&catalog, &edits), 500);
        // Delete before duplicate keeps peak at initial 300.
        let delete_first = [
            Edit::Delete("dir".into()),
            Edit::Duplicate {
                from: "a".into(),
                to: "a2".into(),
            },
        ];
        assert_eq!(peak_bytes(&catalog, &delete_first), 300);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn copy_tree_strips_group_and_other_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("perms");
        let src = root.join("public.txt");
        let dst = root.join("private.txt");
        fs::write(&src, "secret").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
        copy_tree(&src, &dst, 0).unwrap();
        assert_eq!(fs::metadata(&dst).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(fs::metadata(&dst).unwrap().permissions().mode() & 0o700, 0o600);
        let _ = fs::remove_dir_all(&root);
    }
}
