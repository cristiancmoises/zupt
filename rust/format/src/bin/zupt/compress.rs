// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compression CLI with platform-specific input collection and publication.
#[cfg(target_os = "linux")]
#[path = "collect.rs"]
pub(super) mod collect;
#[cfg(target_os = "macos")]
#[path = "collect_macos.rs"]
pub(super) mod collect;
#[cfg(windows)]
#[path = "collect_windows.rs"]
pub(super) mod collect;

use super::{
    credentials::Material,
    writer_args::{writer_args, WriterArgs},
};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};
#[cfg(target_os = "linux")]
use std::{
    fs::{self, OpenOptions},
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
};
#[cfg(any(target_os = "macos", windows))]
use zupt_format::writer::PinnedStoreInput;
#[cfg(target_os = "linux")]
use zupt_format::writer::StoreInput;
use zupt_format::{
    password::PasswordKdf,
    writer::{DiskEncryption, WriteOptions},
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

#[cfg(unix)]
pub(super) fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) struct FileIdentity {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

#[cfg(unix)]
impl FileIdentity {
    #[cfg(target_os = "linux")]
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    #[cfg(target_os = "macos")]
    fn from_stat(entry: &libc::stat) -> Self {
        Self {
            dev: entry.st_dev as u64,
            ino: entry.st_ino,
        }
    }

    pub(super) fn matches(&self, metadata: &Metadata) -> bool {
        self.dev == metadata.dev() && self.ino == metadata.ino()
    }

    #[cfg(target_os = "macos")]
    fn matches_stat(&self, entry: &libc::stat) -> bool {
        self.dev == entry.st_dev as u64 && self.ino == entry.st_ino
    }
}

#[cfg(windows)]
pub(super) type FileIdentity = zupt_linux_io::FileIdentity;

pub(super) enum Inputs {
    #[cfg(target_os = "linux")]
    Linux(Vec<StoreInput>),
    #[cfg(target_os = "macos")]
    Macos(Vec<zupt_format::writer::PinnedStoreInput>),
    #[cfg(windows)]
    Windows(Vec<PinnedStoreInput>),
}

impl Inputs {
    pub(super) fn len(&self) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(inputs) => inputs.len(),
            #[cfg(target_os = "macos")]
            Self::Macos(inputs) => inputs.len(),
            #[cfg(windows)]
            Self::Windows(inputs) => inputs.len(),
        }
    }

    pub(super) fn for_each(&self, mut visit: impl FnMut(&str)) {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(inputs) => inputs.iter().for_each(|input| visit(&input.name)),
            #[cfg(target_os = "macos")]
            Self::Macos(inputs) => inputs.iter().for_each(|input| visit(&input.name)),
            #[cfg(windows)]
            Self::Windows(inputs) => inputs.iter().for_each(|input| visit(&input.name)),
        }
    }

    pub(super) fn write(
        &self,
        output: &mut (impl Write + io::Seek),
        metadata: &[Metadata],
        options: WriteOptions,
        threads: usize,
        encryption: DiskEncryption<'_>,
    ) -> io::Result<()> {
        let inputs = match self {
            #[cfg(target_os = "linux")]
            Self::Linux(inputs) => zupt_format::writer::InputSet::Paths(inputs),
            #[cfg(target_os = "macos")]
            Self::Macos(inputs) => zupt_format::writer::InputSet::Pinned(inputs),
            #[cfg(windows)]
            Self::Windows(inputs) => zupt_format::writer::InputSet::Pinned(inputs),
        };
        zupt_format::writer::write_with_inputs(
            output,
            inputs,
            Some(metadata),
            options,
            threads,
            encryption,
        )
    }
}

#[cfg(target_os = "linux")]
struct ExistingOutput {
    entry: Metadata,
    target: Option<Metadata>,
}

#[cfg(target_os = "linux")]
fn existing(path: &Path) -> io::Result<Option<ExistingOutput>> {
    match fs::symlink_metadata(path) {
        Ok(entry) if entry.file_type().is_symlink() => {
            let target = match fs::metadata(path) {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            Ok(Some(ExistingOutput { entry, target }))
        }
        Ok(entry) if entry.is_file() => Ok(Some(ExistingOutput {
            target: Some(entry.clone()),
            entry,
        })),
        Ok(_) => Err(invalid("output must be a regular file or symlink")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// A staging pathname anchored to an open owner-only directory. Renaming
/// the directory's entry in the output parent cannot redirect publication.
#[cfg(target_os = "linux")]
pub(super) struct TempFile(zupt_format::extract::Stage);

#[cfg(target_os = "linux")]
impl TempFile {
    fn path(&self) -> PathBuf {
        self.0.tree().join("payload")
    }

    pub(super) fn publish_new(&self, destination: &Path) -> io::Result<()> {
        fs::hard_link(self.path(), destination)
    }

    fn replace(&self, destination: &Path) -> io::Result<()> {
        fs::rename(self.path(), destination)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn temporary(parent: &File, reserved: &OsStr) -> io::Result<(TempFile, File)> {
    let staged = TempFile(zupt_format::extract::Stage::new(
        parent,
        reserved.as_encoded_bytes(),
    )?);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staged.path())?;
    Ok((staged, file))
}

#[cfg(target_os = "linux")]
struct Output {
    directory: File,
    destination: PathBuf,
    leaf: OsString,
    before: Option<ExistingOutput>,
    previous: Option<FileIdentity>,
    force: bool,
    staged: Option<TempFile>,
    file: Option<File>,
}

#[cfg(target_os = "linux")]
impl Output {
    fn new(path: &Path, force: bool, credential: Option<&Metadata>) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let leaf = path
            .file_name()
            .ok_or_else(|| invalid("invalid output archive name"))?;
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(leaf.as_encoded_bytes())
        {
            return Err(invalid("invalid output archive name"));
        }
        let directory = File::open(parent.join("."))?;
        if !directory.metadata()?.is_dir() {
            return Err(invalid("invalid output directory"));
        }
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let destination = pinned.join(leaf);
        let before = existing(&destination)?;
        let previous = before
            .as_ref()
            .and_then(|output| output.target.as_ref())
            .map(FileIdentity::from_metadata);
        if credential
            .zip(previous.as_ref())
            .is_some_and(|(password, output)| output.matches(password))
        {
            return Err(invalid("output would overwrite the credential file"));
        }
        if before.is_some() && !force && !leaf.as_encoded_bytes().ends_with(b".zupt") {
            return Err(invalid(
                "existing output has no .zupt suffix; use --force to replace it",
            ));
        }
        Ok(Self {
            directory,
            destination,
            leaf: leaf.to_os_string(),
            before,
            previous,
            force,
            staged: None,
            file: None,
        })
    }

    fn directory(&self) -> &File {
        &self.directory
    }

    fn leaf(&self) -> &OsStr {
        &self.leaf
    }

    fn previous(&self) -> Option<FileIdentity> {
        self.previous
    }

    fn stage_file(&mut self) -> io::Result<&mut File> {
        let (staged, file) = temporary(&self.directory, &self.leaf)?;
        self.staged = Some(staged);
        self.file = Some(file);
        Ok(self.file.as_mut().expect("staged output file"))
    }

    fn publish(mut self) -> io::Result<()> {
        self.file
            .take()
            .expect("archive output was staged")
            .sync_all()?;
        if let Some(original) = &self.before {
            if !existing(&self.destination)?
                .is_some_and(|now| same_inode(&now.entry, &original.entry))
            {
                return Err(invalid("destination changed while writing archive"));
            }
        }
        let staged = self.staged.take().expect("archive output was staged");
        if self.before.is_none() && !self.force && !self.leaf.as_encoded_bytes().ends_with(b".zupt")
        {
            staged.publish_new(&self.destination)?;
        } else {
            staged.replace(&self.destination)?;
        }
        drop(staged);
        let _ = self.directory.sync_all();
        Ok(())
    }
}

#[cfg(target_os = "macos")]
struct PriorOutput {
    entry: libc::stat,
    _pin: File,
}

#[cfg(target_os = "macos")]
struct Output {
    directory: File,
    leaf: std::ffi::CString,
    leaf_os: OsString,
    before: Option<PriorOutput>,
    previous: Option<FileIdentity>,
    force: bool,
    staged: Option<zupt_format::private_file::PrivateFile>,
}

#[cfg(target_os = "macos")]
impl Output {
    fn new(path: &Path, force: bool, credential: Option<&Metadata>) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let leaf_os = path
            .file_name()
            .ok_or_else(|| invalid("invalid output archive name"))?
            .to_os_string();
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(leaf_os.as_encoded_bytes())
        {
            return Err(invalid("invalid output archive name"));
        }
        let leaf = std::ffi::CString::new(leaf_os.as_encoded_bytes())?;
        let directory = zupt_format::private_file::open_selected_directory(parent)?;
        let observed = match zupt_linux_io::posix::stat(&directory, &leaf) {
            Ok(entry) if matches!(entry.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK) => {
                Some(entry)
            }
            Ok(_) => return Err(invalid("output must be a regular file or symlink")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let previous = match observed.as_ref() {
            Some(entry) if entry.st_mode & libc::S_IFMT == libc::S_IFLNK => {
                match zupt_linux_io::posix::stat_follow(&directory, &leaf) {
                    Ok(target) => Some(FileIdentity::from_stat(&target)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error),
                }
            }
            Some(entry) => Some(FileIdentity::from_stat(entry)),
            None => None,
        };
        if credential
            .zip(previous.as_ref())
            .is_some_and(|(password, output)| output.matches(password))
        {
            return Err(invalid("output would overwrite the credential file"));
        }
        if observed.is_some() && !force && !leaf_os.as_encoded_bytes().ends_with(b".zupt") {
            return Err(invalid(
                "existing output has no .zupt suffix; use --force to replace it",
            ));
        }
        let before = observed
            .map(|entry| {
                let pin = zupt_linux_io::posix::pin_entry(&directory, &leaf)?;
                let metadata = pin.metadata()?;
                if entry.st_dev != metadata.dev() as libc::dev_t
                    || entry.st_ino != metadata.ino() as libc::ino_t
                {
                    return Err(invalid("destination changed while opening archive"));
                }
                Ok(PriorOutput { entry, _pin: pin })
            })
            .transpose()?;
        Ok(Self {
            directory,
            leaf,
            leaf_os,
            before,
            previous,
            force,
            staged: None,
        })
    }

    fn directory(&self) -> &File {
        &self.directory
    }

    fn leaf(&self) -> &OsStr {
        &self.leaf_os
    }

    fn previous(&self) -> Option<FileIdentity> {
        self.previous
    }

    fn stage_file(&mut self) -> io::Result<&mut File> {
        self.staged = Some(zupt_format::private_file::PrivateFile::new(
            &self.directory,
            self.leaf.as_bytes(),
        )?);
        Ok(self.staged.as_mut().expect("staged output file").file_mut())
    }

    fn publish(self) -> io::Result<()> {
        let staged = self.staged.expect("archive output was staged");
        if self.before.is_none()
            && !self.force
            && !self.leaf_os.as_encoded_bytes().ends_with(b".zupt")
        {
            staged.publish_new(&self.directory, &self.leaf)?;
        } else {
            staged.publish_replace(&self.directory, &self.leaf, || {
                if let Some(original) = &self.before {
                    let current = zupt_linux_io::posix::stat(&self.directory, &self.leaf)?;
                    if !FileIdentity::from_stat(&original.entry).matches_stat(&current)
                        || current.st_mode & libc::S_IFMT != original.entry.st_mode & libc::S_IFMT
                    {
                        return Err(invalid("destination changed while writing archive"));
                    }
                }
                Ok(())
            })?;
        }
        let _ = self.directory.sync_all();
        Ok(())
    }
}

#[cfg(windows)]
struct Output {
    destination: zupt_linux_io::FileDestination,
    mode: zupt_linux_io::PublishMode,
    previous: Option<FileIdentity>,
}

#[cfg(windows)]
impl Output {
    fn new(path: &Path, force: bool, credential: Option<&FileIdentity>) -> io::Result<Self> {
        let destination = zupt_linux_io::FileDestination::new(path)?;
        let before = destination.existing_entry()?;
        if let Some(entry) = &before {
            let referent = entry.referent_identity();
            if credential.is_some_and(|identity| {
                identity == &entry.entry_identity() || Some(*identity) == referent
            }) {
                return Err(invalid("output would overwrite the credential file"));
            }
            if !force
                && !destination
                    .leaf_name()
                    .as_encoded_bytes()
                    .ends_with(b".zupt")
            {
                return Err(invalid(
                    "existing output has no .zupt suffix; use --force to replace it",
                ));
            }
        }
        let previous = before.as_ref().and_then(|entry| entry.referent_identity());
        let mode = match before {
            Some(entry) => zupt_linux_io::PublishMode::ReplaceEntry(entry),
            None => zupt_linux_io::PublishMode::CreateNew,
        };
        Ok(Self {
            destination,
            mode,
            previous,
        })
    }

    fn directory(&self) -> &File {
        self.destination.parent_directory()
    }

    fn leaf(&self) -> &OsStr {
        self.destination.leaf_name()
    }

    fn previous(&self) -> Option<FileIdentity> {
        self.previous
    }

    fn publish<T>(self, write: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        self.destination.publish(self.mode, write)
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut args = args.peekable();
    let WriterArgs {
        options,
        credential,
        kdf,
        threads,
        force,
        verbose,
    } = writer_args(&mut args, false)?;
    let output = PathBuf::from(
        args.next()
            .ok_or_else(|| invalid("missing output archive"))?,
    );
    let mut roots = Vec::new();
    let mut literal = false;
    for arg in args {
        if !literal && arg == "--" {
            literal = true;
            continue;
        }
        if !literal && arg.as_encoded_bytes().starts_with(b"-") {
            return Err(invalid("compress options must precede the output archive"));
        }
        roots.push(PathBuf::from(arg));
    }
    if roots.is_empty() {
        return Err(invalid("missing input files"));
    }
    let (material, credential_identity) = match credential {
        Some(selection) => {
            let (material, identity) = selection.resolve(true)?;
            (Some(material), identity)
        }
        None => (None, None),
    };

    let output = Output::new(&output, force, credential_identity.as_ref())?;
    #[cfg(unix)]
    let mut output = output;
    #[cfg(unix)]
    let (inputs, metadata) = {
        let directory_metadata = output.directory().metadata()?;
        collect::files(
            roots,
            &directory_metadata,
            output.leaf(),
            output.previous().as_ref(),
        )?
    };
    #[cfg(windows)]
    let (inputs, metadata) = {
        let directory_identity = zupt_linux_io::file_identity(output.directory())?;
        collect::files(
            roots,
            &directory_identity,
            output.leaf(),
            output.previous().as_ref(),
        )?
    };
    let codec = options.compression.name();
    let level = options.index_level;
    if verbose {
        let mut index = 0;
        inputs.for_each(|name| {
            eprintln!("  {} ({})", name, super::format_size(metadata[index].len()));
            index += 1;
        });
    }
    let encryption = match material.as_ref() {
        Some(Material::Recipient(key)) => DiskEncryption::Recipient(key),
        Some(Material::Password(password)) => {
            let algorithm = match kdf {
                PasswordKdf::Argon2id => "Argon2id",
                PasswordKdf::Pbkdf2 => "PBKDF2-SHA256",
            };
            let _ = writeln!(
                io::stderr().lock(),
                "  Deriving encryption key ({algorithm})..."
            );
            DiskEncryption::Password(password, kdf)
        }
        None => DiskEncryption::Plain,
    };
    #[cfg(unix)]
    {
        {
            let mut writer = BufWriter::new(output.stage_file()?);
            inputs.write(&mut writer, &metadata, options, threads, encryption)?;
            writer.flush()?;
        }
        output.publish()?;
    }
    #[cfg(windows)]
    output.publish(|output| {
        let mut writer = BufWriter::new(output);
        inputs.write(&mut writer, &metadata, options, threads, encryption)?;
        writer.flush()
    })?;
    let _ = writeln!(
        io::stderr().lock(),
        "  Codec:        {codec} (level {level})"
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn publishing_uses_the_pinned_stage_after_its_parent_entry_is_renamed() -> io::Result<()> {
        let sandbox = zupt_format::extract::Stage::new(&File::open(std::env::temp_dir())?, b"")?;
        let root = sandbox.tree();
        let directory = File::open(&root)?;
        let (staged, mut file) = temporary(&directory, OsStr::new("result.zupt"))?;
        file.write_all(b"verified archive bytes")?;
        file.sync_all()?;
        drop(file);

        let shell = fs::read_dir(&root)?.next().unwrap()?.path();
        assert_eq!(shell.metadata()?.mode() & 0o777, 0o700);
        fs::rename(&shell, root.join("relocated"))?;
        fs::create_dir(&shell)?;
        fs::write(shell.join("unrelated"), b"keep")?;
        let result = root.join("result.zupt");
        staged.replace(&result)?;
        drop(staged);
        assert_eq!(fs::read(result)?, b"verified archive bytes");
        assert_eq!(fs::read(shell.join("unrelated"))?, b"keep");
        Ok(())
    }
}
