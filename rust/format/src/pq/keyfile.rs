// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stage complete recipient key files and publish them without replacing a name.
use super::{Mode, RecipientKey};
use std::{
    ffi::{CStr, CString},
    fs::{self, File, Metadata},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
use zupt_linux_io::posix;

fn random_name() -> io::Result<CString> {
    let mut bytes = [0; 16];
    crate::entropy::open()?.read_exact(&mut bytes)?;
    Ok(CString::new(format!(
        ".zupt-{:032x}.tmp",
        u128::from_be_bytes(bytes)
    ))?)
}

fn same_entry(entry: &libc::stat, file: &Metadata) -> bool {
    entry.st_dev == file.dev() as libc::dev_t && entry.st_ino == file.ino() as libc::ino_t
}

fn remove_if_same(parent: &File, name: &CStr, expected: &libc::stat, directory: bool) {
    if let Ok(entry) = posix::stat(parent, name) {
        if (entry.st_dev, entry.st_ino) == (expected.st_dev, expected.st_ino) {
            let _ = posix::remove(parent, name, directory);
        }
    }
}

/// A pinned output directory and key names checked for collisions before generation.
pub struct KeyDestination {
    parent: File,
    leaf: CString,
    companion: Option<CString>,
    public: bool,
}

impl KeyDestination {
    pub fn new(output: &Path, mode: Mode, public: bool) -> io::Result<Self> {
        let name = output
            .file_name()
            .filter(|n| {
                output
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(n.as_encoded_bytes())
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid key output name")
            })?;
        let parent_path = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = File::open(parent_path.join("."))?;
        let leaf = CString::new(name.as_encoded_bytes())?;
        let companion = if !public && matches!(mode, Mode::Sdk | Mode::PqBox) {
            let mut public = name.to_owned();
            public.push(".pub");
            Some(CString::new(public.as_encoded_bytes())?)
        } else {
            None
        };
        for entry in std::iter::once(&leaf).chain(companion.iter()) {
            match posix::stat(&parent, entry) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "key output already exists",
                    ))
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => (),
                Err(err) => return Err(err),
            }
        }
        Ok(Self {
            parent,
            leaf,
            companion,
            public,
        })
    }

    pub fn save(&self, key: &RecipientKey) -> io::Result<()> {
        let workspace = Workspace::new(self)?;
        let mut first = workspace.create(c"key")?;
        if self.public {
            first.file.write_all(&key.public_bytes()?)?;
        } else {
            key.write_private(&mut first.file)?;
        }
        first.file.sync_all()?;
        let second = if self.companion.is_some() {
            let mut entry = workspace.create(c"public")?;
            entry.file.write_all(&key.public_bytes()?)?;
            entry.file.sync_all()?;
            Some(entry)
        } else {
            None
        };
        workspace.publish(&first, &self.leaf)?;
        if let Some((entry, name)) = second.as_ref().zip(self.companion.as_ref()) {
            // A late collision may prevent the second install; retain the recoverable private key.
            workspace.publish(entry, name).map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("private key created; companion public key publication failed: {err}"),
                )
            })?;
        }
        let _ = self.parent.sync_all();
        Ok(())
    }
}

struct Shell {
    name: CString,
    opened: File,
    identity: libc::stat,
}

struct Workspace<'a> {
    destination: &'a KeyDestination,
    storage: Storage,
}

enum Storage {
    Private(Shell),
    // A restrictive umask can make a newly created directory impossible to open on Darwin.
    // On clone-capable filesystems, publication from an already-open file is still atomic.
    #[cfg(target_os = "macos")]
    Clone,
}

impl<'a> Workspace<'a> {
    fn new(destination: &'a KeyDestination) -> io::Result<Self> {
        let parent = &destination.parent;
        loop {
            let name = random_name()?;
            if name == destination.leaf || Some(&name) == destination.companion.as_ref() {
                continue;
            }
            match posix::mkdir(parent, &name, 0o700) {
                Ok(()) => (),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
            let entry = posix::stat(parent, &name)?;
            if entry.st_mode & libc::S_IFMT != libc::S_IFDIR
                || entry.st_uid != posix::effective_uid()
                || entry.st_mode & 0o077 != 0
            {
                return Err(io::Error::other("private key staging directory changed"));
            }
            #[cfg(target_os = "macos")]
            if entry.st_mode & 0o700 != 0o700 {
                remove_if_same(parent, &name, &entry, true);
                posix::check_private_acl(parent)?;
                return Ok(Self {
                    destination,
                    storage: Storage::Clone,
                });
            }
            let opened = posix::pin_private_dir(parent, &name)
                .inspect_err(|_| remove_if_same(parent, &name, &entry, true))?;
            if !same_entry(&entry, &opened.metadata()?) {
                return Err(io::Error::other("private key staging directory changed"));
            }
            let stage = Self {
                destination,
                storage: Storage::Private(Shell {
                    name,
                    opened,
                    identity: entry,
                }),
            };
            #[cfg(target_os = "linux")]
            if entry.st_mode & 0o700 != 0o700 {
                use std::os::fd::AsRawFd;
                fs::set_permissions(
                    format!("/proc/self/fd/{}", stage.directory().as_raw_fd()),
                    fs::Permissions::from_mode(0o700),
                )?;
            }
            #[cfg(target_os = "macos")]
            posix::check_private_acl(stage.directory())?;
            return Ok(stage);
        }
    }

    fn directory(&self) -> &File {
        match &self.storage {
            Storage::Private(shell) => &shell.opened,
            #[cfg(target_os = "macos")]
            Storage::Clone => &self.destination.parent,
        }
    }

    fn create(&self, leaf: &CStr) -> io::Result<Payload<'_>> {
        let directory = self.directory();
        let (name, file) = match &self.storage {
            Storage::Private(_) => (leaf.to_owned(), posix::create_file(directory, leaf, 0o600)?),
            #[cfg(target_os = "macos")]
            Storage::Clone => loop {
                let name = random_name()?;
                if name == self.destination.leaf
                    || Some(&name) == self.destination.companion.as_ref()
                {
                    continue;
                }
                match posix::create_file(directory, &name, 0o600) {
                    Ok(file) => break (name, file),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            },
        };
        let payload = Payload {
            directory,
            name,
            file,
        };
        #[cfg(target_os = "macos")]
        posix::check_private_acl(&payload.file)?;
        payload
            .file
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(payload)
    }

    fn publish(&self, payload: &Payload<'_>, name: &CStr) -> io::Result<()> {
        let parent = &self.destination.parent;
        match &self.storage {
            Storage::Private(_) => {
                if !same_entry(
                    &posix::stat(payload.directory, &payload.name)?,
                    &payload.file.metadata()?,
                ) {
                    return Err(io::Error::other("staged key changed before publication"));
                }
                posix::publish_file_new(payload.directory, &payload.name, parent, name)
            }
            #[cfg(target_os = "macos")]
            Storage::Clone => {
                posix::check_private_acl(parent)?;
                posix::clone_new(&payload.file, parent, name)
            }
        }
    }
}

impl Drop for Workspace<'_> {
    fn drop(&mut self) {
        match &self.storage {
            Storage::Private(shell) => {
                remove_if_same(&self.destination.parent, &shell.name, &shell.identity, true)
            }
            #[cfg(target_os = "macos")]
            Storage::Clone => (),
        }
    }
}

struct Payload<'a> {
    directory: &'a File,
    name: CString,
    file: File,
}

impl Drop for Payload<'_> {
    fn drop(&mut self) {
        if let (Ok(entry), Ok(opened)) = (
            posix::stat(self.directory, &self.name),
            self.file.metadata(),
        ) {
            if same_entry(&entry, &opened) {
                let _ = posix::remove(self.directory, &self.name, false);
            }
        }
    }
}
