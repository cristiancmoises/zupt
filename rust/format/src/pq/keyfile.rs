// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stage complete recipient key files and publish them without replacing a name.
use super::{Mode, RecipientKey};
#[cfg(target_os = "macos")]
use crate::private_file::random_name;
use crate::private_file::{same_entry, PrivateDirectory};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};
use zupt_linux_io::posix;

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

    /// Compare names relative to their open directories, including directory aliases.
    #[cfg(feature = "full-sdk-fields")]
    pub fn may_alias(&self, other: &Self) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let left = self.parent.metadata()?;
        let right = other.parent.metadata()?;
        Ok((left.dev(), left.ino()) == (right.dev(), right.ino())
            && super::ambiguous_key_names(self.leaf.to_bytes(), other.leaf.to_bytes()))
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

struct Workspace<'a> {
    destination: &'a KeyDestination,
    storage: Storage,
}

enum Storage {
    Private(PrivateDirectory),
    // A restrictive umask can make a newly created directory impossible to open on Darwin.
    // On clone-capable filesystems, publication from an already-open file is still atomic.
    #[cfg(target_os = "macos")]
    Clone,
}

impl<'a> Workspace<'a> {
    fn new(destination: &'a KeyDestination) -> io::Result<Self> {
        let mut reserved = vec![destination.leaf.as_c_str()];
        if let Some(name) = &destination.companion {
            reserved.push(name.as_c_str());
        }
        let storage = match PrivateDirectory::try_new(&destination.parent, &reserved)? {
            Some(directory) => Storage::Private(directory),
            #[cfg(target_os = "macos")]
            None => {
                crate::private_file::check_staging_parent(&destination.parent)?;
                Storage::Clone
            }
            #[cfg(target_os = "linux")]
            None => return Err(io::Error::other("cannot open private staging directory")),
        };
        Ok(Self {
            destination,
            storage,
        })
    }

    fn directory(&self) -> &File {
        match &self.storage {
            Storage::Private(shell) => &shell.directory,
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
                // The clone inherits the parent's ACL at creation. Check the
                // pinned owner's authority and ACL before copying any key bytes.
                crate::private_file::check_staging_parent(parent)?;
                posix::clone_new(&payload.file, parent, name)
            }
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
