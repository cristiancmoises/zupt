// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private POSIX scratch files and atomic publication through pinned directories.
use std::{
    ffi::{CStr, CString},
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path},
};
use zupt_linux_io::posix;

pub(crate) fn random_name() -> io::Result<CString> {
    let mut bytes = [0; 16];
    crate::entropy::open()?.read_exact(&mut bytes)?;
    Ok(CString::new(format!(
        ".zupt-{:032x}.tmp",
        u128::from_be_bytes(bytes)
    ))?)
}

pub(crate) fn same_entry(entry: &libc::stat, file: &Metadata) -> bool {
    entry.st_dev == file.dev() as libc::dev_t && entry.st_ino == file.ino() as libc::ino_t
}

fn remove_if_same(parent: &File, name: &CStr, identity: &libc::stat, directory: bool) {
    if let Ok(entry) = posix::stat(parent, name) {
        if (entry.st_dev, entry.st_ino) == (identity.st_dev, identity.st_ino) {
            let _ = posix::remove(parent, name, directory);
        }
    }
}

fn trusted_directory_mode(owner: u32, current: u32, mode: u32) -> bool {
    (owner == current || owner == 0) && (mode & 0o1000 != 0 || mode & 0o022 == 0)
}

/// A scratch entry's name may only be removed from a parent where another UID
/// cannot substitute an unrelated entry between inspection and unlinkat.
/// A trusted sticky parent protects entries owned by the current account.
pub(crate) fn check_staging_parent(parent: &File) -> io::Result<()> {
    let meta = parent.metadata()?;
    if !trusted_directory_mode(meta.uid(), posix::effective_uid(), meta.mode()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging directory permits another user to replace temporary entries",
        ));
    }
    #[cfg(target_os = "macos")]
    posix::check_private_acl(parent)?;
    Ok(())
}

pub(crate) fn staging_parent(selected: &File) -> io::Result<File> {
    if check_staging_parent(selected).is_ok() {
        return selected.try_clone();
    }
    // Keep atomic publication to shared output directories by staging in a
    // trusted location on the same filesystem whenever one is available.
    let temporary = File::open(std::env::temp_dir().join("."))?;
    check_staging_parent(&temporary)?;
    if temporary.metadata()?.dev() != selected.metadata()?.dev() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no trusted temporary directory on the output filesystem",
        ));
    }
    Ok(temporary)
}

/// Follow caller-selected directory aliases once and return the pinned directory.
/// The returned descriptor also supports search-only output directories.
pub fn open_selected_directory(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.join(".");
    match File::open(&path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            #[cfg(target_os = "macos")]
            let flags = libc::O_SEARCH;
            #[cfg(target_os = "linux")]
            let flags = libc::O_PATH | libc::O_DIRECTORY;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(path)
        }
        result => result,
    }
}

/// Walk all components without following directory symlinks.
pub fn open_directory(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty directory path",
        ));
    }
    let mut directory = File::open(if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                let name = CString::new(name.as_encoded_bytes())?;
                directory = posix::pin_private_dir(&directory, &name)?;
            }
            Component::ParentDir => directory = posix::parent_directory(&directory)?,
            _ => {}
        }
    }
    Ok(directory)
}

/// Pin a newly created directory beneath a parent protected from other users'
/// name changes. Restore owner access stripped by umask without widening group
/// or other access. Existing destination directories never reach this function.
pub(crate) fn pin_created_directory(
    parent: &File,
    name: &CStr,
    entry: &libc::stat,
) -> io::Result<File> {
    if entry.st_mode & libc::S_IFMT != libc::S_IFDIR || entry.st_uid != posix::effective_uid() {
        return Err(io::Error::other("new staging directory changed"));
    }
    let repair = entry.st_mode & 0o700 != 0o700;
    #[cfg(target_os = "macos")]
    if repair {
        // A mode-000 directory can't be opened with O_RDONLY on Darwin. Its
        // parent is a checked sticky/owner-controlled parent or a private shell.
        posix::set_directory_mode(parent, name, (entry.st_mode & 0o077) | 0o700)?;
    }
    let opened = posix::pin_private_dir(parent, name)?;
    let metadata = opened.metadata()?;
    if !same_entry(entry, &metadata) {
        return Err(io::Error::other(
            "new staging directory changed before opening",
        ));
    }
    #[cfg(target_os = "linux")]
    if repair {
        use std::os::fd::AsRawFd;
        fs::set_permissions(
            format!("/proc/self/fd/{}", opened.as_raw_fd()),
            fs::Permissions::from_mode((metadata.mode() & 0o077) | 0o700),
        )?;
    }
    #[cfg(target_os = "macos")]
    posix::check_private_acl(&opened)?;
    Ok(opened)
}

pub(crate) struct PrivateDirectory {
    parent: File,
    name: CString,
    identity: libc::stat,
    pub(crate) directory: File,
}

impl PrivateDirectory {
    #[cfg(test)]
    pub(crate) fn name(&self) -> &CStr {
        &self.name
    }

    // On a Darwin filesystem lacking no-follow permission repair, key generation
    // can still attempt an exclusive clone from its open file.
    pub(crate) fn try_new(parent: &File, reserved: &[&CStr]) -> io::Result<Option<Self>> {
        let parent = staging_parent(parent)?;
        loop {
            let name = random_name()?;
            if reserved.contains(&name.as_c_str()) {
                continue;
            }
            match posix::mkdir(&parent, &name, 0o700) {
                Ok(()) => (),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
            let entry = posix::stat(&parent, &name)?;
            if entry.st_mode & libc::S_IFMT != libc::S_IFDIR
                || entry.st_uid != posix::effective_uid()
                || entry.st_mode & 0o077 != 0
            {
                return Err(io::Error::other("private staging directory changed"));
            }
            let directory = match pin_created_directory(&parent, &name, &entry)
                .inspect_err(|_| remove_if_same(&parent, &name, &entry, true))
            {
                Ok(directory) => directory,
                #[cfg(target_os = "macos")]
                Err(error)
                    if entry.st_mode & 0o700 != 0o700
                        && error.raw_os_error() == Some(libc::ENOTSUP) =>
                {
                    return Ok(None)
                }
                Err(error) => return Err(error),
            };
            let stage = Self {
                parent,
                name,
                directory,
                identity: entry,
            };
            return Ok(Some(stage));
        }
    }

    pub(crate) fn new(parent: &File, reserved: &[&CStr]) -> io::Result<Self> {
        Self::try_new(parent, reserved)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot open the private staging directory with this umask",
            )
        })
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        remove_if_same(&self.parent, &self.name, &self.identity, true);
    }
}

/// A new owner-only file inside a private directory. Dropping it removes its
/// own staging entries, including after cancellation or a write error.
pub struct PrivateFile {
    directory: PrivateDirectory,
    file: File,
}

impl PrivateFile {
    pub fn new(parent: &File, reserved: &[u8]) -> io::Result<Self> {
        let reserved = CString::new(reserved)?;
        let directory = PrivateDirectory::new(parent, &[&reserved])?;
        let file = posix::create_file(&directory.directory, c"data", 0o600)?;
        let payload = Self { directory, file };
        #[cfg(target_os = "macos")]
        posix::check_private_acl(&payload.file)?;
        payload
            .file
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(payload)
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    fn check_name(&self) -> io::Result<()> {
        let entry = posix::stat(&self.directory.directory, c"data")?;
        if !same_entry(&entry, &self.file.metadata()?) || entry.st_nlink != 1 {
            return Err(io::Error::other("staged file changed before publication"));
        }
        Ok(())
    }

    pub fn publish_new(self, parent: &File, name: &CStr) -> io::Result<()> {
        self.file.sync_all()?;
        self.check_name()?;
        posix::publish_file_new(&self.directory.directory, c"data", parent, name)
    }

    /// Run the caller's check against the current destination after flushing
    /// the staged bytes and immediately before replacing the selected entry.
    pub fn publish_replace(
        self,
        parent: &File,
        name: &CStr,
        check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.file.sync_all()?;
        self.check_name()?;
        check()?;
        posix::rename_replace(&self.directory.directory, c"data", parent, name)
    }

    /// Return a seekable file with no directory entry before accepting bytes.
    pub fn scratch(parent: &File) -> io::Result<File> {
        let parent = staging_parent(parent)?;
        loop {
            let name = random_name()?;
            let file = match posix::create_file(&parent, &name, 0o600) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            };
            let named = posix::stat(&parent, &name)?;
            if !same_entry(&named, &file.metadata()?) {
                return Err(io::Error::other("temporary file changed before unlink"));
            }
            posix::remove(&parent, &name, false)?;
            if file.metadata()?.nlink() != 0 {
                return Err(io::Error::other(
                    "temporary file still has a directory entry",
                ));
            }
            #[cfg(target_os = "macos")]
            posix::check_private_acl(&file)?;
            // Even umask 0777 leaves the creating descriptor open for fchmod.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            return Ok(file);
        }
    }
}

impl Drop for PrivateFile {
    fn drop(&mut self) {
        let directory = &self.directory.directory;
        if let (Ok(entry), Ok(original)) = (posix::stat(directory, c"data"), self.file.metadata()) {
            if same_entry(&entry, &original) {
                let _ = posix::remove(directory, c"data", false);
            }
        }
    }
}

/// Private checked workspace for CLI benchmark files and external codecs.
#[doc(hidden)]
#[cfg(target_os = "macos")]
pub struct BenchmarkWorkspace {
    parent: File,
    name: CString,
    identity: libc::stat,
    directory: File,
    path: std::path::PathBuf,
    owned: bool,
}

#[cfg(target_os = "macos")]
impl BenchmarkWorkspace {
    pub fn new() -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;

        let parent_path = fs::canonicalize(std::env::temp_dir())?;
        let parent = open_directory(&parent_path)?;
        check_staging_parent(&parent)?;
        let owner = posix::effective_uid();
        let mut random = crate::entropy::open()?;
        loop {
            let mut nonce = [0; 16];
            random.read_exact(&mut nonce)?;
            let nonce = u128::from_ne_bytes(nonce);
            let name = CString::new(format!("zupt-bench-{nonce:032x}"))?;
            match posix::mkdir(&parent, &name, 0o700) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
            let entry = posix::stat(&parent, &name)?;
            if entry.st_mode & libc::S_IFMT != libc::S_IFDIR
                || entry.st_uid != owner
                || entry.st_mode & 0o077 != 0
            {
                remove_if_same(&parent, &name, &entry, true);
                return Err(io::Error::other("benchmark workspace changed"));
            }
            let directory = pin_created_directory(&parent, &name, &entry)
                .inspect_err(|_| remove_if_same(&parent, &name, &entry, true))?;
            let path = parent_path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            let workspace = Self {
                parent,
                name,
                identity: entry,
                directory,
                path,
                owned: true,
            };
            workspace.check()?;
            return Ok(workspace);
        }
    }

    /// Filesystem path for child processes; call `check` before and after use.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Pinned directory handle for descriptor-relative workspace I/O.
    pub fn directory(&self) -> &File {
        &self.directory
    }

    /// Verify that the child-process path still names the pinned workspace.
    pub fn check(&self) -> io::Result<()> {
        let entry = posix::stat(&self.parent, &self.name)?;
        if !same_entry(&entry, &self.directory.metadata()?)
            || entry.st_dev != self.identity.st_dev
            || entry.st_ino != self.identity.st_ino
            || entry.st_mode & libc::S_IFMT != libc::S_IFDIR
        {
            return Err(io::Error::other("benchmark workspace changed"));
        }
        let path = fs::symlink_metadata(&self.path)?;
        if !same_entry(&entry, &path) || !path.is_dir() {
            return Err(io::Error::other("benchmark workspace path changed"));
        }
        Ok(())
    }

    /// Remove benchmark artifacts and propagate cleanup failures.
    pub fn finish(mut self) -> io::Result<()> {
        self.check()?;
        remove_workspace_contents(&self.directory)?;
        self.check()?;
        posix::remove(&self.parent, &self.name, true)?;
        self.owned = false;
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Ok(_) => return Err(io::Error::other("benchmark workspace was not removed")),
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn remove_workspace_contents(directory: &File) -> io::Result<()> {
    for name in posix::directory_entries(directory)? {
        let name = CString::new(name.as_encoded_bytes())?;
        let entry = posix::stat(directory, &name)?;
        if entry.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let child = posix::pin_private_dir(directory, &name)?;
            if !same_entry(&entry, &child.metadata()?) {
                return Err(io::Error::other("benchmark child changed during cleanup"));
            }
            remove_workspace_contents(&child)?;
            posix::remove(directory, &name, true)?;
        } else {
            posix::remove(directory, &name, false)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl Drop for BenchmarkWorkspace {
    fn drop(&mut self) {
        if self.owned && self.check().is_ok() {
            let _ = remove_workspace_contents(&self.directory);
            remove_if_same(&self.parent, &self.name, &self.identity, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    #[test]
    fn scratch_is_unlinked_and_seekable() -> io::Result<()> {
        let parent = File::open(std::env::temp_dir())?;
        let mut file = PrivateFile::scratch(&parent)?;
        assert_eq!(file.metadata()?.nlink(), 0);
        assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
        file.write_all(b"private contents")?;
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"private contents");
        Ok(())
    }

    #[test]
    fn publication_preserves_collisions_and_replaces_only_the_selected_entry() -> io::Result<()> {
        let tmp = File::open(std::env::temp_dir())?;
        let sandbox = PrivateDirectory::new(&tmp, &[])?;
        let target = &sandbox.directory;
        let mut original = posix::create_file(target, c"result", 0o600)?;
        original.write_all(b"old")?;
        let mut staged = PrivateFile::new(target, b"result")?;
        staged.file_mut().write_all(b"new")?;
        assert_eq!(
            staged.publish_new(target, c"result").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(same_entry(
            &posix::stat(target, c"result")?,
            &original.metadata()?
        ));
        let mut staged = PrivateFile::new(target, b"result")?;
        staged.file_mut().write_all(b"new")?;
        let expected = staged.file().metadata()?;
        staged.publish_replace(target, c"result", || Ok(()))?;
        assert!(same_entry(&posix::stat(target, c"result")?, &expected));
        posix::remove(target, c"result", false)?;
        Ok(())
    }
    #[test]
    fn staging_does_not_place_cleanup_names_in_a_shared_nonsticky_parent() -> io::Result<()> {
        assert!(trusted_directory_mode(123, 123, 0o755));
        assert!(trusted_directory_mode(0, 123, 0o1777));
        assert!(!trusted_directory_mode(456, 123, 0o700));
        assert!(!trusted_directory_mode(123, 123, 0o770));
        let temporary = File::open(std::env::temp_dir())?;
        let sandbox = PrivateDirectory::new(&temporary, &[])?;
        posix::mkdir(&sandbox.directory, c"shared", 0o700)?;
        // File::set_permissions needs an ordinary read descriptor on Linux.
        let path = std::env::temp_dir()
            .join(std::ffi::OsStr::from_bytes(sandbox.name().to_bytes()))
            .join("shared");
        use std::os::unix::ffi::OsStrExt;
        let shared = File::open(&path)?;
        shared.set_permissions(fs::Permissions::from_mode(0o777))?;
        let staged = PrivateFile::new(&shared, b"result")?;
        assert_ne!(
            staged.directory.parent.metadata()?.ino(),
            shared.metadata()?.ino()
        );
        staged.publish_new(&shared, c"result")?;
        assert_eq!(fs::read_dir(&path)?.count(), 1);
        posix::remove(&shared, c"result", false)?;
        posix::remove(&sandbox.directory, c"shared", true)?;
        Ok(())
    }
    #[test]
    fn anonymous_scratch_supports_restrictive_umask() -> io::Result<()> {
        const CHILD: &str = "ZUPT_TEST_RESTRICTIVE_SCRATCH";
        if std::env::var_os(CHILD).is_some() {
            let mut file = PrivateFile::scratch(&File::open(std::env::temp_dir())?)?;
            assert_eq!(file.metadata()?.nlink(), 0);
            assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
            file.write_all(b"scratch contents")?;
            file.rewind()?;
            let mut restored = Vec::new();
            file.read_to_end(&mut restored)?;
            assert_eq!(restored, b"scratch contents");
            return Ok(());
        }
        let test = "private_file::tests::anonymous_scratch_supports_restrictive_umask";
        let status = std::process::Command::new("sh")
            .args(["-c", "umask 0777; exec \"$@\"", "sh"])
            .arg(std::env::current_exe()?)
            .args(["--exact", test])
            .env(CHILD, "1")
            .status()?;
        assert!(
            status.success(),
            "restrictive-umask scratch creation failed"
        );
        Ok(())
    }
}
