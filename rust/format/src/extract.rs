// SPDX-License-Identifier: AGPL-3.0-or-later
//! Restore validated archive members through a private staging tree.
#[path = "extract/merge.rs"]
mod merge;

use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, Read, Seek},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn pinned(directory: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

fn open_child_dir(parent: &File, name: &OsStr) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(pinned(parent).join(name))
}

enum Root {
    New(CString),
    Existing(PathBuf),
}

struct Destination {
    parent: File,
    root: Root,
    suffix: PathBuf,
}

impl Destination {
    fn new(path: &Path) -> io::Result<Self> {
        Self::resolve(path, false)
    }

    fn resolve(path: &Path, follow_selected_links: bool) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(invalid("empty output directory"));
        }
        let mut directory = File::open(if path.is_absolute() { "/" } else { "." })?;
        let mut components = path.components();
        while let Some(component) = components.next() {
            let name = match component {
                Component::Normal(name) => name,
                Component::ParentDir => OsStr::new(".."),
                _ => continue,
            };
            // Only the caller-selected output path may follow POSIX symlinks.
            // Archive member traversal always uses the no-follow helper.
            let child = if follow_selected_links {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                    .open(pinned(&directory).join(name))
            } else {
                open_child_dir(&directory, name)
            };
            match child {
                Ok(child) => directory = child,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let suffix = components.as_path();
                    if suffix.components().any(|c| c == Component::ParentDir) {
                        return Err(invalid("missing output path precedes a parent traversal"));
                    }
                    return Ok(Self {
                        parent: directory,
                        root: Root::New(CString::new(name.as_encoded_bytes())?),
                        suffix: suffix.to_owned(),
                    });
                }
                Err(err) => return Err(err),
            }
        }
        let resolved = if follow_selected_links {
            // Retain a path for the later inode check without following the
            // user's alias again. All publication still uses the pinned fd.
            fs::canonicalize(pinned(&directory))?
        } else {
            path.to_owned()
        };
        Ok(Self {
            parent: directory,
            root: Root::Existing(resolved),
            suffix: PathBuf::new(),
        })
    }

    fn stage(&self) -> io::Result<Stage> {
        let reserved = match &self.root {
            Root::New(leaf) => leaf.as_bytes(),
            Root::Existing(_) => &[],
        };
        Stage::new(&self.parent, reserved)
    }
}

pub(crate) fn open_existing_directory(path: &Path) -> io::Result<File> {
    let destination = Destination::new(path)?;
    match destination.root {
        Root::Existing(_) => Ok(destination.parent),
        Root::New(_) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory does not exist",
        )),
    }
}

fn rename_new(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    zupt_linux_io::rename_new(from, old, to, new)
}

/// Private staging directory used by extraction and disk-image publication.
pub struct Stage {
    parent: File,
    name: String,
    directory: File,
    tree_owned: bool,
    tree_is_root: bool,
}

fn remove_empty_shell(path: &Path, original: &Metadata) {
    let _ = remove_empty_shell_checked(path, original);
}

fn remove_empty_shell_checked(path: &Path, original: &Metadata) -> io::Result<()> {
    let current = fs::symlink_metadata(path)?;
    if !same_inode(&current, original) {
        return Err(io::Error::other("staging directory changed before cleanup"));
    }
    fs::remove_dir(path)
}

impl Stage {
    /// Create an owner-only staging directory on the selected filesystem.
    pub fn new(parent: &File, reserved_name: &[u8]) -> io::Result<Self> {
        Self::create(parent, reserved_name, false)
    }

    /// Create the public CLI's owner-only, randomly named benchmark workspace.
    pub fn for_benchmark(parent: &File) -> io::Result<Self> {
        Self::create(parent, &[], true)
    }

    fn create(parent: &File, reserved_name: &[u8], tree_is_root: bool) -> io::Result<Self> {
        let parent = crate::private_file::staging_parent(parent)?;
        let owner = zupt_linux_io::posix::effective_uid();
        let mut random = crate::entropy::open()?;
        loop {
            let mut nonce = [0; 16];
            random.read_exact(&mut nonce)?;
            let nonce = u128::from_ne_bytes(nonce);
            let name = if tree_is_root {
                format!("zupt-bench-{nonce:032x}")
            } else {
                format!(".zupt-{nonce:032x}.tmp")
            };
            if name.as_bytes() == reserved_name {
                continue;
            }
            let path = pinned(&parent).join(&name);
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let entry = fs::symlink_metadata(&path)?;
                    if !entry.is_dir() || entry.uid() != owner || entry.mode() & 0o077 != 0 {
                        return Err(invalid("private staging directory changed"));
                    }
                    // O_PATH can pin even a mode-000 directory under a restrictive
                    // umask. Change owner access through the verified descriptor.
                    let dir = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                        .open(&path)
                        .inspect_err(|_| remove_empty_shell(&path, &entry))?;
                    if !same_inode(&entry, &dir.metadata()?) {
                        return Err(invalid("private staging directory changed"));
                    }
                    if entry.mode() & 0o700 != 0o700 {
                        fs::set_permissions(pinned(&dir), fs::Permissions::from_mode(0o700))
                            .inspect_err(|_| remove_empty_shell(&path, &entry))?;
                    }
                    let mut stage = Self {
                        parent,
                        name,
                        directory: dir,
                        tree_owned: false,
                        tree_is_root,
                    };
                    if !tree_is_root {
                        let tree = stage.tree();
                        DirBuilder::new().mode(0o700).create(&tree)?;
                        stage.tree_owned = true;
                        fs::set_permissions(tree, fs::Permissions::from_mode(0o700))?;
                    }
                    return Ok(stage);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Path to the private payload tree, resolved through its open directory handle.
    pub fn tree(&self) -> PathBuf {
        let directory = pinned(&self.directory);
        if self.tree_is_root {
            directory
        } else {
            directory.join("tree")
        }
    }

    fn publish(&mut self, destination: &Destination) -> io::Result<()> {
        match &destination.root {
            Root::New(leaf) => {
                rename_new(&self.directory, c"tree", &destination.parent, leaf)?;
                self.tree_owned = false;
                Ok(())
            }
            Root::Existing(path) => {
                let current = Destination::new(path)?;
                if !matches!(current.root, Root::Existing(_))
                    || !same_inode(&current.parent.metadata()?, &destination.parent.metadata()?)
                {
                    return Err(io::Error::other(
                        "output directory changed during extraction",
                    ));
                }
                merge::install(&self.tree(), &destination.parent)
            }
        }
    }

    /// Remove a temporary workspace through its pinned directory handle.
    /// Returns cleanup failures to the command; `Drop` retries best-effort.
    pub fn finish(mut self) -> io::Result<()> {
        self.cleanup_checked()
    }

    fn cleanup_checked(&mut self) -> io::Result<()> {
        if self.tree_owned {
            fs::remove_dir_all(self.tree())?;
            self.tree_owned = false;
        }
        if self.tree_is_root {
            let directory = pinned(&self.directory);
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let path = directory.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(path)?;
                } else {
                    fs::remove_file(path)?;
                }
            }
        }
        let opened = self.directory.metadata()?;
        remove_empty_shell_checked(&pinned(&self.parent).join(&self.name), &opened)?;
        self.tree_owned = false;
        self.tree_is_root = false;
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.cleanup_checked();
    }
}

fn same_inode(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

pub use crate::extract_members::ExtractOptions;

pub fn extract_to_dir<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_dir_with(input, destination_path, options, |_| Ok(()))
}

/// As [`extract_to_dir`], invoking `on_member` before each member is staged.
pub fn extract_to_dir_with<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_dir_with_callbacks(input, destination_path, options, on_member, |_, _| Ok(()))
}

/// Extraction with progress reporting before each member and before publication.
pub fn extract_to_dir_with_callbacks<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    restore(
        input,
        Destination::new(destination_path)?,
        options.into_blocks(),
        on_member,
        on_progress,
    )
}

/// Restore to a caller-selected POSIX output directory. Links in this trusted
/// argument are followed while pinning the destination. Archive paths and
/// existing entries below that directory retain the no-follow policy.
pub fn extract_to_selected_dir<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_selected_dir_with_callbacks(input, destination_path, options, on_member, |_, _| {
        Ok(())
    })
}

/// As [`extract_to_selected_dir`], with progress before each member and publication.
pub fn extract_to_selected_dir_with_callbacks<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_selected_dir_with_blocks(
        input,
        destination_path,
        options.into_blocks(),
        on_member,
        on_progress,
    )
}

/// Restore encrypted blocks using the same staged destination and output quota.
pub fn extract_to_selected_dir_with_blocks<R: Read + Seek>(
    input: &mut R,
    destination_path: &Path,
    options: ExtractOptions<'_, crate::password::EncryptedBlocks>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    restore(
        input,
        Destination::resolve(destination_path, true)?,
        options,
        on_member,
        on_progress,
    )
}

fn restore<R: Read + Seek>(
    input: &mut R,
    destination: Destination,
    options: ExtractOptions<'_, crate::password::EncryptedBlocks>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    let mut stage = destination.stage()?;
    let root = stage.tree().join(&destination.suffix);
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&root)?;
    let open = |entry: &crate::index::Entry| {
        let path = root.join(&entry.path);
        DirBuilder::new().recursive(true).mode(0o755).create(
            path.parent()
                .ok_or_else(|| invalid("invalid member name"))?,
        )?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    let result = crate::extract_members::restore(input, options, on_member, on_progress, open)?;
    stage.publish(&destination)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{self, Compression, Layout, StoreInput, WriteOptions};

    #[test]
    fn prefixed_workspace_is_private_and_removes_injected_symlinks() -> io::Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let parent_path = fs::canonicalize(sandbox.tree())?;
        let parent = File::open(parent_path.join("."))?;
        let target = parent_path.join("target");
        fs::create_dir(&target)?;
        fs::write(target.join("sentinel"), b"keep")?;

        let workspace = Stage::for_benchmark(&parent)?;
        let path = sandbox.tree().join(&workspace.name);
        let metadata = fs::symlink_metadata(&path)?;
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("zupt-bench-"));
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        symlink(&target, workspace.tree().join("attacker-link"))?;
        drop(workspace);

        assert!(!path.exists());
        assert_eq!(fs::read(target.join("sentinel"))?, b"keep");
        Ok(())
    }

    #[test]
    fn checked_benchmark_finish_removes_its_pinned_workspace() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let parent = File::open(sandbox.tree())?;
        let workspace = Stage::for_benchmark(&parent)?;
        let path = sandbox.tree().join(&workspace.name);
        fs::write(workspace.tree().join("payload"), b"temporary")?;

        workspace.finish()?;

        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn stage_owns_parent_handle_through_checked_cleanup() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let selected = sandbox.tree().join("selected");
        fs::create_dir(&selected)?;
        let workspace = Stage::for_benchmark(&File::open(&selected)?)?;
        let real_path = fs::read_dir(&selected)?.next().unwrap()?.path();
        fs::write(workspace.tree().join("payload"), b"temporary")?;
        workspace.finish()?;
        assert!(!real_path.exists());
        Ok(())
    }

    #[test]
    fn stage_avoids_cross_user_replaceable_parent_names() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let selected = sandbox.tree().join("shared");
        fs::create_dir(&selected)?;
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o777))?;
        let parent = File::open(&selected)?;
        let stage = Stage::new(&parent, b"archive")?;
        assert_eq!(fs::read_dir(&selected)?.count(), 0);
        assert_eq!(stage.directory.metadata()?.dev(), parent.metadata()?.dev());
        stage.finish()?;
        Ok(())
    }

    fn archive_with_member(tree: &Path) -> io::Result<(PathBuf, u64)> {
        let source = tree.join("member-source");
        let archive_path = tree.join("archive.zupt");
        let content = b"verified staged member contents";
        fs::write(&source, content)?;
        let input = StoreInput {
            name: "member.txt".into(),
            path: source,
        };
        let options = WriteOptions {
            block_size: 4096,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        };
        writer::write_with_options(&mut File::create(&archive_path)?, &[input], None, options)?;
        Ok((archive_path, content.len() as u64))
    }

    #[test]
    fn replaced_existing_directory_and_its_replacement_are_preserved() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let root = fs::canonicalize(sandbox.tree())?;
        let destination = root.join("out");
        let moved = root.join("original");
        fs::create_dir(&destination)?;
        let dest = Destination::new(&destination)?;
        let mut stage = dest.stage()?;
        fs::write(stage.tree().join("member"), b"staged")?;
        fs::rename(&destination, &moved)?;
        fs::create_dir(&destination)?;
        assert!(stage.publish(&dest).is_err());
        drop(stage);
        assert!(fs::read_dir(&destination)?.next().is_none());
        assert!(fs::read_dir(&moved)?.next().is_none());
        Ok(())
    }

    #[test]
    fn selected_directory_alias_cannot_redirect_publication_after_resolution() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let tree = fs::canonicalize(sandbox.tree())?;
        for suffix in ["", "new"] {
            let first = tree.join(format!("first-{suffix}"));
            let second = tree.join(format!("second-{suffix}"));
            fs::create_dir(&first)?;
            fs::create_dir(&second)?;
            let alias = tree.join(format!("alias-{suffix}"));
            symlink(&first, &alias)?;
            let path = alias.join(suffix);
            assert!(Destination::new(&path).is_err());
            let destination = Destination::resolve(&path, true)?;
            let mut stage = destination.stage()?;
            fs::write(stage.tree().join("member"), b"verified")?;
            fs::remove_file(&alias)?;
            symlink(&second, &alias)?;
            stage.publish(&destination)?;
            assert_eq!(fs::read(first.join(suffix).join("member"))?, b"verified");
            assert!(fs::read_dir(&second)?.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn directory_created_after_preflight_is_preserved() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let path = fs::canonicalize(sandbox.tree())?.join("restored");
        let dest = Destination::new(&path)?;
        let mut stage = dest.stage()?;
        fs::write(stage.tree().join("member"), b"content")?;
        fs::create_dir(&path)?;
        let previous = fs::metadata(&path)?;
        assert_eq!(
            stage.publish(&dest).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::metadata(&path)?.ino(), previous.ino());
        assert!(fs::read_dir(path)?.next().is_none());
        Ok(())
    }

    #[test]
    fn decompressed_size_limit_leaves_destination_unchanged() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let tree = fs::canonicalize(sandbox.tree())?;
        let (archive_path, size) = archive_with_member(&tree)?;
        let destination = tree.join("output");
        fs::create_dir(&destination)?;
        fs::write(destination.join("preserved.txt"), b"existing")?;
        let mut archive = File::open(archive_path)?;
        let options = ExtractOptions {
            threads: 1,
            allow_legacy: false,
            key: None,
            max_decompressed: size - 1,
        };

        let error = extract_to_dir(&mut archive, &destination, options)
            .err()
            .expect("size limit must reject extraction");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(fs::read(destination.join("preserved.txt"))?, b"existing");
        assert_eq!(fs::read_dir(destination)?.count(), 1);
        Ok(())
    }

    #[test]
    fn progress_cancellation_before_publish_leaves_destination_unchanged() -> io::Result<()> {
        let sandbox = Stage::new(&File::open(std::env::temp_dir())?, b"unused")?;
        let tree = fs::canonicalize(sandbox.tree())?;
        let (archive_path, size) = archive_with_member(&tree)?;
        let destination = tree.join("output");
        fs::create_dir(&destination)?;
        fs::write(destination.join("preserved.txt"), b"existing")?;
        let mut archive = File::open(archive_path)?;
        let options = ExtractOptions {
            threads: 1,
            allow_legacy: false,
            key: None,
            max_decompressed: 0,
        };

        let error = extract_to_dir_with_callbacks(
            &mut archive,
            &destination,
            options,
            |_| Ok(()),
            |done, total| {
                if done == size && total == size {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "cancel before publish",
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .err()
        .expect("progress callback must cancel before publication");
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(destination.join("preserved.txt"))?, b"existing");
        assert_eq!(fs::read_dir(destination)?.count(), 1);
        Ok(())
    }
}
