// SPDX-License-Identifier: AGPL-3.0-or-later
//! Install only missing entries from a completely verified private tree.
use super::{open_child_dir, pinned, rename_new, Stage};
use std::{
    ffi::{CStr, CString, OsString},
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

struct Group {
    parent: PathBuf,
    identity: (u64, u64),
    names: Vec<OsString>,
}

fn open_parent(root: &File, path: &Path) -> io::Result<File> {
    let mut directory = root.try_clone()?;
    for component in path {
        directory = open_child_dir(&directory, component)?;
    }
    Ok(directory)
}

fn identity(dir: &File) -> io::Result<(u64, u64)> {
    let metadata = dir.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn plan(tree: &Path, root: &File) -> io::Result<Vec<Group>> {
    let mut groups = Vec::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(parent) = pending.pop() {
        let directory = open_parent(root, &parent)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(tree.join(&parent))? {
            let entry = entry?;
            let name = entry.file_name();
            match fs::symlink_metadata(pinned(&directory).join(&name)) {
                Ok(metadata) if metadata.is_dir() && entry.file_type()?.is_dir() => {
                    pending.push(parent.join(name));
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "archive member conflicts with {}",
                            parent.join(name).display()
                        ),
                    ))
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => names.push(name),
                Err(err) => return Err(err),
            }
        }
        if !names.is_empty() {
            groups.push(Group {
                parent,
                identity: identity(&directory)?,
                names,
            });
        }
    }
    Ok(groups)
}

// A pre-existing destination subtree may live on another mount. Copy the
// validated item into private storage there before installing its final name.
fn copy_item(source: &Path, target: &Path) -> io::Result<()> {
    let mut pending = vec![(source.to_owned(), target.to_owned())];
    while let Some((source, target)) = pending.pop() {
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.is_dir() {
            fs::create_dir(&target)?;
            for entry in fs::read_dir(source)? {
                let entry = entry?;
                pending.push((entry.path(), target.join(entry.file_name())));
            }
        } else if metadata.is_file() {
            let mut input = File::open(source)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(target)?;
            if io::copy(&mut input, &mut output)? != metadata.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete staged member",
                ));
            }
            output.sync_all()?;
        } else {
            return Err(io::Error::other(
                "unexpected file type in validated staging directory",
            ));
        }
    }
    Ok(())
}

fn install_one(source: &File, target: &File, name: &CStr) -> io::Result<()> {
    match rename_new(source, name, target, name) {
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
            let stage = Stage::new(target, name.to_bytes())?;
            let local = File::open(stage.tree())?;
            use std::os::unix::ffi::OsStrExt;
            let source = pinned(source).join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            copy_item(&source, &stage.tree().join("item"))?;
            rename_new(&local, c"item", target, name)
        }
        result => result,
    }
}

pub(super) fn install(tree: &Path, root: &File) -> io::Result<()> {
    publish(tree, root, plan(tree, root)?)
}

fn publish(tree: &Path, root: &File, groups: Vec<Group>) -> io::Result<()> {
    let mut published = 0usize;
    let result = (|| {
        for group in groups {
            let target = open_parent(root, &group.parent)?;
            if identity(&target)? != group.identity {
                return Err(io::Error::other(
                    "output directory changed during extraction",
                ));
            }
            let source = File::open(tree.join(group.parent))?;
            for name in group.names {
                let name = CString::new(name.as_encoded_bytes())?;
                install_one(&source, &target, &name)?;
                published += 1;
            }
        }
        Ok(())
    })();
    // There is no atomic Linux operation for merging multiple names. A name
    // already published may now belong to another process; never unlink it.
    result.map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("merge stopped after publishing {published} files or subdirectories: {err}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PrivateMountDirectory {
        mount: File,
        name: CString,
        directory: File,
    }

    impl Drop for PrivateMountDirectory {
        fn drop(&mut self) {
            if let Ok(entry) = zupt_linux_io::posix::stat(&self.mount, &self.name) {
                if let Ok(metadata) = self.directory.metadata() {
                    if crate::private_file::same_entry(&entry, &metadata) {
                        let _ = zupt_linux_io::posix::remove(&self.mount, &self.name, true);
                    }
                }
            }
        }
    }

    fn private_directory_on(mount: &File) -> io::Result<PrivateMountDirectory> {
        let mount = mount.try_clone()?;
        let name = crate::private_file::random_name()?;
        zupt_linux_io::posix::mkdir(&mount, &name, 0o700)?;
        let entry = zupt_linux_io::posix::stat(&mount, &name)?;
        let directory = crate::private_file::pin_created_directory(&mount, &name, &entry)?;
        let private = PrivateMountDirectory {
            mount,
            name,
            directory,
        };
        let metadata = private.directory.metadata()?;
        if metadata.uid() != zupt_linux_io::posix::effective_uid()
            || metadata.mode() & 0o777 != 0o700
        {
            return Err(io::Error::other(
                "cross-mount test directory is not private and owner-created",
            ));
        }
        Ok(private)
    }

    #[test]
    fn a_late_collision_preserves_the_competing_file_and_reports_progress() -> io::Result<()> {
        let tmp = File::open(std::env::temp_dir())?;
        let source = Stage::new(&tmp, b"unused")?;
        let target = Stage::new(&tmp, b"unused")?;
        let dest = File::open(target.tree())?;
        for name in ["one", "two"] {
            fs::write(source.tree().join(name), b"validated")?;
        }
        let groups = plan(&source.tree(), &dest)?;
        let first = target.tree().join(&groups[0].names[0]);
        let second = target.tree().join(&groups[0].names[1]);
        fs::write(&second, b"concurrent")?;
        let error = publish(&source.tree(), &dest, groups).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(error.to_string().contains("after publishing 1 "));
        assert_eq!(fs::read(first)?, b"validated");
        assert_eq!(fs::read(second)?, b"concurrent");
        Ok(())
    }

    #[test]
    fn cross_mount_subtree_is_copied_and_existing_leaf_is_preserved() -> io::Result<()> {
        let tmp = File::open(std::env::temp_dir())?;
        let mount = match File::open("/dev/shm") {
            Ok(dir) if identity(&dir)?.0 != identity(&tmp)?.0 => dir,
            _ => return Ok(()),
        };
        // The mount root may be owned by an unmapped UID in a sandbox. Stage
        // on a private child owned by this process so the production trusted
        // parent checks still run unchanged on the alternate filesystem.
        let other = private_directory_on(&mount)?;
        if identity(&other.directory)?.0 == identity(&tmp)?.0 {
            return Err(io::Error::other(
                "cross-mount test fixture is not on a separate filesystem",
            ));
        }
        let source = Stage::new(&tmp, b"unused")?;
        let target = Stage::new(&other.directory, b"unused")?;
        fs::create_dir(source.tree().join("member"))?;
        fs::write(source.tree().join("member/data"), b"content")?;
        let from = File::open(source.tree())?;
        let to = File::open(target.tree())?;
        install_one(&from, &to, c"member")?;
        assert_eq!(fs::read(target.tree().join("member/data"))?, b"content");
        let error = install_one(&from, &to, c"member").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(target.tree().join("member/data"))?, b"content");
        Ok(())
    }
}
