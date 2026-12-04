// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stage all archive members under a private NT directory before publication.
pub use crate::extract_members::ExtractOptions;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Seek},
    path::{Component, Path, PathBuf},
};
use zupt_linux_io::{
    create_private_directory, create_private_file, delete_by_handle, file_identity,
    open_child_directory, open_existing_directory, open_movable_child, rename_child_new,
    FileIdentity,
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let leaf = path
        .file_name()
        .ok_or_else(|| invalid("invalid directory or member name"))?;
    Ok((path.parent().unwrap_or(Path::new("")), leaf))
}

fn directory_or_dot(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

struct Destination {
    parent: File,
    existing: PathBuf,
    first_missing: Option<OsString>,
    suffix: PathBuf,
}

impl Destination {
    fn resolve(path: &Path) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(invalid("empty output directory"));
        }
        let mut prefix = path;
        let mut missing = Vec::new();
        let parent = loop {
            match open_existing_directory(directory_or_dot(prefix)) {
                Ok(directory) => break directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let (parent, leaf) = split(prefix)?;
                    missing.push(leaf);
                    prefix = parent;
                }
                Err(error) => return Err(error),
            }
        };
        let first_missing = missing.pop().map(OsStr::to_owned);
        Ok(Self {
            parent,
            existing: directory_or_dot(prefix).to_owned(),
            first_missing,
            suffix: missing.into_iter().rev().collect(),
        })
    }

    fn verify(&self) -> io::Result<()> {
        if file_identity(&open_existing_directory(&self.existing)?)? != file_identity(&self.parent)?
        {
            return Err(io::Error::other(
                "output directory changed during extraction",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Node {
    id: FileIdentity,
    directory: bool,
}

fn descend(root: &File, path: &Path) -> io::Result<File> {
    let mut directory = root.try_clone()?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(invalid("invalid archive directory component"));
        };
        directory = open_child_directory(&directory, name)?;
    }
    Ok(directory)
}

struct Tree {
    root: File,
    nodes: BTreeMap<PathBuf, Node>,
    directories: HashMap<FileIdentity, PathBuf>,
    published: bool,
}

impl Tree {
    fn new(parent: &File) -> io::Result<Self> {
        loop {
            let mut nonce = [0; 16];
            zupt_linux_io::fill_random(&mut nonce)?;
            let name = format!(".zupt-stage-{:032x}", u128::from_ne_bytes(nonce));
            match create_private_directory(parent, OsStr::new(&name)) {
                Ok(root) => {
                    return Ok(Self {
                        root,
                        nodes: BTreeMap::new(),
                        directories: HashMap::new(),
                        published: false,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn record_created(
        &mut self,
        path: &Path,
        handle: &File,
        directory: bool,
    ) -> io::Result<FileIdentity> {
        let id = file_identity(handle).inspect_err(|_| {
            let _ = delete_by_handle(handle);
        })?;
        self.nodes.insert(path.to_owned(), Node { id, directory });
        Ok(id)
    }

    fn mkdirs(&mut self, path: &Path) -> io::Result<(File, PathBuf)> {
        let mut parent = self.root.try_clone()?;
        let mut relative = PathBuf::new();
        for component in path.components() {
            let Component::Normal(name) = component else {
                return Err(invalid("invalid staged directory name"));
            };
            relative.push(name);
            if let Some(node) = self.nodes.get(&relative) {
                parent = open_child_directory(&parent, name)?;
                if !node.directory || file_identity(&parent)? != node.id {
                    return Err(io::Error::other("private staging directory changed"));
                }
                continue;
            }
            match create_private_directory(&parent, name) {
                Ok(child) => {
                    let id = self.record_created(&relative, &child, true)?;
                    self.directories.insert(id, relative.clone());
                    parent = child;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    // The filesystem may fold two spellings of a shared directory.
                    let child = open_child_directory(&parent, name)?;
                    let id = file_identity(&child)?;
                    relative = self
                        .directories
                        .get(&id)
                        .ok_or_else(|| {
                            io::Error::other("unrecognized directory in private staging tree")
                        })?
                        .clone();
                    parent = child;
                }
                Err(error) => return Err(error),
            }
        }
        Ok((parent, relative))
    }

    fn create_member(&mut self, path: &Path) -> io::Result<File> {
        let (parent, name) = split(path)?;
        let (directory, relative) = self.mkdirs(parent)?;
        let file = create_private_file(&directory, name)?;
        self.record_created(&relative.join(name), &file, false)?;
        Ok(file)
    }

    fn staged_node(&self, path: &Path, node: Node) -> io::Result<File> {
        let (parent, name) = split(path)?;
        let directory = descend(&self.root, parent)?;
        let child = open_movable_child(&directory, name, node.directory)?;
        if file_identity(&child)? != node.id {
            return Err(io::Error::other("validated staging entry changed"));
        }
        Ok(child)
    }

    fn merge(&self, root: &File) -> io::Result<()> {
        let mut planned = Vec::new();
        let mut missing = BTreeSet::new();
        for (path, &node) in &self.nodes {
            if path
                .ancestors()
                .skip(1)
                .any(|ancestor| missing.contains(ancestor))
            {
                continue;
            }
            let (parent, name) = split(path)?;
            let directory = descend(root, parent)?;
            match open_child_directory(&directory, name) {
                Ok(_) if node.directory => (),
                Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if node.directory {
                        missing.insert(path.as_path());
                    }
                    planned.push((path, node, file_identity(&directory)?));
                }
                Err(error) => return Err(error),
            }
        }
        for (count, (path, node, expected)) in planned.into_iter().enumerate() {
            let install = || {
                let (parent, name) = split(path)?;
                let directory = descend(root, parent)?;
                if file_identity(&directory)? != expected {
                    return Err(io::Error::other(
                        "output directory changed during extraction",
                    ));
                }
                let held = self.staged_node(path, node)?;
                rename_child_new(&held, &directory, name)
            };
            if let Err(error) = install() {
                return Err(io::Error::new(
                    error.kind(),
                    format!("could not publish archive member after {count} entries: {error}"),
                ));
            }
        }
        Ok(())
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        for (path, &node) in self.nodes.iter().rev() {
            if let Ok(handle) = self.staged_node(path, node) {
                let _ = delete_by_handle(&handle);
            }
        }
        let _ = delete_by_handle(&self.root);
    }
}

/// Restore verified data to a caller-selected path, rejecting reparse points
/// in both the selected path and archive member paths.
pub fn extract_to_selected_dir_with_callbacks(
    input: &mut (impl Read + Seek),
    path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_selected_dir_with_blocks(input, path, options.into_blocks(), on_member, on_progress)
}

/// Restore encrypted blocks using the same staged destination and output quota.
pub fn extract_to_selected_dir_with_blocks(
    input: &mut (impl Read + Seek),
    path: &Path,
    options: ExtractOptions<'_, crate::password::EncryptedBlocks>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    let destination = Destination::resolve(path)?;
    let mut tree = Tree::new(&destination.parent)?;
    tree.mkdirs(&destination.suffix)?;
    let result =
        crate::extract_members::restore(input, options, on_member, on_progress, |entry| {
            tree.create_member(&destination.suffix.join(&entry.path))
        })?;
    destination.verify()?;
    if let Some(name) = &destination.first_missing {
        rename_child_new(&tree.root, &destination.parent, name)?;
        tree.published = true;
    } else {
        tree.merge(&destination.parent)?;
    }
    Ok(result)
}

pub fn extract_to_selected_dir(
    input: &mut (impl Read + Seek),
    path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_selected_dir_with_callbacks(input, path, options, on_member, |_, _| Ok(()))
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;
