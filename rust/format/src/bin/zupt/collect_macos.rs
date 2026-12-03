// SPDX-License-Identifier: AGPL-3.0-or-later
//! Collect inputs through pinned Darwin directory descriptors.
use super::{invalid, FileIdentity, Inputs};
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use zupt_format::writer::{PinnedStoreInput, MAX_STORE_ENTRIES};
use zupt_linux_io::posix;

struct Directory {
    handle: File,
    root: Arc<File>,
    relative: PathBuf,
    label: PathBuf,
    metadata: Metadata,
    entries: std::vec::IntoIter<OsString>,
}

fn member(path: &Path) -> io::Result<String> {
    let mut label = path
        .to_str()
        .ok_or_else(|| invalid("member paths must be UTF-8"))?;
    if label.contains('\\') {
        return Err(invalid("invalid regular-file path"));
    }
    while let Some(rest) = label.strip_prefix("./") {
        label = rest;
    }
    let name = label
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    if name.is_empty() {
        return Err(invalid("invalid regular-file path"));
    }
    Ok(name)
}

fn root_entry(root: &Path) -> io::Result<(PathBuf, Metadata)> {
    if root
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(invalid("unsafe input path"));
    }
    let text = root
        .to_str()
        .ok_or_else(|| invalid("input paths must be UTF-8"))?;
    let mut trimmed = text.trim_end_matches('/');
    while let Some(prefix) = trimmed.strip_suffix("/.") {
        trimmed = prefix.trim_end_matches('/');
    }
    let path = if trimmed.is_empty() && text.starts_with('/') {
        Path::new("/")
    } else {
        Path::new(trimmed)
    };
    let metadata = fs::symlink_metadata(path)?;
    if (text.ends_with('/') || text.ends_with("/.")) && !metadata.is_dir() {
        return Err(invalid("input is not a directory"));
    }
    Ok((path.to_owned(), metadata))
}

fn checked_regular(parent: &File, leaf: &CString, before: &Metadata) -> io::Result<Metadata> {
    let file = posix::open_regular(parent, leaf)?;
    let opened = file.metadata()?;
    if !super::same_inode(before, &opened)
        || opened.len() != before.len()
        || opened.modified()? != before.modified()?
    {
        return Err(invalid("input file changed during collection"));
    }
    Ok(opened)
}

fn matches_stat(before: &libc::stat, after: &Metadata) -> bool {
    before.st_dev == after.dev() as libc::dev_t
        && before.st_ino == after.ino() as libc::ino_t
        && before.st_mode & libc::S_IFMT == after.mode() as libc::mode_t & libc::S_IFMT
        && before.st_size == after.len() as libc::off_t
        && before.st_mtime == after.mtime() as libc::time_t
        && before.st_mtime_nsec == after.mtime_nsec() as libc::c_long
}

fn add_file(
    inputs: &mut Vec<PinnedStoreInput>,
    snapshot: &mut Vec<Metadata>,
    root: Arc<File>,
    relative: PathBuf,
    label: &Path,
    before: Option<&Metadata>,
    previous_destination: Option<&FileIdentity>,
) -> io::Result<()> {
    if relative.as_os_str().len() >= 4096 || label.as_os_str().len() >= 4096 {
        return Err(invalid("input path is too long"));
    }
    let opened = posix::open_regular_beneath(&root, &relative)?;
    let metadata = opened.metadata()?;
    if before.is_some_and(|entry| !super::same_inode(entry, &metadata)) {
        return Err(invalid("input file changed during collection"));
    }
    if let Some(entry) = previous_destination {
        if entry.matches(&metadata) {
            return Err(invalid("output aliases an input file"));
        }
    }
    if inputs.len() == MAX_STORE_ENTRIES {
        return Err(invalid("too many STORE entries"));
    }
    inputs.push(PinnedStoreInput {
        name: member(label)?,
        root,
        relative,
    });
    snapshot.push(metadata);
    Ok(())
}

pub(crate) fn files(
    roots: Vec<PathBuf>,
    destination_parent: &Metadata,
    destination_leaf: &OsStr,
    previous_destination: Option<&FileIdentity>,
) -> io::Result<(Inputs, Vec<Metadata>)> {
    let mut inputs = Vec::new();
    let mut snapshot = Vec::new();
    let mut roots = roots.into_iter();
    let mut stack: Vec<Directory> = Vec::new();

    loop {
        let next = if let Some(directory) = stack.last_mut() {
            let Some(name) = directory.entries.next() else {
                stack.pop();
                continue;
            };
            Some((
                directory.handle.try_clone()?,
                Arc::clone(&directory.root),
                directory.relative.clone(),
                directory.label.clone(),
                directory.metadata.clone(),
                name,
            ))
        } else {
            None
        };
        if let Some((parent, root, parent_relative, parent_label, parent_metadata, name)) = next {
            if name == destination_leaf && super::same_inode(&parent_metadata, destination_parent) {
                continue;
            }
            let leaf = CString::new(name.as_encoded_bytes())?;
            let before = posix::stat(&parent, &leaf)?;
            let label = parent_label.join(&name);
            let relative = parent_relative.join(&name);
            if label.as_os_str().len() >= 4096 {
                return Err(invalid("input path is too long"));
            }
            match before.st_mode & libc::S_IFMT {
                libc::S_IFDIR => {
                    if stack.iter().any(|parent| {
                        parent.metadata.dev() as libc::dev_t == before.st_dev
                            && parent.metadata.ino() as libc::ino_t == before.st_ino
                    }) {
                        return Err(invalid("cycle in input directories"));
                    }
                    let child = posix::pin_private_dir(&parent, &leaf)?;
                    let metadata = child.metadata()?;
                    if metadata.dev() as libc::dev_t != before.st_dev
                        || metadata.ino() as libc::ino_t != before.st_ino
                    {
                        return Err(invalid("input directory changed during collection"));
                    }
                    let entries = posix::directory_entries(&child)?.into_iter();
                    stack.push(Directory {
                        handle: child,
                        root: Arc::clone(&root),
                        relative,
                        label,
                        metadata,
                        entries,
                    });
                }
                libc::S_IFREG => {
                    let file = posix::open_regular(&parent, &leaf)?;
                    let opened = file.metadata()?;
                    if !matches_stat(&before, &opened) {
                        return Err(invalid("input file changed during collection"));
                    }
                    add_file(
                        &mut inputs,
                        &mut snapshot,
                        root,
                        relative,
                        &label,
                        Some(&opened),
                        previous_destination,
                    )?;
                }
                _ => return Err(invalid("STORE inputs must be directories or regular files")),
            }
            continue;
        }

        let Some(root) = roots.next() else {
            break;
        };
        let (path, metadata) = root_entry(&root)?;
        if metadata.is_dir() {
            let handle = File::open(path.join("."))?;
            let opened = handle.metadata()?;
            if !super::same_inode(&metadata, &opened) {
                return Err(invalid("input directory changed during collection"));
            }
            let root = Arc::new(handle.try_clone()?);
            let entries = posix::directory_entries(&handle)?.into_iter();
            stack.push(Directory {
                handle,
                root,
                relative: PathBuf::new(),
                label: path,
                metadata: opened,
                entries,
            });
        } else if metadata.is_file() {
            let parent_path = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = Arc::new(File::open(parent_path.join("."))?);
            let leaf = CString::new(
                path.file_name()
                    .ok_or_else(|| invalid("invalid input file path"))?
                    .as_encoded_bytes(),
            )?;
            let opened = checked_regular(&parent, &leaf, &metadata)?;
            add_file(
                &mut inputs,
                &mut snapshot,
                Arc::clone(&parent),
                PathBuf::from(path.file_name().expect("checked input leaf")),
                &path,
                Some(&opened),
                previous_destination,
            )?;
        } else {
            return Err(invalid("STORE inputs must be directories or regular files"));
        }
    }

    if inputs.is_empty() {
        return Err(invalid("no regular files to archive"));
    }
    Ok((Inputs::Macos(inputs), snapshot))
}
