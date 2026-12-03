// SPDX-License-Identifier: AGPL-3.0-or-later
//! Walk Linux directories through open handles and retain archive labels separately.
use super::{invalid, same_inode, FileIdentity, Inputs};
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata, ReadDir},
    io,
    os::fd::AsRawFd,
    path::{Component, Path, PathBuf},
};
use zupt_format::writer::{StoreInput, MAX_STORE_ENTRIES};

struct Directory {
    _handle: File,
    metadata: Metadata,
    entries: ReadDir,
    path: PathBuf,
}

impl Directory {
    fn open(probe: &Path, path: PathBuf, expected: Metadata) -> io::Result<Self> {
        // The final dot requires a directory, even if the entry changes before open.
        let handle = File::open(probe.join("."))?;
        if !same_inode(&expected, &handle.metadata()?) {
            return Err(invalid("input directory changed during collection"));
        }
        let entries = fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
        Ok(Self {
            _handle: handle,
            metadata: expected,
            entries,
            path,
        })
    }
}

fn member(path: PathBuf) -> io::Result<StoreInput> {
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
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    Ok(StoreInput { name, path })
}

fn root_entry(root: &Path) -> io::Result<(PathBuf, PathBuf, Metadata)> {
    if root.components().any(|c| c == Component::ParentDir) {
        return Err(invalid("unsafe input path"));
    }
    // Inspect the final component itself: lstat("link/") and lstat("link/.")
    // otherwise silently follow a directory link.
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
    let meta = fs::symlink_metadata(path)?;
    if (text.ends_with('/') || text.ends_with("/.")) && !meta.is_dir() {
        return Err(invalid("input is not a directory"));
    }
    Ok((path.to_owned(), path.to_owned(), meta))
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
        let (probe, path, meta) = if let Some(dir) = stack.last_mut() {
            let Some(entry) = dir.entries.next().transpose()? else {
                stack.pop();
                continue;
            };
            let name = entry.file_name();
            if name == destination_leaf && same_inode(&dir.metadata, destination_parent) {
                continue;
            }
            let probe = entry.path();
            let meta = fs::symlink_metadata(&probe)?;
            (probe, dir.path.join(name), meta)
        } else if let Some(root) = roots.next() {
            root_entry(&root)?
        } else {
            break;
        };
        if path.as_os_str().len() >= 4096 {
            return Err(invalid("input path is too long"));
        }
        if meta.is_dir() {
            if stack.iter().any(|d| same_inode(&d.metadata, &meta)) {
                return Err(invalid("cycle in input directories"));
            }
            stack.push(Directory::open(&probe, path, meta)?);
            continue;
        }
        if !meta.is_file() {
            return Err(invalid("STORE inputs must be directories or regular files"));
        }
        if previous_destination.is_some_and(|dst| dst.matches(&meta)) {
            return Err(invalid("output aliases an input file"));
        }
        if inputs.len() == MAX_STORE_ENTRIES {
            return Err(invalid("too many STORE entries"));
        }
        inputs.push(member(path)?);
        snapshot.push(meta);
    }
    if inputs.is_empty() {
        return Err(invalid("no regular files to archive"));
    }
    Ok((Inputs::Linux(inputs), snapshot))
}
