// SPDX-License-Identifier: AGPL-3.0-or-later
//! Collect regular inputs through pinned Windows directory handles.
use super::{invalid, FileIdentity, Inputs};
use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use zupt_format::writer::{PinnedStoreInput, MAX_STORE_ENTRIES};
use zupt_linux_io::{
    file_identity, open_child_directory, open_child_file, open_existing_directory, FileDestination,
};

struct Directory {
    handle: File,
    root: Arc<File>,
    relative: PathBuf,
    label: PathBuf,
    identity: FileIdentity,
}

struct Destination<'a> {
    parent: &'a FileIdentity,
    leaf: &'a OsStr,
    previous: Option<&'a FileIdentity>,
}

fn path_had_trailing_directory_syntax(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    text.ends_with('\\') || text.ends_with('/') || text.ends_with("\\.") || text.ends_with("/.")
}

fn archive_label(path: &Path) -> io::Result<PathBuf> {
    let mut label = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => (),
            Component::Normal(name) => label.push(name),
            Component::ParentDir => return Err(invalid("unsafe input path")),
        }
    }
    Ok(label)
}

fn member(path: &Path) -> io::Result<String> {
    let mut name = String::new();
    for component in path.components() {
        let Component::Normal(component) = component else {
            continue;
        };
        let component = component
            .to_str()
            .ok_or_else(|| invalid("member paths must be UTF-8"))?;
        if component.contains('/') || component.contains('\\') || component.contains(':') {
            return Err(invalid("invalid regular-file path"));
        }
        if !name.is_empty() {
            name.push('/');
        }
        name.push_str(component);
    }
    if name.is_empty() {
        return Err(invalid("invalid regular-file path"));
    }
    Ok(name)
}

fn add_file(
    inputs: &mut Vec<PinnedStoreInput>,
    snapshot: &mut Vec<Metadata>,
    root: Arc<File>,
    relative: PathBuf,
    label: &Path,
    file: File,
    previous_destination: Option<&FileIdentity>,
) -> io::Result<()> {
    if relative.as_os_str().len() >= 4096 || label.as_os_str().len() >= 4096 {
        return Err(invalid("input path is too long"));
    }
    let identity = file_identity(&file)?;
    if previous_destination == Some(&identity) {
        return Err(invalid("output aliases an input file"));
    }
    if inputs.len() == MAX_STORE_ENTRIES {
        return Err(invalid("too many STORE entries"));
    }
    let metadata = file.metadata()?;
    drop(file);
    inputs.push(PinnedStoreInput {
        name: member(label)?,
        root,
        relative,
        identity,
    });
    snapshot.push(metadata);
    Ok(())
}

/// Collect the benchmark's generated files relative to its delete-locked directory.
pub(crate) fn workspace_files(
    directory: &File,
    workspace_path: &Path,
    paths: Vec<PathBuf>,
) -> io::Result<(Inputs, Vec<Metadata>)> {
    let root = Arc::new(directory.try_clone()?);
    let mut inputs = Vec::new();
    let mut snapshot = Vec::new();
    for path in paths {
        let leaf = path
            .strip_prefix(workspace_path)
            .map_err(|_| invalid("generated file is outside the benchmark workspace"))?;
        let file = open_child_file(&root, leaf.as_os_str())?;
        add_file(
            &mut inputs,
            &mut snapshot,
            Arc::clone(&root),
            leaf.to_owned(),
            &archive_label(&path)?,
            file,
            None,
        )?;
    }
    Ok((Inputs::Windows(inputs), snapshot))
}

fn append_child(
    inputs: &mut Vec<PinnedStoreInput>,
    snapshot: &mut Vec<Metadata>,
    stack: &mut Vec<Directory>,
    directory: &Directory,
    name: std::ffi::OsString,
    destination: &Destination<'_>,
) -> io::Result<()> {
    if name == destination.leaf && &directory.identity == destination.parent {
        return Ok(());
    }
    let relative = directory.relative.join(&name);
    let label = directory.label.join(&name);
    if label.as_os_str().len() >= 4096 {
        return Err(invalid("input path is too long"));
    }
    match open_child_directory(&directory.handle, &name) {
        Ok(child_directory) => {
            let identity = file_identity(&child_directory)?;
            stack.push(Directory {
                handle: child_directory,
                root: Arc::clone(&directory.root),
                relative,
                label,
                identity,
            });
            Ok(())
        }
        Err(directory_error) => match open_child_file(&directory.handle, &name) {
            Ok(file) => add_file(
                inputs,
                snapshot,
                Arc::clone(&directory.root),
                relative,
                &label,
                file,
                destination.previous,
            ),
            Err(_) => Err(directory_error),
        },
    }
}

pub(crate) fn files(
    roots: Vec<PathBuf>,
    destination_parent: &FileIdentity,
    destination_leaf: &OsStr,
    previous_destination: Option<&FileIdentity>,
) -> io::Result<(Inputs, Vec<Metadata>)> {
    let mut inputs = Vec::new();
    let mut snapshot = Vec::new();
    let mut pending = roots.into_iter();
    let mut stack: Vec<Directory> = Vec::new();
    let destination = Destination {
        parent: destination_parent,
        leaf: destination_leaf,
        previous: previous_destination,
    };

    loop {
        if let Some(directory) = stack.pop() {
            zupt_linux_io::visit_directory_entries(&directory.handle, |name| {
                append_child(
                    &mut inputs,
                    &mut snapshot,
                    &mut stack,
                    &directory,
                    name,
                    &destination,
                )
            })?;
            continue;
        }

        let Some(path) = pending.next() else {
            break;
        };
        if path
            .components()
            .any(|component| component == Component::ParentDir)
        {
            return Err(invalid("unsafe input path"));
        }
        let label = archive_label(&path)?;
        if path_had_trailing_directory_syntax(&path) {
            let directory = open_existing_directory(&path)?;
            let identity = file_identity(&directory)?;
            let root = Arc::new(directory.try_clone()?);
            stack.push(Directory {
                handle: directory,
                root,
                relative: PathBuf::new(),
                label,
                identity,
            });
            continue;
        }
        match open_existing_directory(&path) {
            Ok(directory) => {
                let identity = file_identity(&directory)?;
                let root = Arc::new(directory.try_clone()?);
                stack.push(Directory {
                    handle: directory,
                    root,
                    relative: PathBuf::new(),
                    label,
                    identity,
                });
            }
            Err(directory_error) => {
                let destination = match FileDestination::new(&path) {
                    Ok(destination) => destination,
                    Err(_) => return Err(directory_error),
                };
                let parent = Arc::new(destination.parent_directory().try_clone()?);
                let leaf = destination.leaf_name().to_os_string();
                let file = match open_child_file(&parent, &leaf) {
                    Ok(file) => file,
                    Err(_) => return Err(directory_error),
                };
                let relative = PathBuf::from(leaf);
                add_file(
                    &mut inputs,
                    &mut snapshot,
                    parent,
                    relative,
                    &label,
                    file,
                    previous_destination,
                )?;
            }
        }
    }

    if inputs.is_empty() {
        return Err(invalid("no regular files to archive"));
    }
    Ok((Inputs::Windows(inputs), snapshot))
}
