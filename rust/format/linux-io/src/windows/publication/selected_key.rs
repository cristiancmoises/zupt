// SPDX-License-Identifier: AGPL-3.0-or-later
//! Resolve local directory links explicitly selected for key generation.

use super::{
    path_ends_with_leaf, private_file, query_tag, reparse_target, split_path, split_symlink_target,
    take_output_leaf, validate_original_path, FileDestination, PathUse,
    FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};
use crate::windows::raw_device::{local_guid_root, local_volume_root};
use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    io,
    path::{Component, Path, PathBuf, Prefix},
};

fn drive_root(path: &Path) -> io::Result<PathBuf> {
    let prefix = match path.components().next() {
        Some(Component::Prefix(prefix)) => Some(prefix.kind()),
        _ => None,
    };
    match prefix {
        Some(Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) => local_volume_root(letter),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "key output requires a local drive",
        )),
    }
}

// A GUID volume root is a normal directory path with a verbatim prefix.
// Pass only that single prefix to the local volume validator, never its suffix.
fn guid_parts(path: &Path) -> io::Result<Option<(PathBuf, Vec<OsString>)>> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Ok(None);
    };
    if !matches!(prefix.kind(), Prefix::Verbatim(_)) {
        return Ok(None);
    }
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "volume path is missing its root",
        ));
    }
    let mut parts = Vec::new();
    for component in components {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid volume path component",
            ));
        };
        private_file::validate_path_component(name)?;
        parts.push(name.to_owned());
    }
    let mut root = prefix.as_os_str().to_owned();
    root.push(r"\");
    Ok(Some((local_guid_root(&root)?, parts)))
}

fn selected_output_parts(path: &Path) -> io::Result<(PathBuf, Vec<OsString>)> {
    if let Some(guid) = guid_parts(path)? {
        return Ok(guid);
    }
    validate_original_path(path, PathUse::KeyGeneration)?;
    // Win32 resolves caller-supplied dots lexically before traversing links.
    let absolute = std::path::absolute(path)?;
    if let Some(guid) = guid_parts(&absolute)? {
        return Ok(guid);
    }
    let (root, parts) = split_path(&absolute, PathUse::LocalOutput)?;
    let root = root.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "key output requires a local drive",
        )
    })?;
    Ok((drive_root(&root)?, parts))
}

fn directory_link_parts(
    target: &str,
    relative: bool,
) -> io::Result<(Option<PathBuf>, Vec<OsString>)> {
    if !relative {
        // NTFS stores mount-point substitute names in the NT DOS namespace.
        let verbatim = target
            .strip_prefix(r"\??\")
            .map(|rest| format!(r"\\?\{rest}"));
        if let Some((root, parts)) = guid_parts(Path::new(verbatim.as_deref().unwrap_or(target)))? {
            return Ok((Some(root), parts));
        }
    }
    let (root, path) = split_symlink_target(target, relative)?;
    let root = root.as_deref().map(drive_root).transpose()?;
    let parts = path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::CurDir | Component::Prefix(_) | Component::RootDir => None,
        })
        .collect();
    Ok((root, parts))
}

impl FileDestination {
    /// Pin the caller-selected key directory, resolving only local junctions and
    /// ordinary directory symlinks. The output leaf itself is never followed.
    pub fn for_key_generation(path: &Path) -> io::Result<Self> {
        let leaf = path
            .file_name()
            .filter(|name| path_ends_with_leaf(path, name))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "key output must end in an explicit file name",
                )
            })?;
        let (root, mut parts) = selected_output_parts(path)?;
        let resolved_leaf = take_output_leaf(path, &mut parts)?;
        if resolved_leaf != leaf {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "key output leaf changed during normalization",
            ));
        }
        let mut parent = private_file::open_directory_root(&root)?;
        let mut ancestors = Vec::new();
        let mut pending: VecDeque<OsString> = parts.into();
        // Windows imposes an upper bound of 63 reparse points per path.
        let mut links_left: u8 = 63;
        while let Some(name) = pending.pop_front() {
            if name == OsStr::new("..") {
                parent = ancestors.pop().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "directory link traverses above the drive root",
                    )
                })?;
                continue;
            }
            let entry = private_file::open_directory_entry(&parent, &name)?;
            let tag = query_tag(&entry)?;
            if tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                ancestors.push(std::mem::replace(&mut parent, entry));
                continue;
            }
            if !matches!(
                tag.reparse_tag,
                IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsupported key directory reparse point",
                ));
            }
            links_left = links_left.checked_sub(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many directory links in key output path",
                )
            })?;
            let data = private_file::reparse_data(&entry)?;
            let (target, relative) = reparse_target(&data, tag.reparse_tag)?;
            let (root, parts) = directory_link_parts(&target, relative)?;
            if let Some(root) = root {
                parent = private_file::open_directory_root(&root)?;
                ancestors.clear();
            }
            for part in parts.into_iter().rev() {
                pending.push_front(part);
            }
        }
        Ok(Self {
            parent,
            leaf: resolved_leaf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_volume_guid_targets_pin_the_same_ordinary_directory() -> io::Result<()> {
        use crate::windows::publication::{file_identity, open_existing_directory};

        let temporary = std::fs::canonicalize(std::env::temp_dir())?;
        let expected = open_existing_directory(&temporary)?;
        let mut by_guid = drive_root(&temporary)?;
        for component in temporary.components().skip(2) {
            by_guid.push(component.as_os_str());
        }
        let explicit = FileDestination::for_key_generation(&by_guid.join("probe.key"))?;
        assert_eq!(
            file_identity(explicit.parent_directory())?,
            file_identity(&expected)?
        );

        // A mounted folder records its substitute using the NT DOS namespace.
        // Exercise that spelling against the regular temporary directory.
        let spelling = by_guid.to_str().expect("UTF-8 temporary directory");
        let substitute = format!(r"\??\{}", spelling.strip_prefix(r"\\?\").unwrap());
        let (root, parts) = directory_link_parts(&substitute, false)?;
        let mut resolved =
            private_file::open_directory_root(&root.expect("absolute volume target"))?;
        for name in parts {
            resolved = private_file::open_child_directory(&resolved, &name)?;
        }
        assert_eq!(file_identity(&resolved)?, file_identity(&expected)?);
        assert!(directory_link_parts(&substitute, true).is_err());
        assert!(
            directory_link_parts(r"\??\GLOBALROOT\Device\HarddiskVolume1\keys", false).is_err()
        );
        Ok(())
    }

    #[test]
    fn junction_parser_reads_substitute_name_and_rejects_invalid_records() {
        let print: Vec<u8> = r"C:\display"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let target: Vec<u8> = r"\??\C:\actual"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut record = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
        record.extend(
            [
                (8 + print.len() + target.len()) as u16,
                0,
                print.len() as u16,
                target.len() as u16,
                0,
                print.len() as u16,
            ]
            .into_iter()
            .flat_map(u16::to_le_bytes),
        );
        record.extend_from_slice(&print);
        record.extend_from_slice(&target);
        assert_eq!(
            reparse_target(&record, IO_REPARSE_TAG_MOUNT_POINT).unwrap(),
            (r"\??\C:\actual".to_owned(), false)
        );
        assert!(reparse_target(&record, IO_REPARSE_TAG_SYMLINK).is_err());
        record[8..10].copy_from_slice(&1u16.to_le_bytes());
        assert!(reparse_target(&record, IO_REPARSE_TAG_MOUNT_POINT).is_err());
        assert!(reparse_target(&record[..15], IO_REPARSE_TAG_MOUNT_POINT).is_err());
    }
}
