// SPDX-License-Identifier: AGPL-3.0-or-later
//! Descriptor-relative extraction for POSIX systems without Linux procfs.
pub use crate::extract_members::ExtractOptions;
use crate::private_file::{
    open_directory, open_selected_directory, pin_created_directory, PrivateDirectory, PrivateFile,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Seek},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};
use zupt_linux_io::posix;

type Identity = (libc::dev_t, libc::ino_t);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn identity(file: &File) -> io::Result<Identity> {
    let meta = file.metadata()?;
    Ok((meta.dev() as libc::dev_t, meta.ino() as libc::ino_t))
}

fn split(path: &Path) -> io::Result<(&Path, CString)> {
    let leaf = path
        .file_name()
        .ok_or_else(|| invalid("empty member name"))?;
    Ok((
        path.parent().unwrap_or(Path::new("")),
        CString::new(leaf.as_encoded_bytes())?,
    ))
}

fn descend(root: &File, path: &Path) -> io::Result<File> {
    let mut dir = root.try_clone()?;
    for part in path.components() {
        let Component::Normal(name) = part else {
            return Err(invalid("invalid staged path component"));
        };
        dir = posix::pin_private_dir(&dir, &CString::new(name.as_encoded_bytes())?)?;
    }
    Ok(dir)
}

enum Root {
    Existing(PathBuf),
    New(CString),
}

struct Destination {
    parent: File,
    root: Root,
    suffix: PathBuf,
}

impl Destination {
    fn resolve(path: &Path) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(invalid("empty output directory"));
        }
        let mut parent = File::open(if path.is_absolute() { "/" } else { "." })?;
        let mut parts = path.components();
        while let Some(part) = parts.next() {
            let name = match part {
                Component::Normal(name) => CString::new(name.as_encoded_bytes())?,
                Component::ParentDir => {
                    parent = posix::parent_directory(&parent)?;
                    continue;
                }
                _ => continue,
            };
            match posix::pin_private_dir(&parent, &name) {
                Ok(dir) => parent = dir,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let suffix = parts.as_path();
                    if suffix.components().any(|c| c == Component::ParentDir) {
                        return Err(invalid("missing output path precedes a parent traversal"));
                    }
                    return Ok(Self {
                        parent,
                        root: Root::New(name),
                        suffix: suffix.into(),
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(Self {
            parent,
            root: Root::Existing(path.to_owned()),
            suffix: PathBuf::new(),
        })
    }

    fn selected(path: &Path) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(invalid("empty output directory"));
        }
        // Only this initial open follows the caller-selected links. Work from
        // its descriptor thereafter; archive paths always use our strict walk.
        let mut prefix = path;
        let mut missing = Vec::new();
        let directory = loop {
            match open_selected_directory(prefix) {
                Ok(dir) => break dir,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    match prefix.components().next_back() {
                        Some(Component::Normal(name)) => missing.push(name),
                        Some(Component::ParentDir) => {
                            return Err(invalid("missing output path precedes a parent traversal"))
                        }
                        _ => return Err(error),
                    }
                    prefix = prefix
                        .parent()
                        .filter(|part| !part.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                }
                Err(error) => return Err(error),
            }
        };
        let root = if let Some(first) = missing.pop() {
            Root::New(CString::new(first.as_encoded_bytes())?)
        } else {
            // Retain a spelling for the later replacement check. It must
            // identify the directory already pinned by the successful open.
            let canonical = std::fs::canonicalize(prefix)?;
            if identity(&open_directory(&canonical)?)? != identity(&directory)? {
                return Err(io::Error::other(
                    "output directory changed during resolution",
                ));
            }
            Root::Existing(canonical)
        };
        Ok(Self {
            parent: directory,
            root,
            suffix: missing.into_iter().rev().collect(),
        })
    }
}

#[derive(Clone, Copy)]
struct Node {
    directory: bool,
    id: Identity,
}

struct Tree {
    shell: PrivateDirectory,
    root: File,
    // Parent directories sort before their descendants. Keep identities for
    // publication and cleanup without keeping one descriptor per archive member.
    nodes: BTreeMap<PathBuf, Node>,
    published_root: bool,
}

impl Tree {
    fn new(parent: &File, reserved: Option<&CStr>) -> io::Result<Self> {
        let reserved = reserved.as_slice();
        let shell = PrivateDirectory::new(parent, reserved)?;
        posix::mkdir(&shell.directory, c"tree", 0o700)?;
        let entry = posix::stat(&shell.directory, c"tree")?;
        let root = match pin_created_directory(&shell.directory, c"tree", &entry) {
            Ok(file) => file,
            Err(error) => {
                let _ = posix::remove(&shell.directory, c"tree", true);
                return Err(error);
            }
        };
        Ok(Self {
            shell,
            root,
            nodes: BTreeMap::new(),
            published_root: false,
        })
    }

    fn mkdirs(&mut self, path: &Path) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        let mut relative = PathBuf::new();
        for part in path.components() {
            let Component::Normal(name) = part else {
                return Err(invalid("invalid archive directory name"));
            };
            relative.push(name);
            let name = CString::new(name.as_encoded_bytes())?;
            directory = if self.nodes.contains_key(&relative) {
                posix::pin_private_dir(&directory, &name)?
            } else {
                posix::mkdir(&directory, &name, 0o755)?;
                let entry = posix::stat(&directory, &name)?;
                self.nodes.insert(
                    relative.clone(),
                    Node {
                        directory: true,
                        id: (entry.st_dev, entry.st_ino),
                    },
                );
                pin_created_directory(&directory, &name, &entry)?
            };
            if identity(&directory)? != self.nodes[&relative].id {
                return Err(io::Error::other("private staging directory changed"));
            }
        }
        Ok(directory)
    }

    fn create_file(&mut self, path: &Path) -> io::Result<File> {
        let (parent, leaf) = split(path)?;
        let parent = self.mkdirs(parent)?;
        let file = posix::create_file(&parent, &leaf, 0o600)?;
        self.nodes.insert(
            path.into(),
            Node {
                directory: false,
                id: identity(&file)?,
            },
        );
        #[cfg(target_os = "macos")]
        posix::check_private_acl(&file)?;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    fn checked_parent(&self, path: &Path, node: Node) -> io::Result<(File, CString)> {
        let (parent, name) = split(path)?;
        let source = descend(&self.root, parent)?;
        let entry = posix::stat(&source, &name)?;
        if (entry.st_dev, entry.st_ino) != node.id {
            return Err(io::Error::other("validated staging entry changed"));
        }
        Ok((source, name))
    }

    fn publish_root(&mut self, to: &File, name: &CStr) -> io::Result<()> {
        let entry = posix::stat(&self.shell.directory, c"tree")?;
        if (entry.st_dev, entry.st_ino) != identity(&self.root)? {
            return Err(io::Error::other("validated staging root changed"));
        }
        posix::rename_new(&self.shell.directory, c"tree", to, name)?;
        self.published_root = true;
        Ok(())
    }

    // Copy across a nested mount into private storage on that mount. Expose
    // the complete copied subtree with one exclusive rename.
    fn install_cross_mount(&self, path: &Path, target: &File, name: &CStr) -> io::Result<()> {
        let node = self.nodes[path];
        if !node.directory {
            let mut staged = PrivateFile::new(target, name.to_bytes())?;
            self.copy_file(path, node, staged.file_mut())?;
            return staged.publish_new(target, name);
        }
        let mut local = Self::new(target, Some(name))?;
        for (child, &entry) in self.nodes.range(path.to_path_buf()..) {
            let Ok(relative) = child.strip_prefix(path) else {
                break;
            };
            if relative.as_os_str().is_empty() {
                continue;
            }
            if entry.directory {
                local.mkdirs(relative)?;
            } else {
                let mut file = local.create_file(relative)?;
                self.copy_file(child, entry, &mut file)?;
                file.sync_all()?;
            }
        }
        local.publish_root(target, name)
    }

    fn copy_file(&self, path: &Path, node: Node, output: &mut File) -> io::Result<()> {
        let (parent, name) = self.checked_parent(path, node)?;
        let mut file = posix::open_regular(&parent, &name)?;
        let length = file.metadata()?.len();
        if identity(&file)? != node.id || io::copy(&mut file, output)? != length {
            return Err(io::Error::other("validated staged member changed"));
        }
        Ok(())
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
            let dir = descend(root, parent)?;
            match posix::stat(&dir, &name) {
                Ok(existing)
                    if node.directory && existing.st_mode & libc::S_IFMT == libc::S_IFDIR => {}
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("archive member conflicts with {}", path.display()),
                    ))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if node.directory {
                        missing.insert(path.as_path());
                    }
                    planned.push((path, node, identity(&dir)?));
                }
                Err(error) => return Err(error),
            }
        }
        for (published, (path, node, expected)) in planned.into_iter().enumerate() {
            let install = || {
                let (parent, _) = split(path)?;
                let target = descend(root, parent)?;
                if identity(&target)? != expected {
                    return Err(io::Error::other(
                        "output directory changed during extraction",
                    ));
                }
                let (source, name) = self.checked_parent(path, node)?;
                match posix::rename_new(&source, &name, &target, &name) {
                    Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                        self.install_cross_mount(path, &target, &name)
                    }
                    result => result,
                }
            };
            install().map_err(|error| io::Error::new(error.kind(), format!("merge stopped after publishing {published} files or subdirectories: {error}")))?;
        }
        Ok(())
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        if self.published_root {
            return;
        }
        for (path, &node) in self.nodes.iter().rev() {
            if let Ok((parent, name)) = self.checked_parent(path, node) {
                let _ = posix::remove(&parent, &name, node.directory);
            }
        }
        if let (Ok(current), Ok(id)) = (
            posix::stat(&self.shell.directory, c"tree"),
            identity(&self.root),
        ) {
            if (current.st_dev, current.st_ino) == id {
                let _ = posix::remove(&self.shell.directory, c"tree", true);
            }
        }
    }
}

/// Restore verified members into new or existing directories, consulting the
/// callbacks before each member and before publishing any name.
pub fn extract_to_dir_with_callbacks(
    input: &mut (impl Read + Seek),
    path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    restore(
        input,
        Destination::resolve(path)?,
        options.into_blocks(),
        on_member,
        on_progress,
    )
}

fn restore(
    input: &mut (impl Read + Seek),
    destination: Destination,
    options: ExtractOptions<'_, crate::password::EncryptedBlocks>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
    on_progress: impl FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    let reserved = match &destination.root {
        Root::New(name) => Some(name.as_c_str()),
        Root::Existing(_) => None,
    };
    let mut tree = Tree::new(&destination.parent, reserved)?;
    tree.mkdirs(&destination.suffix)?;
    let result =
        crate::extract_members::restore(input, options, on_member, on_progress, |entry| {
            tree.create_file(&destination.suffix.join(&entry.path))
        })?;
    match destination.root {
        Root::New(name) => tree.publish_root(&destination.parent, &name)?,
        Root::Existing(path) => {
            if identity(&open_directory(&path)?)? != identity(&destination.parent)? {
                return Err(io::Error::other(
                    "output directory changed during extraction",
                ));
            }
            tree.merge(&destination.parent)?;
        }
    }
    Ok(result)
}

/// Follow links in the caller-selected output path before staging starts.
/// Archive paths and existing entries inside the pinned destination stay strict.
pub fn extract_to_selected_dir(
    input: &mut (impl Read + Seek),
    path: &Path,
    options: ExtractOptions<'_>,
    on_member: impl FnMut(&crate::index::Entry) -> io::Result<()>,
) -> io::Result<crate::store::RestoreSummary> {
    extract_to_selected_dir_with_callbacks(input, path, options, on_member, |_, _| Ok(()))
}

/// As [`extract_to_selected_dir`], with progress before each member and publication.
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
    restore(
        input,
        Destination::selected(path)?,
        options,
        on_member,
        on_progress,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{self, Compression, Layout, StoreInput, WriteOptions};
    use std::{fs, io::Cursor, os::unix::fs::symlink};

    fn options() -> ExtractOptions<'static> {
        ExtractOptions {
            threads: 1,
            allow_legacy: false,
            key: None,
            max_decompressed: 4096,
        }
    }

    fn fixture() -> io::Result<(PrivateDirectory, PathBuf, Vec<u8>)> {
        let temp = fs::canonicalize(std::env::temp_dir())?;
        let sandbox = PrivateDirectory::new(&File::open(&temp)?, &[])?;
        use std::os::unix::ffi::OsStrExt;
        let root = temp.join(std::ffi::OsStr::from_bytes(sandbox.name().to_bytes()));
        let file = root.join("input");
        fs::write(&file, b"verified member")?;
        let members = ["folder/first", "last"].map(|name| StoreInput {
            name: name.into(),
            path: file.clone(),
        });
        let mut archive = Cursor::new(Vec::new());
        writer::write_with_options(
            &mut archive,
            &members,
            None,
            WriteOptions {
                block_size: 4096,
                compression: Compression::Store,
                layout: Layout::Flat,
                index_level: 7,
                comment: Default::default(),
            },
        )?;
        fs::remove_file(file)?;
        Ok((sandbox, root, archive.into_inner()))
    }

    #[test]
    fn new_tree_and_merge_preserve_existing_entries_and_permissions() -> io::Result<()> {
        let (_sandbox, root, archive) = fixture()?;
        let destination = root.join("new/tree");
        extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &destination,
            options(),
            |_| Ok(()),
            |_, _| Ok(()),
        )?;
        assert_eq!(
            fs::read(destination.join("folder/first"))?,
            b"verified member"
        );
        assert_eq!(fs::read(destination.join("last"))?, b"verified member");
        assert_eq!(fs::metadata(destination.join("last"))?.mode() & 0o077, 0);
        fs::remove_dir_all(root.join("new"))?;
        fs::create_dir(root.join("folder"))?;
        fs::write(root.join("folder/existing"), b"untouched")?;
        extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &root,
            options(),
            |_| Ok(()),
            |_, _| Ok(()),
        )?;
        assert_eq!(fs::read(root.join("folder/existing"))?, b"untouched");
        assert_eq!(fs::read(root.join("folder/first"))?, b"verified member");
        fs::remove_file(root.join("last"))?;
        fs::remove_dir_all(root.join("folder"))?;
        Ok(())
    }

    #[test]
    fn preflight_collision_symlink_and_final_cancellation_preserve_destination() -> io::Result<()> {
        let (_sandbox, root, archive) = fixture()?;
        let destination = root.join("existing");
        fs::create_dir(&destination)?;
        fs::write(destination.join("last"), b"existing")?;
        let result = extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &destination,
            options(),
            |_| Ok(()),
            |_, _| Ok(()),
        );
        assert_eq!(
            result.err().expect("late collision").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(!destination.join("folder").exists());
        assert_eq!(fs::read(destination.join("last"))?, b"existing");
        fs::remove_file(destination.join("last"))?;
        symlink(&root, destination.join("folder"))?;
        assert!(extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &destination,
            options(),
            |_| Ok(()),
            |_, _| Ok(())
        )
        .is_err());
        assert!(!root.join("first").exists());
        fs::remove_file(destination.join("folder"))?;
        let cancelled = |done, total| {
            if total != 0 && done == total {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        };
        assert!(extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &destination,
            options(),
            |_| Ok(()),
            cancelled
        )
        .is_err());
        assert_eq!(fs::read_dir(&destination)?.count(), 0);
        fs::remove_dir(destination)?;
        Ok(())
    }
    #[test]
    fn late_member_corruption_publishes_nothing() -> io::Result<()> {
        let (_sandbox, root, mut archive) = fixture()?;
        let data = b"verified member";
        let last = archive
            .windows(data.len())
            .rposition(|value| value == data)
            .expect("store fixture contains uncompressed payload");
        archive[last] ^= 1;
        let mut opened = 0;
        let result = extract_to_dir_with_callbacks(
            &mut Cursor::new(&archive),
            &root,
            options(),
            |_| {
                opened += 1;
                Ok(())
            },
            |_, _| Ok(()),
        );
        assert!(result.is_err());
        assert!(opened > 0, "failure should occur after staging has begun");
        assert_eq!(fs::read_dir(&root)?.count(), 0);
        Ok(())
    }

    #[test]
    fn subtree_copy_stages_members_before_exclusive_publication() -> io::Result<()> {
        let (_sandbox, root, _) = fixture()?;
        let parent = open_directory(&root)?;
        let mut tree = Tree::new(&parent, None)?;
        use std::io::Write;
        tree.create_file(Path::new("top/sub/member"))?
            .write_all(b"verified")?;
        tree.install_cross_mount(Path::new("top"), &parent, c"copied")?;
        assert_eq!(fs::read(root.join("copied/sub/member"))?, b"verified");
        assert_eq!(
            tree.install_cross_mount(Path::new("top"), &parent, c"copied")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_dir_all(root.join("copied"))?;
        Ok(())
    }
    #[test]
    fn restrictive_umask_preserves_private_named_output_and_nested_restore() -> io::Result<()> {
        const CHILD: &str = "ZUPT_TEST_RESTRICTIVE_RESTORE_DIR";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let mut input = File::open(root.join("input.zupt"))?;
            let output = root.join("output");
            extract_to_dir_with_callbacks(
                &mut input,
                &output,
                options(),
                |_| Ok(()),
                |_, _| Ok(()),
            )?;
            assert_eq!(fs::read(output.join("folder/first"))?, b"verified member");
            assert_eq!(fs::metadata(output.join("folder"))?.mode() & 0o777, 0o700);
            return Ok(());
        }
        let (_sandbox, root, archive) = fixture()?;
        fs::write(root.join("input.zupt"), archive)?;
        let test = concat!(
            module_path!(),
            "::restrictive_umask_preserves_private_named_output_and_nested_restore"
        );
        let test = test.split_once("::").unwrap().1;
        let status = std::process::Command::new("sh")
            .args(["-c", "umask 0777; exec \"$@\"", "sh"])
            .arg(std::env::current_exe()?)
            .args(["--exact", test])
            .env(CHILD, &root)
            .status()?;
        assert!(status.success(), "restrictive umask nested restore failed");
        fs::remove_file(root.join("input.zupt"))?;
        fs::remove_dir_all(root.join("output"))?;
        Ok(())
    }
    #[test]
    fn selected_output_alias_is_followed_only_before_staging() -> io::Result<()> {
        let (_sandbox, root, archive) = fixture()?;
        for leaf in ["existing", "new"] {
            let first = root.join(format!("first-{leaf}"));
            let other = root.join(format!("other-{leaf}"));
            let alias = root.join(format!("alias-{leaf}"));
            fs::create_dir(&first)?;
            fs::create_dir(&other)?;
            symlink(&first, &alias)?;
            let suffix = if leaf == "new" { "new/output" } else { "" };
            let selected = alias.join(suffix);
            let mut retargeted = false;
            extract_to_selected_dir(&mut Cursor::new(&archive), &selected, options(), |_| {
                if !retargeted {
                    fs::remove_file(&alias)?;
                    symlink(&other, &alias)?;
                    retargeted = true;
                }
                Ok(())
            })?;
            assert_eq!(
                fs::read(first.join(suffix).join("folder/first"))?,
                b"verified member"
            );
            assert_eq!(fs::read_dir(&other)?.count(), 0);
            fs::remove_file(&alias)?;
            fs::remove_dir_all(first)?;
            fs::remove_dir(other)?;
        }
        Ok(())
    }

    #[test]
    fn selected_missing_component_before_parent_traversal_is_rejected() -> io::Result<()> {
        let (_sandbox, root, archive) = fixture()?;
        let destination = root.join("missing/../output");
        assert!(extract_to_selected_dir(
            &mut Cursor::new(&archive),
            &destination,
            options(),
            |_| Ok(())
        )
        .is_err());
        assert_eq!(fs::read_dir(root)?.count(), 0);
        Ok(())
    }
    #[test]
    fn selected_search_only_destination_remains_writable_without_read_permission() -> io::Result<()>
    {
        use std::os::unix::fs::PermissionsExt;
        let (_sandbox, root, archive) = fixture()?;
        let output = root.join("write-search");
        std::fs::create_dir(&output)?;
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o300))?;
        let result =
            extract_to_selected_dir(&mut Cursor::new(&archive), &output, options(), |_| Ok(()));
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o700))?;
        result?;
        assert_eq!(
            std::fs::read(output.join("folder/first"))?,
            b"verified member"
        );
        std::fs::remove_dir_all(output)?;
        Ok(())
    }
}
