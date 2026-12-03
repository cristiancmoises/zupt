// SPDX-License-Identifier: AGPL-3.0-or-later
//! Directory-relative POSIX operations with validated single-component names.

#[cfg(target_os = "macos")]
use std::ffi::c_void;
#[cfg(target_os = "macos")]
mod disk;
#[cfg(target_os = "macos")]
pub use disk::{disk_device_geometry, disk_device_synchronize_cache, open_disk_device};
use std::{
    ffi::CStr,
    fs::File,
    io,
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd},
};

#[cfg(target_os = "macos")]
#[link(name = "System")]
#[expect(unsafe_code, reason = "Darwin ACL inspection uses its C libc API")]
unsafe extern "C" {
    #[link_name = "acl_get_fd_np"]
    fn darwin_acl_get_fd(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
    #[link_name = "acl_get_entry"]
    fn darwin_acl_get_entry(
        acl: *mut c_void,
        entry_id: libc::c_int,
        entry: *mut *mut c_void,
    ) -> libc::c_int;
    #[link_name = "acl_free"]
    fn darwin_acl_free(acl: *mut c_void) -> libc::c_int;
}

#[cfg(target_os = "macos")]
const DARWIN_ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
#[cfg(target_os = "macos")]
const DARWIN_ACL_FIRST_ENTRY: libc::c_int = 0;

fn check_leaf(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a single file name",
        ));
    }
    Ok(())
}

fn syscall_result(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Create a directory relative to an already-open parent. The requested mode
/// remains subject to the process umask.
pub fn mkdir(parent: &File, name: &CStr, mode: u32) -> io::Result<()> {
    check_leaf(name)?;
    let mode = (mode & 0o7777) as libc::mode_t;
    #[expect(
        unsafe_code,
        reason = "libc requires a live directory descriptor and C string"
    )]
    // SAFETY: the descriptor and name remain live for the call; mode is a POSIX
    // permission mask and mkdirat does not retain either pointer.
    let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) };
    syscall_result(rc)
}

/// Restore owner access to a newly created directory inside a protected parent.
/// The caller must ensure other users cannot replace its entry while repairing
/// umask-stripped permissions. The syscall never follows a symlink.
#[cfg(target_os = "macos")]
pub fn set_directory_mode(parent: &File, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
    check_leaf(name)?;
    #[expect(
        unsafe_code,
        reason = "fchmodat requires a live descriptor and C string"
    )]
    // SAFETY: the single-component name and parent remain live throughout.
    // AT_SYMLINK_NOFOLLOW prevents a substituted link from changing its target.
    let rc = unsafe {
        libc::fchmodat(
            parent.as_raw_fd(),
            name.as_ptr(),
            mode & 0o777,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    syscall_result(rc)
}

/// Pin an existing child directory without following a symlink. Where listing
/// is denied, a search descriptor still permits operations on known children.
pub fn pin_private_dir(parent: &File, name: &CStr) -> io::Result<File> {
    check_leaf(name)?;
    open_directory_at(parent, name)
}

/// Pin the parent of an open directory when traversing an explicit ".." in a
/// caller-supplied path.
pub fn parent_directory(parent: &File) -> io::Result<File> {
    open_directory_at(parent, c"..")
}

/// Enumerate a pinned directory without converting its descriptor to a path.
#[cfg(target_os = "macos")]
pub fn directory_entries(directory: &File) -> io::Result<Vec<std::ffi::OsString>> {
    use std::{ffi::CStr, os::unix::ffi::OsStringExt};

    #[expect(
        unsafe_code,
        reason = "openat pins a fresh directory stream relative to the descriptor"
    )]
    // SAFETY: the live descriptor and static single-component path remain
    // valid during openat; this creates a new open file description with its
    // own directory offset, unlike dup/F_DUPFD.
    let duplicate = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(unsafe_code, reason = "fdopendir transfers the duplicated descriptor")]
    // SAFETY: duplicate is a newly owned descriptor; on success closedir owns it.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        #[expect(
            unsafe_code,
            reason = "fdopendir failed without taking descriptor ownership"
        )]
        // SAFETY: duplicate is still ours because fdopendir returned null.
        unsafe {
            libc::close(duplicate);
        }
        return Err(error);
    }

    let mut names = Vec::new();
    let result = loop {
        #[expect(unsafe_code, reason = "Darwin errno is thread-local")]
        // SAFETY: __error returns this thread's writable errno slot.
        unsafe {
            *libc::__error() = 0;
        }
        #[expect(unsafe_code, reason = "readdir reads a live DIR stream")]
        // SAFETY: stream stays live until closedir below.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            #[expect(unsafe_code, reason = "Darwin errno is thread-local")]
            // SAFETY: __error returns this thread's readable errno slot.
            let error = unsafe { *libc::__error() };
            break if error == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(error))
            };
        }
        #[expect(unsafe_code, reason = "readdir returned an initialized dirent")]
        // SAFETY: entry remains valid until the next readdir call and d_name is
        // NUL-terminated by the Darwin directory API.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    };
    #[expect(unsafe_code, reason = "closedir releases the DIR stream and owned fd")]
    // SAFETY: stream came from a successful fdopendir and is closed exactly once.
    let close_result = unsafe { libc::closedir(stream) };
    result?;
    if close_result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(names)
}

/// Open a regular leaf below a pinned root, refusing every symlink component.
#[cfg(target_os = "macos")]
pub fn open_regular_beneath(root: &File, relative: &std::path::Path) -> io::Result<File> {
    use std::path::Component;

    let mut components = relative.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned input path must contain only normal components",
            ));
        };
        let name = std::ffi::CString::new(name.as_encoded_bytes())?;
        if components.peek().is_some() {
            parent = pin_private_dir(&parent, &name)?;
        } else {
            return open_regular(&parent, &name);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "pinned input path is empty",
    ))
}

fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    #[cfg(target_os = "macos")]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let result = open_existing_at(parent, name, flags);
    #[cfg(target_os = "macos")]
    if result
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
    {
        return open_existing_at(parent, name, libc::O_SEARCH | libc::O_NOFOLLOW);
    }
    result
}

fn open_existing_at(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    #[expect(
        unsafe_code,
        reason = "libc openat requires a live descriptor and C string"
    )]
    // SAFETY: the validated name and parent remain live. Callers supply only
    // non-creating open flags, so no variadic mode argument is needed.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(unsafe_code, reason = "openat returned a new owned descriptor")]
    // SAFETY: fd was just opened and transfers into File exactly once.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_opened(file: File, before: &libc::stat) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if metadata.dev() as libc::dev_t != before.st_dev
        || metadata.ino() as libc::ino_t != before.st_ino
        || (metadata.mode() as libc::mode_t & libc::S_IFMT) != (before.st_mode & libc::S_IFMT)
    {
        return Err(io::Error::other("file changed while opening"));
    }
    Ok(file)
}

/// Hold a regular file or symlink itself for identity checks during replacement.
pub fn pin_entry(parent: &File, name: &CStr) -> io::Result<File> {
    let before = stat(parent, name)?;
    if !matches!(before.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file or link",
        ));
    }
    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_NOFOLLOW;
    #[cfg(target_os = "macos")]
    let flags = libc::O_EVTONLY | libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_NOCTTY;
    check_opened(open_existing_at(parent, name, flags)?, &before)
}

/// Open a regular input after inspecting its leaf without following a symlink.
/// A changed result is discarded before reading from the descriptor.
pub fn open_regular(parent: &File, name: &CStr) -> io::Result<File> {
    let before = stat(parent, name)?;
    if before.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    check_opened(open_existing_at(parent, name, flags)?, &before)
}

/// Atomically move an entry between open directories without overwriting an
/// existing name. This supports both directories and regular files.
pub fn rename_new(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    check_leaf(old)?;
    check_leaf(new)?;
    #[cfg(target_os = "linux")]
    {
        crate::rename_new(from, old, to, new)
    }
    #[cfg(target_os = "macos")]
    {
        #[expect(
            unsafe_code,
            reason = "Darwin renameatx_np requires live descriptors and names"
        )]
        // SAFETY: names and descriptors stay live during the call. RENAME_EXCL
        // performs the no-replace check atomically for files and directories.
        let rc = unsafe {
            libc::renameatx_np(
                from.as_raw_fd(),
                old.as_ptr(),
                to.as_raw_fd(),
                new.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        syscall_result(rc)
    }
}

/// Create and open a new regular file exclusively, relative to an open parent.
/// The requested mode remains subject to the process umask.
pub fn create_file(parent: &File, name: &CStr, mode: u32) -> io::Result<File> {
    check_leaf(name)?;
    let mode = (mode & 0o7777) as libc::c_int;
    #[expect(
        unsafe_code,
        reason = "libc variadic openat requires an explicit C call"
    )]
    // SAFETY: the descriptor and name remain live; O_EXCL prevents following or
    // replacing an existing entry, and the mode is passed as promoted c_int.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(
        unsafe_code,
        reason = "the successful openat descriptor is uniquely owned"
    )]
    // SAFETY: openat returned a new descriptor, and this transfers its unique
    // ownership to File exactly once.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Return metadata for a child without following a symlink.
pub fn stat(parent: &File, name: &CStr) -> io::Result<libc::stat> {
    stat_at(parent, name, libc::AT_SYMLINK_NOFOLLOW)
}

/// Inspect a leaf's target solely for identifying aliases; publication and
/// mutable operations continue to address the leaf itself.
pub fn stat_follow(parent: &File, name: &CStr) -> io::Result<libc::stat> {
    stat_at(parent, name, 0)
}

fn stat_at(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<libc::stat> {
    check_leaf(name)?;
    let mut metadata = MaybeUninit::<libc::stat>::uninit();
    #[expect(unsafe_code, reason = "fstatat writes the platform stat structure")]
    // SAFETY: metadata points to writable storage for libc::stat; name and the
    // directory descriptor remain valid for the call.
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            flags,
        )
    };
    syscall_result(rc)?;
    #[expect(unsafe_code, reason = "successful fstatat initialized the structure")]
    // SAFETY: successful fstatat writes the complete stat result.
    Ok(unsafe { metadata.assume_init() })
}

/// Remove a child entry relative to an open parent, without following links.
pub fn remove(parent: &File, name: &CStr, is_dir: bool) -> io::Result<()> {
    check_leaf(name)?;
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    #[expect(
        unsafe_code,
        reason = "unlinkat requires a live descriptor and C string"
    )]
    // SAFETY: the descriptor and name remain valid during unlinkat; the only
    // path component is the validated leaf and unlinkat does not follow it.
    let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) };
    syscall_result(rc)
}

/// Atomically replace a destination entry using pinned source and destination
/// directories. Both names must be single components.
pub fn rename_replace(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    check_leaf(old)?;
    check_leaf(new)?;
    #[expect(
        unsafe_code,
        reason = "renameat requires live descriptors and C strings"
    )]
    // SAFETY: both descriptors and both validated names stay live for renameat.
    // The POSIX call does not retain their pointers or follow either leaf.
    let rc =
        unsafe { libc::renameat(from.as_raw_fd(), old.as_ptr(), to.as_raw_fd(), new.as_ptr()) };
    syscall_result(rc)
}

/// Publish a file between open directories without replacing an existing
/// destination. Hard-link publication preserves the source entry.
pub fn publish_file_new(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    check_leaf(old)?;
    check_leaf(new)?;
    #[expect(unsafe_code, reason = "linkat requires live descriptors and C strings")]
    // SAFETY: both descriptors and validated names remain live; flags=0 links
    // the entry itself and atomically returns EEXIST rather than replacing.
    let rc = unsafe {
        libc::linkat(
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            0,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    #[cfg(target_os = "macos")]
    if error.raw_os_error() == Some(libc::ENOTSUP) {
        #[expect(
            unsafe_code,
            reason = "renameatx_np requires live descriptors and C strings"
        )]
        // SAFETY: both descriptors and names remain live; RENAME_EXCL ensures
        // the fallback cannot overwrite a competing destination.
        let rc = unsafe {
            libc::renameatx_np(
                from.as_raw_fd(),
                old.as_ptr(),
                to.as_raw_fd(),
                new.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        return syscall_result(rc);
    }
    Err(error)
}

/// Return the effective user ID for the current process.
pub fn effective_uid() -> u32 {
    #[expect(
        unsafe_code,
        reason = "geteuid has no pointer arguments or retained state"
    )]
    // SAFETY: geteuid takes no arguments, dereferences no pointers, and cannot fail.
    unsafe {
        libc::geteuid()
    }
}

/// Fail closed when an object has any extended Darwin ACL entries.
///
/// This deliberately rejects all returned extended ACLs, including deny-only
/// ACLs, instead of trying to reason about inherited NFSv4 principal semantics.
/// Apple libc reports `-1/EINVAL` when `ACL_FIRST_ENTRY` is requested from a
/// valid but empty ACL object.
#[cfg(target_os = "macos")]
pub fn check_private_acl(handle: &File) -> io::Result<()> {
    #[expect(
        unsafe_code,
        reason = "Darwin ACL retrieval uses an open file descriptor"
    )]
    // SAFETY: the handle remains open for the call, and the ACL type is the
    // Darwin ACL_TYPE_EXTENDED value from sys/acl.h.
    let acl = unsafe { darwin_acl_get_fd(handle.as_raw_fd(), DARWIN_ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            // On supported Darwin filesystems this indicates no extended ACL
            // for this already-open object. Other retrieval failures fail closed.
            return Ok(());
        }
        if error.raw_os_error().is_none_or(|code| code == 0) {
            return Err(io::Error::other(
                "Darwin ACL retrieval returned null without an error code",
            ));
        }
        return Err(error);
    }

    let mut entry = std::ptr::null_mut();
    #[expect(unsafe_code, reason = "acl_get_entry inspects the returned ACL object")]
    // SAFETY: acl is the valid object returned above, and entry points to
    // writable storage for the opaque acl_entry_t value.
    let entry_result = unsafe { darwin_acl_get_entry(acl, DARWIN_ACL_FIRST_ENTRY, &mut entry) };
    let has_entries = if entry_result == 0 {
        Ok(true)
    } else if entry_result == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINVAL) {
            // Verified in Apple's Libc posix1e/acl_entry.c: FIRST_ENTRY maps
            // to index zero, then an empty ACL fails its bounds check.
            Ok(false)
        } else {
            Err(error)
        }
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Darwin acl_get_entry result",
        ))
    };

    #[expect(
        unsafe_code,
        reason = "acl_free releases the allocation returned by acl_get_fd_np"
    )]
    // SAFETY: acl is the non-null allocation returned by acl_get_fd_np and is
    // passed to acl_free exactly once without dereferencing it.
    let released = unsafe { darwin_acl_free(acl) };
    if released != 0 {
        return Err(io::Error::last_os_error());
    }
    if has_entries? {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging object has an extended ACL",
        ))
    } else {
        Ok(())
    }
}

/// Create an exclusive APFS clone at `name` from an already-open source file.
/// The clone inherits ACLs from `parent`; callers must check the source ACL
/// before reading private material, check the parent ACL before cloning, and
/// check the new file's ACL before writing sensitive bytes. This function never
/// changes an existing entry or ACL. Ownership is assigned as for a new file
/// rather than copied from the source.
#[cfg(target_os = "macos")]
pub fn clone_new(source: &File, parent: &File, name: &CStr) -> io::Result<()> {
    check_leaf(name)?;
    const CLONE_NOFOLLOW: u32 = 0x0001;
    const CLONE_NOOWNERCOPY: u32 = 0x0002;
    #[expect(
        unsafe_code,
        reason = "fclonefileat requires live descriptors and a C string"
    )]
    // SAFETY: both descriptors and the validated leaf remain live; the flags
    // prevent source symlink following and copying source ownership. Darwin
    // requires the destination not to exist and reports collisions as EEXIST.
    let rc = unsafe {
        libc::fclonefileat(
            source.as_raw_fd(),
            parent.as_raw_fd(),
            name.as_ptr(),
            CLONE_NOFOLLOW | CLONE_NOOWNERCOPY,
        )
    };
    syscall_result(rc)
}

#[cfg(test)]
mod tests {
    use super::check_leaf;
    #[cfg(target_os = "macos")]
    use super::check_private_acl;

    #[test]
    fn leaf_names_reject_empty_dot_and_separators() {
        for invalid in [c"", c".", c"..", c"a/b"] {
            assert_eq!(
                check_leaf(invalid).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        check_leaf(c"archive.zupt").unwrap();
    }

    #[cfg(target_os = "macos")]
    struct Scratch(std::path::PathBuf);

    #[cfg(target_os = "macos")]
    impl Scratch {
        fn new() -> std::io::Result<Self> {
            use std::{
                fs,
                os::unix::fs::DirBuilderExt,
                sync::atomic::{AtomicUsize, Ordering},
            };
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            for _ in 0..128 {
                let path = std::env::temp_dir().join(format!(
                    "zupt-posix-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => {
                        return Ok(Self(path));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not allocate an ACL test directory",
            ))
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pinned_directory_enumeration_and_child_open_survive_path_replacement() -> std::io::Result<()>
    {
        use std::{fs, io::Read, os::unix::fs::DirBuilderExt, path::Path};

        let scratch = Scratch::new()?;
        let original = scratch.0.join("original");
        fs::DirBuilder::new().mode(0o700).create(&original)?;
        fs::create_dir(original.join("nested"))?;
        fs::write(original.join("nested/payload"), b"pinned data")?;
        let root = fs::File::open(&original)?;
        let entries = super::directory_entries(&root)?;
        assert_eq!(entries, vec![std::ffi::OsString::from("nested")]);
        assert_eq!(super::directory_entries(&root)?, entries);

        fs::rename(&original, scratch.0.join("moved"))?;
        fs::DirBuilder::new().mode(0o700).create(&original)?;
        fs::create_dir(original.join("nested"))?;
        fs::write(original.join("nested/payload"), b"replacement")?;

        let mut pinned = super::open_regular_beneath(&root, Path::new("nested/payload"))?;
        let mut bytes = Vec::new();
        pinned.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"pinned data");
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn acl_check_accepts_a_file_without_an_extended_acl() -> std::io::Result<()> {
        let scratch = Scratch::new()?;
        let path = scratch.0.join("plain");
        std::fs::write(&path, b"private fixture")?;
        check_private_acl(&std::fs::File::open(path)?)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn acl_check_rejects_a_synthetic_extended_allow_entry() -> std::io::Result<()> {
        use std::process::Command;

        let scratch = Scratch::new()?;
        let path = scratch.0.join("acl-file");
        std::fs::write(&path, b"fixture")?;
        let status = Command::new("chmod")
            .arg("+a")
            .arg("everyone allow read")
            .arg(&path)
            .status()?;
        assert!(status.success(), "chmod could not add the test ACL");
        let error = check_private_acl(&std::fs::File::open(path)?)
            .expect_err("extended ALLOW ACL must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn clone_publication_uses_the_open_source_and_does_not_replace() -> std::io::Result<()> {
        let scratch = Scratch::new()?;
        let source_path = scratch.0.join("source");
        let moved_path = scratch.0.join("moved-source");
        std::fs::write(&source_path, b"pinned clone content")?;
        let source = std::fs::File::open(&source_path)?;
        std::fs::rename(&source_path, &moved_path)?;
        let parent = std::fs::File::open(&scratch.0)?;

        super::clone_new(&source, &parent, c"clone")?;
        assert_eq!(
            std::fs::read(scratch.0.join("clone"))?,
            b"pinned clone content"
        );
        check_private_acl(&std::fs::File::open(scratch.0.join("clone"))?)?;
        let collision = super::clone_new(&source, &parent, c"clone")
            .expect_err("clone publication must preserve an existing destination");
        assert_eq!(collision.kind(), std::io::ErrorKind::AlreadyExists);
        Ok(())
    }
}
