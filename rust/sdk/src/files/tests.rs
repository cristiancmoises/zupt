// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::{
    ffi::CString,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

#[cfg(unix)]
mod selected;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = fs::canonicalize(std::env::temp_dir())?;
        loop {
            let path = temp.join(format!(
                "zupt-sdk-files-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn path(&self, name: &str) -> CString {
        CString::new(self.0.join(name).as_os_str().as_encoded_bytes()).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exported_regular_disk_operations_roundtrip_and_preserve_target_on_failure() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let data = b"regular-image fixture for the public SDK";
    fs::write(scratch.0.join("image"), data)?;
    fs::write(scratch.0.join("restore"), b"prior")?;
    let source = scratch.path("image");
    let target = scratch.path("restore");
    let archive = scratch.path("archive");
    assert_eq!(
        unsafe {
            zuptsdk_disk_backup(
                ptr::null_mut(),
                ptr::null(),
                source.as_ptr(),
                archive.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
            )
        },
        0
    );
    let restore = || unsafe {
        zuptsdk_disk_restore(
            ptr::null_mut(),
            archive.as_ptr(),
            target.as_ptr(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_eq!(restore(), 0);
    assert_eq!(fs::read(scratch.0.join("restore"))?, data);
    fs::write(scratch.0.join("archive"), b"truncated archive")?;
    assert_ne!(restore(), 0);
    assert_eq!(fs::read(scratch.0.join("restore"))?, data);
    Ok(())
}

#[test]
fn exported_directory_extraction_stages_nested_members_and_rejects_an_existing_leaf(
) -> io::Result<()> {
    let scratch = Scratch::new()?;
    let data = b"SDK nested directory fixture";
    let mut buffer = ptr::null_mut();
    let mut size = 0;
    assert_eq!(
        unsafe {
            crate::archive::zuptsdk_compress_buffer(
                ptr::null_mut(),
                ptr::null(),
                c"nested/member".as_ptr(),
                data.as_ptr(),
                data.len(),
                ptr::null_mut(),
                ptr::null(),
                &mut buffer,
                &mut size,
            )
        },
        0
    );
    struct Owned(*mut u8);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe {
                crate::memory::zuptsdk_free(self.0.cast());
            }
        }
    }
    let buffer = Owned(buffer);
    let output = scratch.path("output");
    let extract = || unsafe {
        zuptsdk_extract_to_dir(
            ptr::null_mut(),
            buffer.0,
            size,
            output.as_ptr(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_eq!(extract(), 0);
    let member = scratch.0.join("output/nested/member");
    assert_eq!(fs::read(&member)?, data);
    fs::write(&member, b"existing member")?;
    assert_ne!(extract(), 0);
    assert_eq!(fs::read(&member)?, b"existing member");
    Ok(())
}

#[test]
fn key_files_roundtrip_unicode_paths_and_protect_recipient_aliases() -> io::Result<()> {
    use crate::keys::{
        zuptsdk_keypair_destroy, zuptsdk_keypair_generate, zuptsdk_keypair_save_private,
        zuptsdk_keypair_save_public, zuptsdk_privkey_load, zuptsdk_pubkey_load,
    };
    struct OwnedKey(*mut Key);
    impl Drop for OwnedKey {
        fn drop(&mut self) {
            unsafe { zuptsdk_keypair_destroy(self.0) };
        }
    }
    let directory = Scratch::new()?;
    let private_path = directory.path("ação-私.key");
    let public_path = directory.path("ação-公.pub");
    let image = directory.path("image.raw");
    let archive = directory.path("archive");
    fs::write(directory.0.join("image.raw"), b"normal image")?;
    let peer = directory.0.join("prior public peer");
    fs::write(&peer, b"prior public key")?;
    fs::hard_link(&peer, directory.0.join("ação-公.pub"))?;
    unsafe {
        let mut generated = OwnedKey(ptr::null_mut());
        assert_eq!(
            zuptsdk_keypair_generate(ptr::null_mut(), &mut generated.0),
            0
        );
        assert_eq!(
            zuptsdk_keypair_save_private(generated.0, private_path.as_ptr()),
            0
        );
        assert_eq!(
            zuptsdk_keypair_save_public(generated.0, public_path.as_ptr()),
            0
        );
        assert_eq!(fs::read(&peer)?, b"prior public key");
        assert_ne!(
            fs::read(directory.0.join("ação-公.pub"))?,
            b"prior public key"
        );
        let mut private = OwnedKey(ptr::null_mut());
        let mut public = OwnedKey(ptr::null_mut());
        assert_eq!(
            zuptsdk_privkey_load(private_path.as_ptr(), &mut private.0),
            0
        );
        assert_eq!(zuptsdk_pubkey_load(public_path.as_ptr(), &mut public.0), 0);
        let other_public = directory.path("copy.pub");
        assert_eq!(
            zuptsdk_keypair_save_public(private.0, other_public.as_ptr()),
            0
        );
        let expected = fs::read(directory.0.join("copy.pub"))?;
        assert!(expected == fs::read(directory.0.join("ação-公.pub"))?);

        let backup = |source: &CString, output: &CString| {
            zuptsdk_disk_backup(
                ptr::null_mut(),
                ptr::null(),
                source.as_ptr(),
                output.as_ptr(),
                ptr::null_mut(),
                public.0,
            )
        };
        assert_ne!(backup(&public_path, &archive), 0);
        assert!(!directory.0.join("archive").exists());
        assert_ne!(backup(&image, &public_path), 0);
        assert!(expected == fs::read(directory.0.join("ação-公.pub"))?);
    }
    Ok(())
}
