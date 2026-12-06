// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::writer::{Compression, Layout};
use std::{fs, path::PathBuf};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn restore_rechecks_an_existing_image_after_the_final_callback() -> io::Result<()> {
    let mut nonce = [0; 16];
    zupt_linux_io::fill_random(&mut nonce)?;
    let root = std::env::temp_dir().join(format!(
        "zupt-native-disk-{:032x}",
        u128::from_ne_bytes(nonce)
    ));
    fs::create_dir(&root)?;
    let fixture = Fixture(root);
    let source = fixture.0.join("source");
    let archive = fixture.0.join("archive");
    let target = fixture.0.join("target");
    fs::write(&source, b"archive image bytes")?;
    fs::write(&target, b"prior image")?;
    let options = WriteOptions {
        block_size: 16,
        compression: Compression::Store,
        layout: Layout::Flat,
        index_level: 7,
        comment: Default::default(),
    };
    backup(
        &source,
        &archive,
        options,
        DiskEncryption::Plain,
        None,
        OutputPolicy::CreateNew,
        |_| Ok(()),
    )?;
    let identity = file_identity(&open_regular(&target)?)?;
    let result = restore(
        &archive,
        &target,
        false,
        None,
        OutputPolicy::ReplaceRegular,
        |_| Ok(None),
        |_| fs::write(&target, b"updated by caller during restore"),
    );
    assert!(result.is_err());
    assert_eq!(file_identity(&open_regular(&target)?)?, identity);
    assert_eq!(fs::read(&target)?, b"updated by caller during restore");
    assert_eq!(fs::read_dir(&fixture.0)?.count(), 3);
    Ok(())
}

#[test]
fn unsupported_device_namespace_is_rejected_before_creating_archive_output() -> io::Result<()> {
    use std::path::Path;

    let mut nonce = [0; 16];
    zupt_linux_io::fill_random(&mut nonce)?;
    let root = std::env::temp_dir().join(format!(
        "zupt-native-device-path-{:032x}",
        u128::from_ne_bytes(nonce)
    ));
    fs::create_dir(&root)?;
    let fixture = Fixture(root);
    let output = fixture.0.join("archive");
    let result = backup(
        Path::new(r"\\.\CdRom0"),
        &output,
        WriteOptions {
            block_size: 4096,
            compression: Compression::Store,
            layout: Layout::Flat,
            index_level: 7,
            comment: Default::default(),
        },
        DiskEncryption::Plain,
        None,
        OutputPolicy::CreateNew,
        |_| Ok(()),
    );
    assert!(result.is_err());
    assert!(!output.exists());
    Ok(())
}
