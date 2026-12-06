// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::writer::{write_store, StoreInput};
use std::{fs, io::Cursor};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> io::Result<Self> {
        let mut nonce = [0; 16];
        zupt_linux_io::fill_random(&mut nonce)?;
        let path = std::env::temp_dir().join(format!(
            "zupt-native-extract-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn options() -> ExtractOptions<'static> {
    ExtractOptions {
        threads: 1,
        allow_legacy: false,
        key: None,
        max_decompressed: 0,
    }
}

#[test]
fn private_tree_handles_shared_directories_conflicts_and_cancellation() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let source = fixture.0.join("source");
    fs::write(&source, b"verified archive data")?;
    let inputs = ["Dir/one", "dir/two", "last"].map(|name| StoreInput {
        name: name.to_owned(),
        path: source.clone(),
    });
    let mut archive = Cursor::new(Vec::new());
    write_store(&mut archive, &inputs, 16)?;
    let existing = fixture.0.join("existing");
    fs::create_dir(&existing)?;
    fs::write(existing.join("last"), b"existing")?;
    archive.rewind()?;
    assert!(extract_to_selected_dir(&mut archive, &existing, options(), |_| Ok(())).is_err());
    assert_eq!(fs::read(existing.join("last"))?, b"existing");
    assert_eq!(fs::read_dir(&existing)?.count(), 1);

    let destination = fixture.0.join("new").join("nested");
    archive.rewind()?;
    let cancelled = extract_to_selected_dir_with_callbacks(
        &mut archive,
        &destination,
        options(),
        |_| Ok(()),
        |_, total| {
            if total != 0 {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        },
    )
    .err()
    .expect("final callback must cancel extraction");
    assert_eq!(cancelled.kind(), io::ErrorKind::Interrupted);
    assert!(!fixture.0.join("new").exists());
    archive.rewind()?;
    extract_to_selected_dir(&mut archive, &destination, options(), |_| Ok(()))?;
    assert_eq!(
        fs::read(destination.join("Dir/one"))?,
        b"verified archive data"
    );
    assert_eq!(
        fs::read(destination.join("dir/two"))?,
        b"verified archive data"
    );
    assert_eq!(
        fs::read(destination.join("last"))?,
        b"verified archive data"
    );
    assert_eq!(fs::read_dir(&fixture.0)?.count(), 3);
    Ok(())
}
