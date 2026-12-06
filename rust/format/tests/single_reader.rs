// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{
    io::{self, Cursor},
    path::Path,
};
use zupt_format::{
    index::read_index,
    inspect_metadata,
    password::authenticate_recipient,
    pq::{Mode, RecipientKey},
    store::{restore_archive, restore_with_password},
    writer::{self, Compression, DiskEncryption, Layout, StoreInput, WriteOptions},
};

const NAME: &str = "member.bin";
const BYTES: &[u8] = include_bytes!("fixtures/ctx-literals.bin");

fn options(layout: Layout, compression: Compression) -> WriteOptions {
    WriteOptions {
        block_size: 128,
        compression,
        layout,
        index_level: 3,
        comment: Default::default(),
    }
}

#[test]
fn matches_file_data_frames_and_restores_every_layout_and_codec() -> io::Result<()> {
    let input = StoreInput {
        name: NAME.into(),
        path: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ctx-literals.bin"),
    };
    for layout in [Layout::Flat, Layout::Solid, Layout::Dedup] {
        for codec in [
            Compression::Store,
            Compression::Lz { level: 3 },
            Compression::Lzh { level: 3 },
            Compression::Lzhp { level: 3 },
            Compression::VaptVuptLevel { level: 3 },
        ] {
            let mut file_archive = Cursor::new(Vec::new());
            writer::write_with_threads(
                &mut file_archive,
                std::slice::from_ref(&input),
                None,
                options(layout, codec),
                2,
            )?;
            let mut reader_archive = Cursor::new(Vec::new());
            writer::write_single_reader(
                &mut reader_archive,
                NAME,
                BYTES.len() as u64,
                &mut &BYTES[..],
                options(layout, codec),
                2,
                DiskEncryption::Plain,
            )?;
            let (file_meta, _) = inspect_metadata(&mut file_archive)?;
            let (reader_meta, _) = inspect_metadata(&mut reader_archive)?;
            assert_eq!(file_meta.flags, reader_meta.flags);
            assert_eq!(file_meta.index_offset, reader_meta.index_offset);
            let end = file_meta.index_offset as usize;
            assert_eq!(
                &file_archive.get_ref()[64..end],
                &reader_archive.get_ref()[64..end]
            );
            let index = read_index(&mut reader_archive)?;
            assert_eq!(index.len(), 1);
            assert_eq!(index[0].path, NAME);
            assert_eq!(index[0].original_size, BYTES.len() as u64);
            let mut restored = vec![0; BYTES.len()];
            let mut sink = Some(restored.as_mut_slice());
            assert_eq!(
                restore_archive(&mut reader_archive, |_| Ok(sink.take().unwrap()))?,
                1
            );
            assert_eq!(restored, BYTES);
        }
    }
    Ok(())
}

#[test]
fn verifies_reader_size_before_finishing_the_archive() {
    for (input, stated, expected) in [
        (&b"abc"[..], 4, io::ErrorKind::UnexpectedEof),
        (&b"abc"[..], 2, io::ErrorKind::InvalidData),
        (&b"x"[..], 0, io::ErrorKind::InvalidData),
    ] {
        let mut out = Cursor::new(Vec::new());
        let error = writer::write_single_reader(
            &mut out,
            NAME,
            stated,
            &mut &input[..],
            options(Layout::Flat, Compression::Store),
            1,
            DiskEncryption::Plain,
        )
        .unwrap_err();
        assert_eq!(error.kind(), expected);
        assert!(inspect_metadata(&mut out).is_err());
    }
}

#[test]
fn recipient_reader_archive_authenticates_and_restores() -> io::Result<()> {
    let private = RecipientKey::generate(Mode::Hybrid)?;
    let public = RecipientKey::read(private.public_bytes()?.as_slice(), Mode::Hybrid, false)?;
    let mut archive = Cursor::new(Vec::new());
    writer::write_single_reader(
        &mut archive,
        NAME,
        BYTES.len() as u64,
        &mut &BYTES[..],
        options(Layout::Dedup, Compression::Store),
        2,
        DiskEncryption::Recipient(&public),
    )?;
    let key = authenticate_recipient(&mut archive, &private)?;
    let mut restored = vec![0; BYTES.len()];
    let mut sink = Some(restored.as_mut_slice());
    assert_eq!(
        restore_with_password(&mut archive, |_| Ok(sink.take().unwrap()), &key)?.files,
        1
    );
    assert_eq!(restored, BYTES);
    Ok(())
}
