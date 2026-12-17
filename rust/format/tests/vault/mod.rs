// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{command, Fixture};
use std::{
    fs::{self, File},
    io::{self, Cursor, Write},
    path::Path,
    process::{Output, Stdio},
};
use zupt_format::{
    password::{authenticate_recipient, PasswordKdf},
    pq::{Mode, RecipientKey},
    writer::{self, Compression, DiskEncryption, Layout, StoreInput, WriteOptions},
};

fn options(layout: Layout) -> WriteOptions {
    WriteOptions {
        block_size: 8,
        compression: Compression::Store,
        layout,
        index_level: 7,
        comment: Default::default(),
    }
}

fn call(root: &Path, args: &[&str], input: &[u8]) -> io::Result<Output> {
    let mut child = command(root, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input)?;
    child.wait_with_output()
}

fn catalog(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = b"ZUPTVLT1".to_vec();
    bytes.extend((members.len() as u32).to_le_bytes());
    for &(name, payload) in members {
        bytes.extend((name.len() as u32).to_le_bytes());
        bytes.extend(name.as_bytes());
        bytes.extend((payload.len() as u64).to_le_bytes());
    }
    bytes
}

fn response(expected: &mut Vec<u8>, data: &[u8]) {
    expected.extend((data.len() as u64).to_le_bytes());
    expected.extend(data);
}

fn keys(root: &Path, mode: Mode) -> io::Result<(RecipientKey, RecipientKey)> {
    let private = RecipientKey::generate(mode)?;
    private.write_private(File::create(root.join("key"))?)?;
    let public = RecipientKey::read(private.public_bytes()?.as_slice(), mode, false)?;
    Ok((private, public))
}

const MEMBERS: &[(&str, &[u8])] = &[
    ("pasta/ação", b"abcdefghabcdefgh"),
    ("empty", b""),
    ("other", b"abcdefgh\0\xff"),
];

fn inputs(root: &Path) -> io::Result<Vec<StoreInput>> {
    MEMBERS
        .iter()
        .enumerate()
        .map(|(i, &(name, data))| {
            let path = root.join(i.to_string());
            fs::write(&path, data)?;
            Ok(StoreInput {
                path,
                name: name.into(),
            })
        })
        .collect()
}

#[test]
fn password_and_pipelined_indices_have_exact_binary_framing() -> io::Result<()> {
    let dir = Fixture::new()?;
    let root = &dir.0;
    writer::write_with_password(
        &mut File::create(root.join("archive"))?,
        &inputs(root)?,
        None,
        options(Layout::Flat),
        b"vault fixture",
        PasswordKdf::Pbkdf2,
    )?;
    let args = ["vault", "--pass-fd", "0", "archive"];
    let mut request = b"vault fixture\r\n".to_vec();
    let mut expected = catalog(MEMBERS);
    for index in [2u32, 1, 0, 2] {
        request.extend(index.to_le_bytes());
        response(&mut expected, MEMBERS[index as usize].1);
    }
    let out = call(root, &args, &request)?;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, expected);
    for rejected in [b"wrong\n".as_slice(), b"vault fixture", b"bad\0line\n"] {
        let out = call(root, &args, rejected)?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn pq_modes_serve_flat_solid_and_authenticated_dedup() -> io::Result<()> {
    let dir = Fixture::new()?;
    let root = &dir.0;
    let inputs = inputs(root)?;
    let metadata = inputs
        .iter()
        .map(|input| fs::metadata(&input.path))
        .collect::<io::Result<Vec<_>>>()?;
    for (flag, mode, layout) in [
        ("--pq", Mode::Hybrid1024, Layout::Flat),
        ("--pq-only", Mode::PqOnly1024, Layout::Solid),
        ("--pq-sdk", Mode::Sdk, Layout::Dedup),
        ("--pq-box", Mode::PqBox, Layout::Flat),
    ] {
        let (_, public) = keys(root, mode)?;
        writer::write_with_recipient(
            &mut File::create(root.join("archive"))?,
            &inputs,
            Some(&metadata),
            options(layout),
            &public,
        )?;
        let mut requests = Vec::new();
        let mut expected = catalog(MEMBERS);
        for number in [2u32, 0, 1, 0] {
            requests.extend(number.to_le_bytes());
            response(&mut expected, MEMBERS[number as usize].1);
        }
        let out = call(root, &["vault", flag, "key", "archive"], &requests)?;
        assert!(out.status.success(), "{flag} {out:?}");
        assert_eq!(out.stdout, expected, "{flag}");
    }
    Ok(())
}

#[test]
fn flat_reads_skip_unrelated_corruption_and_withhold_corrupt_responses() -> io::Result<()> {
    let dir = Fixture::new()?;
    let root = &dir.0;
    let (private, public) = keys(root, Mode::Hybrid1024)?;
    let mut archive = Cursor::new(Vec::new());
    writer::write_with_recipient(
        &mut archive,
        &inputs(root)?,
        None,
        options(Layout::Flat),
        &public,
    )?;
    let key = authenticate_recipient(&mut archive, &private)?;
    let entries = key.read_index(&mut archive)?;
    let mut wire = archive.into_inner();
    // Last authentication tag of the first multi-block member.
    wire[entries[2].first_block as usize - 1] ^= 1;
    fs::write(root.join("archive"), &wire)?;
    let args = ["vault", "--pq", "key", "archive"];
    let mut expected = catalog(MEMBERS);
    response(&mut expected, MEMBERS[2].1);
    for suffix in [
        &0u32.to_le_bytes()[..],
        &99u32.to_le_bytes(),
        &[0],
        &[0, 0],
        &[0, 0, 0],
    ] {
        let request = [&2u32.to_le_bytes()[..], suffix].concat();
        let out = call(root, &args, &request)?;
        assert!(!out.status.success());
        assert_eq!(out.stdout, expected);
    }
    // Neither a missing trailer nor a bad INDEX tag permits a catalog.
    let index_end = wire.len() - 64;
    fs::write(root.join("archive"), &wire[..wire.len() - 32])?;
    let out = call(root, &args, &[])?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    wire[index_end - 1] ^= 1;
    fs::write(root.join("archive"), &wire)?;
    let out = call(root, &args, &[])?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn plaintext_disk_wrong_credentials_and_invalid_arguments_emit_no_catalog() -> io::Result<()> {
    let dir = Fixture::new()?;
    let root = &dir.0;
    let (_, public) = keys(root, Mode::Hybrid1024)?;
    let members = inputs(root)?;
    writer::write_with_options(
        &mut File::create(root.join("plain"))?,
        &members,
        None,
        options(Layout::Flat),
    )?;
    writer::write_disk_image(
        &mut File::create(root.join("disk"))?,
        &mut File::open(&members[0].path)?,
        "volume",
        options(Layout::Flat),
        DiskEncryption::Recipient(&public),
    )?;
    writer::write_with_recipient(
        &mut File::create(root.join("archive"))?,
        &members,
        None,
        options(Layout::Flat),
        &public,
    )?;
    for (args, input) in [
        (
            vec!["vault", "--pass-fd", "0", "plain"],
            b"fixture\n".as_slice(),
        ),
        (vec!["vault", "--pq", "key", "disk"], &[]),
        (vec!["vault", "--pass-fd", "1", "archive"], &[]),
        (vec!["vault", "--pq", "key", "archive", "extra"], &[]),
        (vec!["vault", "--pass-file", "key", "archive"], &[]),
        (vec!["vault", "archive"], &[]),
    ] {
        let out = call(root, &args, input)?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    keys(root, Mode::Hybrid1024)?;
    let out = call(root, &["vault", "--pq", "key", "archive"], &[])?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    Ok(())
}
