// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{check_file_index, visit_authenticated, Entry, FlatExtents};
use crate::{invalid, password::PasswordKeyring, solid};
use std::io::{self, Read, Seek, Write};
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 50_000;
const MAX_MEMBER: u64 = 512 << 20;

enum Layout {
    Flat(FlatExtents),
    Solid,
}

/// Serve the private GUI pipe protocol using the strict keyring obtained for
/// this open archive. No writer sees member bytes until verification succeeds.
pub fn serve_vault(
    archive: &mut (impl Read + Seek),
    key: &PasswordKeyring,
    mut requests: impl Read,
    mut responses: impl Write,
) -> io::Result<()> {
    let meta = key.metadata();
    if meta.flags & 64 != 0 {
        return Err(invalid("disk archives cannot be opened in the vault"));
    }
    let (entries, _) = key.read_index_bounded(archive, MAX_ENTRIES)?;
    let entries = Zeroizing::new(entries);
    let layout = Layout::from_index(meta, &entries)?;

    responses.write_all(b"ZUPTVLT1")?;
    responses.write_all(&(entries.len() as u32).to_le_bytes())?;
    for entry in entries.iter() {
        // The index parser already validated UTF-8 and the format's 4095-byte limit.
        responses.write_all(&(entry.path.len() as u32).to_le_bytes())?;
        responses.write_all(entry.path.as_bytes())?;
        responses.write_all(&entry.original_size.to_le_bytes())?;
    }
    responses.flush()?;

    while let Some(number) = next_index(&mut requests)? {
        let bytes = layout.read_member(archive, key, &entries, number)?;
        responses.write_all(&(bytes.len() as u64).to_le_bytes())?;
        responses.write_all(&bytes)?;
        responses.flush()?;
    }
    Ok(())
}

impl Layout {
    fn from_index(meta: &crate::UnverifiedMetadata, entries: &[Entry]) -> io::Result<Self> {
        check_file_index(meta, entries, true, true)?;
        Ok(if meta.flags & 2 != 0 {
            if meta.flags & 128 != 0 {
                return Err(invalid("unsupported solid dedup archive"));
            }
            solid::checked_size(entries)?;
            Layout::Solid
        } else {
            Layout::Flat(FlatExtents::new(meta, entries)?)
        })
    }

    fn read_member(
        &self,
        archive: &mut (impl Read + Seek),
        key: &PasswordKeyring,
        entries: &[Entry],
        number: usize,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let entry = entries
            .get(number)
            .ok_or_else(|| invalid("invalid vault index"))?;
        if entry.original_size > MAX_MEMBER {
            return Err(invalid("vault member exceeds 512 MiB"));
        }
        let size = entry.original_size as usize;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(size)?;
        bytes.resize(size, 0);
        let mut remaining = bytes.as_mut_slice();
        match self {
            Layout::Flat(extents) => visit_authenticated(
                archive,
                entry,
                extents.end_for(entry)?,
                key,
                ((number + 1) as u64) << 32,
                |chunk| remaining.write_all(chunk),
            )?,
            Layout::Solid => {
                // Shared solid blocks can cross member boundaries. Drain the
                // authenticated stream, checking all hashes and its final extent.
                let mut selected = Some(&mut remaining);
                solid::stream_with_key(
                    archive,
                    key.metadata(),
                    entries,
                    |current| -> io::Result<Box<dyn Write + '_>> {
                        if std::ptr::eq(current, entry) {
                            Ok(Box::new(
                                selected
                                    .take()
                                    .ok_or_else(|| invalid("repeated solid member"))?,
                            ))
                        } else {
                            Ok(Box::new(io::sink()))
                        }
                    },
                    |_, result| result,
                    Some(key),
                )?;
            }
        }
        if !remaining.is_empty() {
            return Err(invalid("vault member size differs from catalog"));
        }
        Ok(bytes)
    }
}

fn next_index(requests: &mut impl Read) -> io::Result<Option<usize>> {
    let mut index = [0; 4];
    match requests.read_exact(&mut index[..1]) {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    requests.read_exact(&mut index[1..])?;
    Ok(Some(u32::from_le_bytes(index) as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        password::authenticate_recipient,
        pq::{Mode, RecipientKey},
        writer::{
            write_single_reader, Compression, DiskEncryption, Layout as ArchiveLayout, WriteOptions,
        },
    };
    use std::io::Cursor;

    #[derive(Default)]
    struct Flushes {
        written: usize,
        ends: Vec<usize>,
    }

    impl Write for Flushes {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.written += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.ends.push(self.written);
            Ok(())
        }
    }

    #[test]
    fn flush_boundaries_size_ceiling_and_final_member_hash() -> io::Result<()> {
        let private = RecipientKey::generate(Mode::Hybrid1024)?;
        let public =
            RecipientKey::read(private.public_bytes()?.as_slice(), Mode::Hybrid1024, false)?;
        let payload = b"several data blocks";
        for layout in [
            ArchiveLayout::Flat,
            ArchiveLayout::Solid,
            ArchiveLayout::Dedup,
        ] {
            let mut archive = Cursor::new(Vec::new());
            write_single_reader(
                &mut archive,
                "a",
                payload.len() as u64,
                &mut payload.as_slice(),
                WriteOptions {
                    block_size: 5,
                    compression: Compression::Store,
                    layout,
                    index_level: 7,
                    comment: Default::default(),
                },
                1,
                DiskEncryption::Recipient(&public),
            )?;
            let key = authenticate_recipient(&mut archive, &private)?;
            let mut out = Flushes::default();
            serve_vault(&mut archive, &key, &[0u8; 8][..], &mut out)?;
            let catalog_end = 8 + 4 + 4 + 1 + 8;
            let response_len = 8 + payload.len();
            assert_eq!(
                out.ends,
                [
                    catalog_end,
                    catalog_end + response_len,
                    catalog_end + 2 * response_len
                ]
            );
            let mut entries = key.read_index(&mut archive)?;
            let layout = Layout::from_index(key.metadata(), &entries)?;
            // Every frame is authentic and decodable. A wrong final member
            // hash must still prevent the staged plaintext from being returned.
            entries[0].content_hash ^= 1;
            assert!(layout.read_member(&mut archive, &key, &entries, 0).is_err());
            entries[0].original_size = MAX_MEMBER;
            assert!(Layout::from_index(key.metadata(), &entries).is_ok());
            entries[0].original_size += 1;
            // Large members still appear in the gallery. Reject only the
            // request to buffer one, before allocating or decoding it.
            assert!(Layout::from_index(key.metadata(), &entries).is_ok());
            let error = layout
                .read_member(&mut archive, &key, &entries, 0)
                .unwrap_err();
            assert!(error.to_string().contains("512 MiB"));
        }
        Ok(())
    }

    #[test]
    fn index_entry_ceiling_is_inclusive() {
        let mut data = Vec::new();
        let mut count = [0; 10];
        let count_len = zupt_varint::encode_varint(MAX_ENTRIES as u64, &mut count).unwrap();
        data.extend_from_slice(&count[..count_len]);
        for i in 0..MAX_ENTRIES {
            let name = i.to_string();
            data.push(name.len() as u8);
            data.extend(name.bytes());
            data.extend([0u8; 45]); // five u64s, one count varint and u32 attributes
        }
        assert_eq!(
            crate::index::parse_bounded(&data, false, MAX_ENTRIES)
                .unwrap()
                .len(),
            MAX_ENTRIES
        );
        let len = zupt_varint::encode_varint(MAX_ENTRIES as u64 + 1, &mut count).unwrap();
        assert_eq!(len, count_len);
        data[..len].copy_from_slice(&count[..len]);
        data.extend_from_slice(b"\x01z");
        data.extend([0u8; 45]);
        assert!(crate::index::parse_bounded(&data, false, MAX_ENTRIES).is_err());
    }
}
