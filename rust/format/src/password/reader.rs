// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{BlockHeader, EncryptedBlocks};
use crate::{
    index::{self, EncodedBlock, Entry, Frame},
    invalid,
    verify::{FlatExtents, TestSummary},
};
use std::io::{self, Read, Seek, SeekFrom};
const LIMIT: usize = 256 << 20;

impl super::PasswordKeyring {
    /// Read the authenticated INDEX and COMMENT after metadata authentication.
    pub fn read_index(&self, input: &mut (impl Read + Seek)) -> io::Result<Vec<Entry>> {
        self.0.read_index(input)
    }

    /// Read the exact historical disk profile with a plaintext index.
    pub fn read_unverified_legacy_disk_index(
        &self,
        input: &mut (impl Read + Seek),
    ) -> io::Result<Vec<Entry>> {
        self.0.read_unverified_legacy_disk_index(input)
    }

    /// Verify this archive after authenticating its fixed metadata.
    pub fn test_archive(
        &self,
        input: &mut (impl Read + Seek),
        report: impl FnMut(&str, io::Result<()>),
    ) -> io::Result<TestSummary> {
        self.0.test_archive(input, report)
    }
}

impl EncryptedBlocks {
    /// Metadata of this source. Historical header/footer fields may be unauthenticated.
    pub fn metadata(&self) -> &crate::UnverifiedMetadata {
        &self.metadata
    }

    /// Read authenticated INDEX and COMMENT blocks before exposing member names.
    pub fn read_index(&self, input: &mut (impl Read + Seek)) -> io::Result<Vec<Entry>> {
        self.read_index_and_comment(input)
            .map(|(entries, _)| entries)
    }

    /// Read the one legacy v5.2.1 encrypted disk index after checking that the
    /// archive's HMAC-authenticated header/footer still match this keyring.
    /// The legacy INDEX and dedup references themselves are plaintext and are
    /// not cryptographically authenticated; this method accepts only the exact
    /// historical flags profile and validates the single safe basename and
    /// complete data extent. Do not use this for ordinary encrypted archives.
    pub fn read_unverified_legacy_disk_index(
        &self,
        input: &mut (impl Read + Seek),
    ) -> io::Result<Vec<Entry>> {
        if self.metadata.flags != (1 | 64 | 128) || self.metadata.integrity_trailer.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported unverified legacy disk index profile",
            ));
        }
        let (current, _) = crate::inspect_metadata(input)?;
        if current != self.metadata {
            return Err(invalid(
                "legacy disk index input differs from authenticated archive metadata",
            ));
        }
        let end = input.seek(SeekFrom::End(-64))?;
        if self.metadata.comment_offset != 0 {
            return Err(invalid(
                "legacy encrypted disk image cannot contain a comment",
            ));
        }
        let (data, _) = index::read_block(
            input,
            self.metadata.index_offset,
            end,
            Frame::Index,
            LIMIT,
            LIMIT,
        )?;
        if input.stream_position()? != end {
            return Err(invalid("legacy disk index does not end at footer"));
        }
        let entries = index::parse(&data, true)?;
        if entries.len() != 1 {
            return Err(invalid(
                "legacy disk image index must contain exactly one entry",
            ));
        }
        let entry = &entries[0];
        crate::writer::validate_disk_image_name(&entry.path)
            .map_err(|_| invalid("invalid legacy disk image basename"))?;
        if entry.first_block != self.body_start
            || entry.original_size == 0
            || entry.blocks == 0
            || u64::from(entry.blocks) != self.metadata.total_blocks
            || !matches!(entry.attributes & !0o7777, 0 | 0o100000)
        {
            return Err(invalid("invalid legacy disk image extent"));
        }
        let data_span = self
            .metadata
            .index_offset
            .checked_sub(entry.first_block)
            .ok_or_else(|| invalid("invalid legacy disk image data extent"))?;
        const MIN_FRAME_BYTES: u64 = 18;
        if u64::from(entry.blocks) > data_span / MIN_FRAME_BYTES
            || entry.compressed_size > data_span - u64::from(entry.blocks) * (MIN_FRAME_BYTES - 1)
        {
            return Err(invalid(
                "legacy disk image encoded size exceeds data extent",
            ));
        }
        Ok(entries)
    }

    pub(crate) fn read_index_and_comment(
        &self,
        input: &mut (impl Read + Seek),
    ) -> io::Result<(Vec<Entry>, crate::ArchiveComment)> {
        self.read_index_bounded(input, usize::MAX)
    }

    pub(crate) fn read_index_bounded(
        &self,
        input: &mut (impl Read + Seek),
        max_entries: usize,
    ) -> io::Result<(Vec<Entry>, crate::ArchiveComment)> {
        let meta = &self.metadata;
        if meta.flags == (1 | 64 | 128) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy disk index requires explicit unverified compatibility API",
            ));
        }
        let tail = if meta.integrity_trailer.is_some() {
            64
        } else {
            32
        };
        let end = input.seek(SeekFrom::End(-tail))?;
        let comment = if meta.comment_offset != 0 {
            if meta.comment_offset >= meta.index_offset {
                return Err(invalid("invalid comment boundary"));
            }
            let bytes = self
                .read_block(
                    input,
                    meta.comment_offset,
                    end,
                    Frame::Comment,
                    (4096, 4096 + self.package_overhead()),
                    u64::MAX - 1,
                )?
                .decode_private()?;
            crate::ArchiveComment::from_bytes(&bytes)
        } else {
            crate::ArchiveComment::default()
        };
        let data = self
            .read_block(
                input,
                meta.index_offset,
                end,
                Frame::Index,
                (LIMIT, LIMIT + self.package_overhead()),
                u64::MAX,
            )?
            .decode_private()?;
        if self.flags & super::v17::FLAG != 0 && input.stream_position()? != end {
            return Err(invalid("encrypted index does not end at footer"));
        }
        if meta.integrity_trailer.is_none() && input.stream_position()? != end {
            return Err(invalid("legacy encrypted index does not end at footer"));
        }
        Ok((
            index::parse_bounded(&data, meta.flags & (64 | 2048) == 64, max_entries)?,
            comment,
        ))
    }

    /// Check supported encrypted file archives and disk images after password
    /// or recipient authentication. The exact v5.2.1 disk-dedup profile is
    /// accepted only with its authenticated header/footer; its plaintext INDEX
    /// and REF relationships are not cryptographically authenticated and its
    /// disk result reports that limitation in `legacy_disk_integrity`.
    pub fn test_archive(
        &self,
        input: &mut (impl Read + Seek),
        mut report: impl FnMut(&str, io::Result<()>),
    ) -> io::Result<TestSummary> {
        let meta = &self.metadata;
        if meta.flags & 64 != 0 {
            let entries = if meta.flags == (1 | 64 | 128) {
                self.read_unverified_legacy_disk_index(input)?
            } else {
                self.read_index(input)?
            };
            let label = entries
                .first()
                .map_or("disk image", |entry| entry.path.as_str());
            let result = crate::store::restore_disk_blocks(
                input,
                &mut io::sink(),
                meta.integrity_trailer.is_none(),
                Some(self),
            )
            .map(|_| ());
            let summary = TestSummary {
                passed: usize::from(result.is_ok()),
                failed: usize::from(result.is_err()),
                legacy_without_trailer: meta.integrity_trailer.is_none(),
                legacy_disk_integrity: meta.legacy_disk_integrity(),
            };
            report(label, result);
            return Ok(summary);
        }
        let entries = self.read_index(input)?;
        if meta.flags & 128 != 0 && meta.flags & 1024 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy encrypted dedup references lack authentication",
            ));
        }
        let mut summary = TestSummary {
            passed: 0,
            failed: 0,
            legacy_without_trailer: meta.integrity_trailer.is_none(),
            legacy_disk_integrity: meta.legacy_disk_integrity(),
        };
        let mut record = |name: &str, result: io::Result<()>| {
            if result.is_ok() {
                summary.passed += 1;
            } else {
                summary.failed += 1;
            }
            report(name, result);
        };
        if meta.flags & 2 != 0 {
            crate::solid::stream_with_key(
                input,
                meta,
                &entries,
                |_| Ok(io::sink()),
                |entry, result| {
                    record(&entry.path, result);
                    Ok(())
                },
                Some(self),
            )?;
        } else {
            let extents = FlatExtents::new(meta, &entries)?;
            for (number, entry) in entries.iter().enumerate() {
                let result = extents.end_for(entry).and_then(|end| {
                    crate::store::visit_authenticated(
                        input,
                        entry,
                        end,
                        self,
                        ((number + 1) as u64) << 32,
                        |_| Ok(()),
                    )
                });
                record(&entry.path, result);
            }
        }
        Ok(summary)
    }

    pub(crate) fn read_block(
        &self,
        input: &mut (impl Read + Seek),
        start: u64,
        end: u64,
        frame: Frame,
        limits: (usize, usize),
        sequence: u64,
    ) -> io::Result<EncodedBlock> {
        let kind = match frame {
            Frame::Data { .. } | Frame::DedupData => 0,
            Frame::Index => 2,
            Frame::Comment => 5,
        };
        if start < self.body_start || start >= end {
            return Err(invalid("encrypted block outside archive body"));
        }
        input.seek(SeekFrom::Start(start))?;
        let mut block = input.take(end - start);
        let tag = index::fixed::<3>(&mut block)?;
        let frame_version = if self.flags & super::v17::FLAG != 0 {
            super::v17::FRAME
        } else {
            1
        };
        let reference = tag == [0xbb, frame_version, 4] && matches!(frame, Frame::DedupData);
        if tag != [0xbb, frame_version, kind] && !reference {
            return Err(invalid("incorrect encrypted block type"));
        }
        let header = BlockHeader {
            kind: tag[2],
            codec: u16::from_le_bytes(index::fixed(&mut block)?),
            flags: u16::from_le_bytes(index::fixed(&mut block)?),
            raw_size: index::varint(&mut block)?,
            stored_size: index::varint(&mut block)?,
            checksum: u64::from_le_bytes(index::fixed(&mut block)?),
        };
        let overhead = self.package_overhead();
        if header.raw_size == 0
            || header.raw_size > limits.0 as u64
            || header.stored_size < overhead as u64
            || (self.flags & super::v17::FLAG != 0 && header.checksum != 0)
            || header.stored_size > limits.1 as u64
            || header.stored_size > block.limit()
        {
            return Err(invalid("invalid encrypted block size"));
        }
        let mut package = Vec::new();
        package.try_reserve_exact(header.stored_size as usize)?;
        package.resize(header.stored_size as usize, 0);
        block.read_exact(&mut package)?;
        if reference
            && (self.flags & 1024 == 0
                || header.codec != 0
                || header.stored_size != (overhead + 16) as u64)
        {
            return Err(invalid("invalid authenticated dedup reference"));
        }
        let (checksum, plain) =
            self.decrypt_block_with_checksum(&header, sequence, &package, limits.1 - overhead)?;
        if reference {
            if plain.len() != 16 {
                return Err(invalid("invalid dedup reference payload"));
            }
            let target = u64::from_le_bytes(plain[..8].try_into().unwrap());
            let target_sequence = u64::from_le_bytes(plain[8..].try_into().unwrap());
            let input = block.into_inner();
            let resume = input.stream_position()?;
            // The target must fit wholly before this reference and be DATA.
            let referenced = self.read_block(
                input,
                target,
                start,
                Frame::Data {
                    allow_compression: true,
                },
                (header.raw_size as usize, LIMIT + overhead),
                target_sequence,
            );
            input.seek(SeekFrom::Start(resume))?;
            let mut referenced = referenced?;
            if referenced.raw as u64 != header.raw_size || referenced.checksum != checksum {
                return Err(invalid("dedup reference does not match DATA"));
            }
            referenced.stored = header.stored_size as usize;
            return Ok(referenced);
        }
        let supported = header.codec == 0
            || header.codec == 9
            || (matches!(
                frame,
                Frame::Data {
                    allow_compression: true
                } | Frame::DedupData
            ) && matches!(header.codec, 8 | 10 | 16));
        if !supported || (header.codec == 0 && plain.len() as u64 != header.raw_size) {
            return Err(invalid("invalid authenticated codec or size"));
        }
        Ok(EncodedBlock {
            raw: header.raw_size as usize,
            stored: header.stored_size as usize,
            codec: header.codec,
            checksum,
            data: plain,
            frame,
        })
    }
}
