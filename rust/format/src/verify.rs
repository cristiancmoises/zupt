// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{
    index::{read_index_with_policy, Entry, Frame},
    invalid, solid,
    store::visit_payload,
    UnverifiedMetadata,
};
use std::io::{self, Read, Seek};

/// Per-entry verification outcome and any legacy disk integrity limitations.
#[derive(Debug)]
pub struct TestSummary {
    pub passed: usize,
    pub failed: usize,
    pub legacy_without_trailer: bool,
    pub legacy_disk_integrity: crate::LegacyDiskIntegrity,
}

/// Verify regular plaintext archives without extracting their contents.
/// Archive-wide failures return Err. Individual failures are reported and counted.
pub fn test_archive(
    input: &mut (impl Read + Seek),
    allow_legacy: bool,
    mut report: impl FnMut(&str, io::Result<()>),
) -> io::Result<TestSummary> {
    let (meta, entries) = read_index_with_policy(input, allow_legacy)?;
    if meta.flags & 64 != 0 {
        let mut summary = TestSummary {
            passed: 0,
            failed: 0,
            legacy_without_trailer: meta.integrity_trailer.is_none(),
            legacy_disk_integrity: meta.legacy_disk_integrity(),
        };
        let label = entries
            .first()
            .map_or("disk image", |entry| entry.path.as_str());
        let result = crate::store::restore_disk_image(input, &mut io::sink(), allow_legacy, None)
            .map(|_| ());
        if result.is_ok() {
            summary.passed = 1;
        } else {
            summary.failed = 1;
        }
        report(label, result);
        return Ok(summary);
    }
    let mut summary = TestSummary {
        passed: 0,
        failed: 0,
        legacy_without_trailer: meta.integrity_trailer.is_none(),
        legacy_disk_integrity: meta.legacy_disk_integrity(),
    };
    let mut record = |path: &str, result: io::Result<()>| {
        if result.is_ok() {
            summary.passed += 1;
        } else {
            summary.failed += 1;
        }
        report(path, result);
    };
    if meta.flags & 2 != 0 {
        solid::verify(input, &meta, &entries, &mut record)?;
    } else {
        let frame = if meta.flags & 128 != 0 {
            Frame::DedupData
        } else {
            Frame::Data {
                allow_compression: true,
            }
        };
        let extents = FlatExtents::new(&meta, &entries)?;
        for entry in &entries {
            let result = extents
                .end_for(entry)
                .and_then(|end| visit_payload(input, entry, end, frame, |_| Ok(())));
            record(&entry.path, result);
        }
    }
    Ok(summary)
}

/// Sorted starts of nonempty members. Empty files can share a start offset.
pub(super) struct FlatExtents {
    starts: Vec<u64>,
    data_end: u64,
    total_blocks: u64,
}

impl FlatExtents {
    pub(super) fn new(meta: &UnverifiedMetadata, entries: &[Entry]) -> io::Result<Self> {
        let mut starts = Vec::new();
        starts.try_reserve_exact(entries.len())?;
        starts.extend(
            entries
                .iter()
                .filter(|e| e.blocks != 0)
                .map(|e| e.first_block),
        );
        starts.sort_unstable();
        let data_end = if meta.comment_offset == 0 {
            meta.index_offset
        } else {
            meta.comment_offset.min(meta.index_offset)
        };
        Ok(Self {
            starts,
            data_end,
            total_blocks: meta.total_blocks,
        })
    }

    pub(super) fn end_for(&self, entry: &Entry) -> io::Result<u64> {
        let pos = self
            .starts
            .partition_point(|&start| start <= entry.first_block);
        if entry.blocks != 0 && pos >= 2 && self.starts[pos - 2] == entry.first_block {
            return Err(invalid("overlapping file entries"));
        }
        if u64::from(entry.blocks) > self.total_blocks {
            return Err(invalid("file block count exceeds archive block count"));
        }
        Ok(self
            .starts
            .get(pos)
            .copied()
            .unwrap_or(self.data_end)
            .min(self.data_end))
    }
}
