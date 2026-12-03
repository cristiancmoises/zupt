// SPDX-License-Identifier: AGPL-3.0-or-later
//! Frame output shared by the serial plaintext and encrypted writers.
use super::write_frame_flags;
use crate::{
    invalid,
    password::{BlockHeader, Encryption},
};
use std::io::{self, Seek, Write};

pub(super) struct Frames<'a, W> {
    pub output: &'a mut W,
    pub encryption: Option<Encryption>,
    pub sequence: u64,
}

impl<W: Write + Seek> Frames<'_, W> {
    pub fn write(
        &mut self,
        kind: u8,
        codec: u8,
        raw_len: usize,
        payload: &[u8],
        checksum: u64,
    ) -> io::Result<u64> {
        let sequence = match kind {
            0 | 4 => self.sequence,
            5 => u64::MAX - 1,
            2 => u64::MAX,
            _ => return Err(invalid("unsupported output frame kind")),
        };
        let stored = if let Some(encryption) = &mut self.encryption {
            let stored_size = (payload.len() as u64)
                .checked_add(48)
                .ok_or_else(|| invalid("encrypted frame size overflow"))?;
            let header = BlockHeader {
                kind,
                codec: u16::from(codec),
                flags: 1,
                raw_size: raw_len as u64,
                stored_size,
                checksum,
            };
            let package = encryption.seal(&header, sequence, payload)?;
            write_frame_flags(self.output, kind, codec, 1, raw_len, &package, checksum)?;
            stored_size
        } else {
            write_frame_flags(self.output, kind, codec, 0, raw_len, payload, checksum)?;
            payload.len() as u64
        };
        if matches!(kind, 0 | 4) {
            self.sequence = self
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("archive block sequence overflow"))?;
        }
        Ok(stored)
    }
}
