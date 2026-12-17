// SPDX-License-Identifier: AGPL-3.0-or-later
// Archive comment handling from src/zupt_main.c and src/zupt_format.c,
// copyright 2025-2026 Cristian Cezar Moisés.
use std::fmt::{self, Write};
use std::io::{self, Read};

/// ZUPT comments contain bytes. Display escapes malformed UTF-8 and control
/// characters while preserving printable UTF-8.
#[derive(Default)]
pub struct ArchiveComment(Vec<u8>);

impl Drop for ArchiveComment {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl ArchiveComment {
    /// The CLI reserves the last byte of C's 4096-byte comment buffer for NUL.
    pub const MAX_BYTES: usize = 4095;

    pub fn from_bytes(input: &[u8]) -> Self {
        let bytes = &input[..input.len().min(Self::MAX_BYTES)];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Self(bytes[..end].to_vec())
    }

    /// File comments strip trailing CR/LF after the bounded read and before
    /// interpreting the first NUL. Inline comments keep trailing newlines.
    pub fn from_reader(input: impl Read) -> io::Result<Self> {
        let mut bytes = Vec::new();
        input.take(Self::MAX_BYTES as u64).read_to_end(&mut bytes)?;
        let end = bytes
            .iter()
            .rposition(|b| !matches!(b, b'\r' | b'\n'))
            .map_or(0, |i| i + 1);
        Ok(Self::from_bytes(&bytes[..end]))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for ArchiveComment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.0.utf8_chunks() {
            for c in chunk.valid().chars() {
                if crate::index::is_display_control(c) {
                    for b in c.encode_utf8(&mut [0; 4]).bytes() {
                        write!(f, "\\x{b:02X}")?;
                    }
                } else {
                    f.write_char(c)?;
                }
            }
            for b in chunk.invalid() {
                write!(f, "\\x{b:02X}")?;
            }
        }
        Ok(())
    }
}
