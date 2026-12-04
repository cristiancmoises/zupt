// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only interop with the v2 XChaCha recipient blobs written by libvuptsdk 2.1.5.
use super::{open_payload, reader_keys, RecipientKey, SDK_HEADER, TAG};
use crate::pq::Mode;
use zeroize::Zeroizing;

const MAX_PLAINTEXT: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum LegacySdkReadError {
    Allocation = -2,
    Malformed = -4,
    BadKey = -6,
    Authentication = -7,
    Version = -9,
    Unsupported = -13,
    TooLarge = -15,
}

/// Split the public envelope and enforce the in-memory budget before loading a key.
pub struct LegacySdkBlob<'a> {
    header: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> LegacySdkBlob<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, LegacySdkReadError> {
        let (prefix, framed) = bytes
            .split_at_checked(4)
            .ok_or(LegacySdkReadError::Malformed)?;
        let header_len = u32::from_le_bytes(prefix.try_into().expect("fixed SDK prefix")) as usize;
        let (header, sealed) = framed
            .split_at_checked(header_len)
            .ok_or(LegacySdkReadError::Malformed)?;
        if sealed.len() > MAX_PLAINTEXT + TAG {
            return Err(LegacySdkReadError::TooLarge);
        }
        Ok(Self { header, sealed })
    }

    pub fn decrypt(
        &self,
        private: &RecipientKey,
    ) -> Result<Zeroizing<Vec<u8>>, LegacySdkReadError> {
        let h = self.header;
        if h.len() < 8 || &h[..4] != b"ZSDK" {
            return Err(LegacySdkReadError::Malformed);
        }
        if h[4] != 2 {
            return Err(LegacySdkReadError::Version);
        }
        if h.len() != SDK_HEADER || h[5] != 1 {
            return Err(LegacySdkReadError::Malformed);
        }
        if h[6] != 1 {
            return Err(LegacySdkReadError::Unsupported);
        }
        let len = self
            .sealed
            .len()
            .checked_sub(TAG)
            .ok_or(LegacySdkReadError::Malformed)?;
        if private.mode() != Mode::Sdk || private.bytes[5] != Mode::Sdk.role(true) {
            return Err(LegacySdkReadError::BadKey);
        }
        let wrap = reader_keys(private, h).map_err(|_| LegacySdkReadError::Authentication)?;
        let mut plain = Zeroizing::new(Vec::new());
        plain
            .try_reserve_exact(len)
            .map_err(|_| LegacySdkReadError::Allocation)?;
        plain.resize(len, 0);
        open_payload(&wrap, h, self.sealed, &mut plain)
            .map_err(|_| LegacySdkReadError::Authentication)?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{NONCE, PREFIX};
    use super::*;
    use chacha20poly1305::AeadInOut;

    #[test]
    fn opens_historical_recipient_payloads_and_retains_archive_session_size() {
        let private = RecipientKey::generate(Mode::Sdk).unwrap();
        let encoded = private.public_bytes().unwrap();
        let public = RecipientKey::read(encoded.as_slice(), Mode::Sdk, false).unwrap();
        let (archive_keys, envelope) = public.encapsulate().unwrap();
        let parsed = LegacySdkBlob::parse(&envelope[5..]).unwrap();
        let session = parsed.decrypt(&private).unwrap();
        let expanded = crate::password::sdk_archive_keys(session.as_slice().try_into().unwrap());
        assert!(bool::from(ctutils::CtEq::ct_eq(
            archive_keys.as_slice(),
            expanded.as_slice()
        )));
        assert!(matches!(
            parsed.decrypt(&public),
            Err(LegacySdkReadError::BadKey)
        ));
        let mut header = envelope[PREFIX..PREFIX + SDK_HEADER].to_vec();
        let wrap = reader_keys(&private, &header).unwrap();
        for len in [0, 1, 31, 32, 33, 4096] {
            // Use a distinct nonce for each synthetic payload and for the archive session.
            header[NONCE.start] = header[NONCE.start].wrapping_add(1);
            let nonce = (&header[NONCE]).try_into().unwrap();
            let expected: Vec<_> = (0..len).map(|i| i as u8).collect();
            let mut sealed = expected.clone();
            let tag = wrap
                .cipher
                .encrypt_inout_detached(nonce, &header, sealed.as_mut_slice().into())
                .unwrap();
            let mut blob = (SDK_HEADER as u32).to_le_bytes().to_vec();
            blob.extend_from_slice(&header);
            blob.extend_from_slice(&sealed);
            blob.extend_from_slice(&tag);
            assert_eq!(
                LegacySdkBlob::parse(&blob)
                    .unwrap()
                    .decrypt(&private)
                    .unwrap()
                    .as_slice(),
                expected
            );
            *blob.last_mut().unwrap() ^= 1;
            assert_eq!(
                LegacySdkBlob::parse(&blob)
                    .unwrap()
                    .decrypt(&private)
                    .unwrap_err(),
                LegacySdkReadError::Authentication
            );
        }
        let mut longer = envelope;
        longer.push(0);
        assert!(private.decapsulate(&longer).is_err());
    }

    #[test]
    fn rejects_truncated_framing_and_enforces_inclusive_output_limit() {
        for bytes in [&[][..], &[1, 0, 0][..], &[u8::MAX; 4][..]] {
            assert!(matches!(
                LegacySdkBlob::parse(bytes),
                Err(LegacySdkReadError::Malformed)
            ));
        }
        // The buffer is allocated once; both slices describe initialized memory.
        let mut bytes = vec![0u8; 4 + SDK_HEADER + MAX_PLAINTEXT + TAG + 1];
        bytes[..4].copy_from_slice(&(SDK_HEADER as u32).to_le_bytes());
        assert!(LegacySdkBlob::parse(&bytes[..bytes.len() - 1]).is_ok());
        assert!(matches!(
            LegacySdkBlob::parse(&bytes),
            Err(LegacySdkReadError::TooLarge)
        ));
    }
}
