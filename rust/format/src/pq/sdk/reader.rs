// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only interop with the v2 XChaCha recipient blobs written by libvuptsdk 2.1.5.
use super::{
    open_payload, sdk_reader_keys, sdk_v1_reader_keys, RecipientKey, SdkKeyError, SDK_HEADER,
    SDK_HEADER_V1, TAG,
};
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
    Commitment = -8,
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
        Self::detached(header, sealed)
    }

    /// A header and `ciphertext || tag` supplied separately, as by the
    /// historical `zuptsdk_decrypt_pq_v2`.
    pub fn detached(header: &'a [u8], sealed: &'a [u8]) -> Result<Self, LegacySdkReadError> {
        if sealed.len() > MAX_PLAINTEXT + TAG {
            return Err(LegacySdkReadError::TooLarge);
        }
        Ok(Self { header, sealed })
    }

    pub fn decrypt(
        &self,
        private: &RecipientKey,
    ) -> Result<Zeroizing<Vec<u8>>, LegacySdkReadError> {
        self.decrypt_with_aad(private, &[])
    }

    /// Version 1 or 2, as the historical `zuptsdk_decrypt_pq_v2` reads them.
    /// Version 2 binds associated data through its header context.
    pub fn decrypt_with_aad(
        &self,
        private: &RecipientKey,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LegacySdkReadError> {
        self.open(private, aad, false)
    }

    /// Version 1 only, as the historical `zuptsdk_decrypt_pq` reads it.
    pub fn decrypt_v1_with_aad(
        &self,
        private: &RecipientKey,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LegacySdkReadError> {
        self.open(private, aad, true)
    }

    fn open(
        &self,
        private: &RecipientKey,
        aad: &[u8],
        v1_only: bool,
    ) -> Result<Zeroizing<Vec<u8>>, LegacySdkReadError> {
        let h = self.header;
        if v1_only && h.len() != SDK_HEADER_V1 {
            return Err(LegacySdkReadError::Malformed);
        }
        if h.len() < 8 || &h[..4] != b"ZSDK" {
            return Err(LegacySdkReadError::Malformed);
        }
        // 2.0.3 reads version 1 and 2 headers through the same entry points.
        let expected = match h[4] {
            1 => SDK_HEADER_V1,
            2 if !v1_only => SDK_HEADER,
            _ => return Err(LegacySdkReadError::Version),
        };
        if h.len() != expected || h[5] != 1 {
            return Err(LegacySdkReadError::Malformed);
        }
        if h[6] != 1 {
            // 2.0.3 reports an unknown version 1 suite as a malformed header.
            return Err(if h[4] == 1 {
                LegacySdkReadError::Malformed
            } else {
                LegacySdkReadError::Unsupported
            });
        }
        let len = self
            .sealed
            .len()
            .checked_sub(TAG)
            .ok_or(LegacySdkReadError::Malformed)?;
        if private.mode() != Mode::Sdk || private.bytes[5] != Mode::Sdk.role(true) {
            return Err(LegacySdkReadError::BadKey);
        }
        let keys = if h[4] == 1 {
            sdk_v1_reader_keys(private, h)
        } else {
            sdk_reader_keys(private, h, aad)
        };
        let wrap = keys.map_err(|err| match err {
            SdkKeyError::Commitment => LegacySdkReadError::Commitment,
            SdkKeyError::Envelope | SdkKeyError::Key(_) => LegacySdkReadError::Authentication,
        })?;
        let mut plain = Zeroizing::new(Vec::new());
        plain
            .try_reserve_exact(len)
            .map_err(|_| LegacySdkReadError::Allocation)?;
        plain.resize(len, 0);
        open_payload(&wrap, h, aad, self.sealed, &mut plain)
            .map_err(|_| LegacySdkReadError::Authentication)?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{encapsulate_with, reader_keys, seal_v1, NONCE, PREFIX};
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

    // The C 2.0.3 runtime wrote these flagged, data-bound envelopes; separate
    // interop runs checked this reader against its output in both suites.
    #[test]
    fn detached_envelopes_bind_associated_data_and_flag() {
        use LegacySdkReadError::{Authentication, Commitment};
        let private = RecipientKey::generate(Mode::Sdk).unwrap();
        let encoded = private.public_bytes().unwrap();
        let public = RecipientKey::read(encoded.as_slice(), Mode::Sdk, false).unwrap();
        for (flag, aad) in [(0, &b"AD"[..]), (1, &b""[..]), (1, &[7u8; 100][..])] {
            let (_, envelope) = encapsulate_with(&public, flag, aad).unwrap();
            let (header, sealed) = envelope[PREFIX..].split_at(SDK_HEADER);
            let blob = LegacySdkBlob::detached(header, sealed).unwrap();
            assert_eq!(blob.decrypt_with_aad(&private, aad).unwrap().len(), 32);
            assert_eq!(
                blob.decrypt_with_aad(&private, b"other").unwrap_err(),
                Commitment
            );
            let mut changed = header.to_vec();
            changed[7] ^= 1;
            let blob = LegacySdkBlob::detached(&changed, sealed).unwrap();
            assert_eq!(
                blob.decrypt_with_aad(&private, aad).unwrap_err(),
                Commitment
            );
            // 2.0.3 stored flag 1 for any nonzero request; 2 is never valid.
            changed[7] = 2;
            let blob = LegacySdkBlob::detached(&changed, sealed).unwrap();
            assert_eq!(
                blob.decrypt_with_aad(&private, aad).unwrap_err(),
                Commitment
            );
            let mut changed = sealed.to_vec();
            *changed.last_mut().unwrap() ^= 1;
            let blob = LegacySdkBlob::detached(header, &changed).unwrap();
            assert_eq!(
                blob.decrypt_with_aad(&private, aad).unwrap_err(),
                Authentication
            );
        }
        // Archive recipients keep the fixed flag-0 suite.
        let (_, envelope) = encapsulate_with(&public, 1, &[]).unwrap();
        assert!(private.decapsulate(&envelope).is_err());
    }

    #[test]
    fn version_1_envelopes_bind_data_only_through_the_aead() {
        use LegacySdkReadError::{Authentication, Commitment, Malformed};
        let private = RecipientKey::generate(Mode::Sdk).unwrap();
        let encoded = private.public_bytes().unwrap();
        let public = RecipientKey::read(encoded.as_slice(), Mode::Sdk, false).unwrap();
        let (header, sealed) = seal_v1(&public, b"AD", b"hello", 0).unwrap();
        let blob = LegacySdkBlob::detached(&header, &sealed).unwrap();
        for read in [
            LegacySdkBlob::decrypt_with_aad,
            LegacySdkBlob::decrypt_v1_with_aad,
        ] {
            assert_eq!(&**read(&blob, &private, b"AD").unwrap(), b"hello");
            assert_eq!(read(&blob, &private, b"XY").unwrap_err(), Authentication);
        }
        for (pos, err) in [
            (6, Malformed),
            (7, Authentication),
            (64, Commitment),
            (1280, Commitment),
        ] {
            let mut changed = header.clone();
            changed[pos] ^= 1;
            let blob = LegacySdkBlob::detached(&changed, &sealed).unwrap();
            assert_eq!(blob.decrypt_with_aad(&private, b"AD").unwrap_err(), err);
        }
        // 2.0.3 left heap bytes in the reserved range; they are read, and the
        // AEAD still authenticates them.
        let (header, sealed) = seal_v1(&public, b"", b"payload", 0x7f).unwrap();
        let blob = LegacySdkBlob::detached(&header, &sealed).unwrap();
        assert_eq!(
            &**blob.decrypt_v1_with_aad(&private, b"").unwrap(),
            b"payload"
        );
        let mut changed = header.clone();
        changed[1200] ^= 1;
        let blob = LegacySdkBlob::detached(&changed, &sealed).unwrap();
        assert_eq!(
            blob.decrypt_v1_with_aad(&private, b"").unwrap_err(),
            Authentication
        );
        // The version 1 entry point rejects version 2 framing by length.
        let (_, envelope) = encapsulate_with(&public, 0, &[]).unwrap();
        let (v2, rest) = envelope[PREFIX..].split_at(SDK_HEADER);
        let blob = LegacySdkBlob::detached(v2, rest).unwrap();
        assert_eq!(
            blob.decrypt_v1_with_aad(&private, &[]).unwrap_err(),
            Malformed
        );
        assert_eq!(blob.decrypt_with_aad(&private, &[]).unwrap().len(), 32);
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
