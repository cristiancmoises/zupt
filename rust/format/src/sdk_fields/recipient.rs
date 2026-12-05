// SPDX-License-Identifier: AGPL-3.0-or-later
//! ZSDK v3 one-shot recipient buffers. The native hybrid secret is scoped to
//! this protocol before extracting the payload key and recipient commitment.
use super::{buffer, TAG};
use crate::{
    entropy,
    pq::{Mode, RecipientKey},
    sdk_crypto::{hkdf, WrapKeys},
};
use chacha20poly1305::{aead::inout::InOutBuf, AeadInOut};
use ctutils::CtEq;
use std::{io::Read, ops::Range};
use zeroize::Zeroizing;

const HEADER: usize = 1681;
const PREFIX: [u8; 4] = (HEADER as u32).to_le_bytes();
const SUITE: &[u8; 8] = b"ZSDK\x03\x01\x01\0";
// Offsets include the four-byte length prefix, which is also authenticated.
const ENVELOPE: Range<usize> = 12..1629;
const NONCE: Range<usize> = 1629..1653;
const COMMITMENT: Range<usize> = 1653..1685;
const AAD: usize = 4 + HEADER;
/// Maximum plaintext accepted by recipient buffer and file operations.
pub const MAX_PLAIN: usize = 64 << 20;
/// Length prefix, authenticated header and tag of a v3 recipient blob.
pub const OVERHEAD: usize = AAD + TAG;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum RecipientBlobError {
    Allocation = -2,
    Malformed = -4,
    Key = -6,
    Authentication = -7,
    Version = -9,
    Unsupported = -13,
    TooLarge = -15,
    Crypto = -16,
    Entropy = -18,
}

pub fn check_plain_size(len: usize) -> Result<(), RecipientBlobError> {
    if len > MAX_PLAIN {
        return Err(RecipientBlobError::TooLarge);
    }
    Ok(())
}

fn wrap_keys(secret: &[u8; 64]) -> WrapKeys {
    let master = hkdf(b"ZUPTSDK-v3/hybrid1024-buffer", &[secret], &[]);
    WrapKeys::derive(&[master.as_slice()])
}

pub fn encrypt(key: &RecipientKey, plain: &[u8]) -> Result<Zeroizing<Vec<u8>>, RecipientBlobError> {
    check_plain_size(plain.len())?;
    if !key.is_hybrid1024_role(false) {
        return Err(RecipientBlobError::Key);
    }
    let (secret, envelope) = key.encapsulate().map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidData {
            RecipientBlobError::Crypto
        } else {
            RecipientBlobError::Entropy
        }
    })?;
    let mut nonce = [0; 24];
    entropy::open()
        .and_then(|mut source| source.read_exact(&mut nonce))
        .map_err(|_| RecipientBlobError::Entropy)?;
    seal(&secret, &envelope, &nonce, plain)
}

fn seal(
    secret: &[u8; 64],
    envelope: &[u8],
    nonce: &[u8; 24],
    plain: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecipientBlobError> {
    let wrap = wrap_keys(secret);
    let mut blob = buffer(AAD + plain.len() + TAG).map_err(|_| RecipientBlobError::Allocation)?;
    let (aad, sealed) = blob.split_at_mut(AAD);
    aad[..4].copy_from_slice(&PREFIX);
    aad[4..12].copy_from_slice(SUITE);
    aad[ENVELOPE].copy_from_slice(envelope);
    aad[NONCE].copy_from_slice(nonce);
    aad[COMMITMENT].copy_from_slice(wrap.commitment.as_slice());
    let (ciphertext, tag) = sealed.split_at_mut(plain.len());
    let output = InOutBuf::new(plain, ciphertext).expect("equal recipient payload lengths");
    let mac = wrap
        .cipher
        .encrypt_inout_detached(nonce.into(), aad, output)
        .map_err(|_| RecipientBlobError::Crypto)?;
    tag.copy_from_slice(&mac);
    Ok(blob)
}

pub struct RecipientBlob<'a> {
    aad: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> RecipientBlob<'a> {
    /// Keep the historical 1,408-byte frame on its original parser, including
    /// its errors for incompatible versions. Each frame selects only one parser.
    pub fn recognizes(bytes: &[u8]) -> bool {
        bytes.starts_with(&PREFIX)
            || (bytes.get(4..9) == Some(&SUITE[..5]) && !bytes.starts_with(&1408u32.to_le_bytes()))
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self, RecipientBlobError> {
        let len = bytes
            .len()
            .checked_sub(OVERHEAD)
            .ok_or(RecipientBlobError::Malformed)?;
        check_plain_size(len)?;
        let (aad, sealed) = bytes.split_at(AAD);
        if aad[..4] != PREFIX || &aad[4..8] != b"ZSDK" {
            return Err(RecipientBlobError::Malformed);
        }
        if aad[8] != SUITE[4] {
            return Err(RecipientBlobError::Version);
        }
        if aad[9..11] != SUITE[5..7] || aad[ENVELOPE.start] != Mode::Hybrid1024.enc_type() {
            return Err(RecipientBlobError::Unsupported);
        }
        if aad[11] != 0 {
            return Err(RecipientBlobError::Malformed);
        }
        Ok(Self { aad, sealed })
    }

    pub fn decrypt(&self, key: &RecipientKey) -> Result<Zeroizing<Vec<u8>>, RecipientBlobError> {
        if !key.is_hybrid1024_role(true) {
            return Err(RecipientBlobError::Key);
        }
        let secret = key
            .decapsulate(&self.aad[ENVELOPE])
            .map_err(|_| RecipientBlobError::Authentication)?;
        let wrap = wrap_keys(&secret);
        if !bool::from(wrap.commitment.as_slice().ct_eq(&self.aad[COMMITMENT])) {
            return Err(RecipientBlobError::Authentication);
        }
        let (ciphertext, tag) = self.sealed.split_at(self.sealed.len() - TAG);
        let mut plain = buffer(ciphertext.len()).map_err(|_| RecipientBlobError::Allocation)?;
        let output = InOutBuf::new(ciphertext, plain.as_mut_slice())
            .expect("equal recipient payload lengths");
        wrap.cipher
            .decrypt_inout_detached(
                (&self.aad[NONCE])
                    .try_into()
                    .expect("fixed recipient nonce"),
                self.aad,
                output,
                tag.try_into().expect("fixed recipient tag"),
            )
            .map_err(|_| RecipientBlobError::Authentication)?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_independent_payload_transcript() {
        // Public synthetic hybrid output and envelope. Python HMAC-SHA3-256 and
        // libsodium XChaCha20-Poly1305 independently generated these wire bytes.
        let secret = std::array::from_fn(|i| i as u8);
        let mut envelope: [u8; 1617] = std::array::from_fn(|i| i as u8);
        envelope[0] = 7;
        let nonce = std::array::from_fn(|i| i as u8);
        let blob = seal(&secret, &envelope, &nonce, b"public recipient vector").unwrap();
        assert_eq!(&blob[..12], b"\x91\x06\0\0ZSDK\x03\x01\x01\0");
        assert_eq!(blob[ENVELOPE], envelope);
        assert_eq!(blob[NONCE], nonce);
        assert_eq!(
            blob[COMMITMENT],
            [
                0x06, 0x95, 0xb4, 0x93, 0x8e, 0x43, 0x9d, 0x09, 0xb5, 0xd1, 0x03, 0xe4, 0x01, 0x78,
                0x91, 0x79, 0x14, 0x4d, 0x89, 0x58, 0xca, 0x1d, 0xc9, 0xec, 0x48, 0x7d, 0x60, 0x72,
                0xf7, 0xd9, 0x16, 0x23
            ]
        );
        assert_eq!(
            blob[AAD..],
            [
                0x71, 0x28, 0xfc, 0xe8, 0x45, 0x81, 0x4c, 0x44, 0x3d, 0x12, 0x60, 0x8e, 0xaa, 0x98,
                0x31, 0x5c, 0xe2, 0x74, 0x15, 0xfd, 0xf4, 0x35, 0x4a, 0xf0, 0xbd, 0x26, 0xf9, 0x60,
                0xac, 0x2b, 0x2e, 0x14, 0x9a, 0x93, 0x85, 0x8c, 0x44, 0x25, 0xf6
            ]
        );
    }

    #[test]
    fn v3_caps_and_discriminators_before_key_io() {
        assert!(check_plain_size(MAX_PLAIN).is_ok());
        assert_eq!(
            check_plain_size(MAX_PLAIN + 1),
            Err(RecipientBlobError::TooLarge)
        );
        assert_eq!(
            check_plain_size(usize::MAX),
            Err(RecipientBlobError::TooLarge)
        );
        let mut blob = vec![0; AAD + TAG];
        blob[..4].copy_from_slice(&PREFIX);
        blob[4..12].copy_from_slice(SUITE);
        blob[ENVELOPE.start] = 7;
        assert!(RecipientBlob::parse(&blob).is_ok());
        for (offset, error) in [
            (0, RecipientBlobError::Malformed),
            (4, RecipientBlobError::Malformed),
            (8, RecipientBlobError::Version),
            (9, RecipientBlobError::Unsupported),
            (10, RecipientBlobError::Unsupported),
            (11, RecipientBlobError::Malformed),
            (12, RecipientBlobError::Unsupported),
        ] {
            blob[offset] ^= 1;
            assert!(RecipientBlob::recognizes(&blob));
            assert_eq!(RecipientBlob::parse(&blob).err(), Some(error));
            blob[offset] ^= 1;
        }
        assert!(RecipientBlob::parse(&blob[..AAD + TAG - 1]).is_err());
        // Changing a v2 frame's version must preserve its historical error
        // and must never enter the native recipient decapsulator.
        let mut historical = vec![0; 4 + 1408 + TAG];
        historical[..4].copy_from_slice(&1408u32.to_le_bytes());
        historical[4..12].copy_from_slice(SUITE);
        assert!(!RecipientBlob::recognizes(&historical));
        let framed = crate::pq::LegacySdkBlob::parse(&historical).unwrap();
        let key = RecipientKey::generate(Mode::Sdk).unwrap();
        assert_eq!(
            framed.decrypt(&key).unwrap_err(),
            crate::pq::LegacySdkReadError::Version
        );
    }

    #[test]
    fn v3_requires_exact_role_and_authenticates_each_component() {
        let private = RecipientKey::generate(Mode::Hybrid1024).unwrap();
        let public = RecipientKey::read(
            private.public_bytes().unwrap().as_slice(),
            Mode::Hybrid1024,
            false,
        )
        .unwrap();
        let wrong = RecipientKey::generate(Mode::Hybrid1024).unwrap();
        assert_eq!(
            encrypt(&private, b"secret").unwrap_err(),
            RecipientBlobError::Key
        );
        for plain in [b"".as_slice(), b"\0short\xff"] {
            let mut blob = encrypt(&public, plain).unwrap();
            assert_eq!(blob.len(), AAD + plain.len() + TAG);
            assert_ne!(*blob, *encrypt(&public, plain).unwrap());
            let parsed = RecipientBlob::parse(&blob).unwrap();
            assert_eq!(parsed.decrypt(&private).unwrap().as_slice(), plain);
            assert_eq!(
                parsed.decrypt(&public).unwrap_err(),
                RecipientBlobError::Key
            );
            assert_eq!(
                parsed.decrypt(&wrong).unwrap_err(),
                RecipientBlobError::Authentication
            );
            for at in [
                13,
                1581,
                1613,
                NONCE.start,
                COMMITMENT.start,
                AAD,
                blob.len() - 1,
            ] {
                blob[at] ^= 1;
                assert_eq!(
                    RecipientBlob::parse(&blob)
                        .unwrap()
                        .decrypt(&private)
                        .unwrap_err(),
                    RecipientBlobError::Authentication
                );
                blob[at] ^= 1;
            }
        }
    }
}
