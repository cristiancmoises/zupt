// SPDX-License-Identifier: AGPL-3.0-or-later
//! Frozen libvuptsdk 2.1.5 easy-encrypt profile. Its historical KEM uses a
//! different matrix convention and shared-secret derivation from FIPS 203.
use super::{invalid, open_entropy, x_bytes, RecipientKey, ML_CIPHERTEXT, ML_PRIVATE, ML_PUBLIC};
use crate::sdk_crypto::{hkdf, WrapKeys};
use chacha20poly1305::AeadInOut;
use ctutils::CtEq;
use ml_kem::{
    kem::Decapsulate,
    zupt_sdk_legacy::{Ciphertext, DecapsulationKey, EncapsulationKey},
    B32,
};
use sha3::{Digest, Sha3_256};
use std::io::{self, Read};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

#[cfg(feature = "full-sdk-fields")]
mod reader;
#[cfg(feature = "full-sdk-fields")]
pub use reader::{LegacySdkBlob, LegacySdkReadError};

const PREFIX: usize = 9;
const SDK_HEADER: usize = 1408;
const WRAPPED: usize = 32;
const TAG: usize = 16;
const SDK_BLOB: usize = 4 + SDK_HEADER + WRAPPED + TAG;
pub(super) const ENVELOPE: usize = 5 + SDK_BLOB;
const SUITE: &[u8; 8] = b"ZSDK\x02\x01\x01\x00";
const FINGERPRINT: std::ops::Range<usize> = 8..40;
const NONCE: std::ops::Range<usize> = 40..64;
const CT: std::ops::Range<usize> = 64..64 + ML_CIPHERTEXT;
const RESERVED: std::ops::Range<usize> = 1152..1248;
const EPHEMERAL: std::ops::Range<usize> = 1248..1280;
const COMMITMENT: std::ops::Range<usize> = 1280..1312;
const CONTEXT: std::ops::Range<usize> = 1312..1408;
/// Version 1 recipient headers end before the context block.
#[cfg(feature = "full-sdk-fields")]
const SDK_HEADER_V1: usize = 1312;
#[cfg(feature = "full-sdk-fields")]
const SUITE_V1: &[u8; 8] = b"ZSDK\x01\x01\x01\x00";

pub(super) fn kem_encapsulate(
    key: &RecipientKey,
    coins: &B32,
) -> io::Result<(Ciphertext, Zeroizing<B32>)> {
    let start = key.mode.header_len();
    let encoded = (&key.bytes[start..start + ML_PUBLIC])
        .try_into()
        .expect("SDK KEM public key length");
    let public =
        EncapsulationKey::new(encoded).map_err(|_| invalid("invalid SDK KEM public key"))?;
    let (ct, shared) = public.encapsulate_deterministic(coins);
    Ok((ct, Zeroizing::new(shared)))
}

#[allow(deprecated)] // The SDK stores the 2400-byte expanded secret.
pub(super) fn kem_decapsulate(key: &RecipientKey, ct: &Ciphertext) -> io::Result<Zeroizing<B32>> {
    if key.bytes[5] != key.mode.role(true) {
        return Err(invalid("private SDK recipient key required"));
    }
    let start = key.mode.public_end();
    let encoded = (&key.bytes[start..start + ML_PRIVATE])
        .try_into()
        .expect("SDK KEM private key length");
    let private = DecapsulationKey::from_expanded(encoded)
        .map_err(|_| invalid("invalid SDK KEM private key"))?;
    Ok(Zeroizing::new(private.decapsulate(ct)))
}

/// Raw public material serialized by the historical full SDK.
pub const LEGACY_SDK_PUBLIC_BYTES: usize = ML_PUBLIC + super::X_KEY;

/// Domain-separated identity of the historical public key serialization.
pub fn legacy_public_fingerprint(raw: &[u8; LEGACY_SDK_PUBLIC_BYTES]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(b"ZUPTSDK-v1/pubkey-fingerprint")
        .chain_update(raw)
        .finalize()
        .into()
}

/// The 2.0.3 runtime hashes `[1, 2, aead, forward-secrecy flag]` and the
/// caller's associated data into this context. The flag changes only this
/// domain separation; no additional key agreement takes place.
fn recipient_context(key: &RecipientKey, flag: u8, aad: &[u8]) -> [u8; 96] {
    let mut suite = [0; 64];
    suite[..23].copy_from_slice(b"ZUPTSDK-v2/hpke-context");
    suite[23..27].copy_from_slice(&[1, 2, 1, flag]);
    let mut context = [0; 96];
    context[..32].copy_from_slice(&Sha3_256::digest(suite));
    let public = &key.bytes[key.mode.header_len()..key.mode.public_end()];
    context[32..64].copy_from_slice(&legacy_public_fingerprint(
        public
            .try_into()
            .expect("fixed historical recipient public key length"),
    ));
    context[64..].copy_from_slice(&Sha3_256::digest(aad));
    context
}

fn wrap_keys(
    ml_secret: &B32,
    x_secret: &SharedSecret,
    header: &[u8],
    context: &[u8; 96],
) -> io::Result<WrapKeys> {
    if !x_secret.was_contributory() {
        return Err(invalid("non-contributory SDK X25519 key"));
    }
    let hybrid = hkdf(
        b"ZUPTSDK-v1/kem-hybrid",
        &[ml_secret.as_slice(), x_secret.as_bytes()],
        &[&header[CT], &header[EPHEMERAL]],
    );
    Ok(WrapKeys::derive(&[hybrid.as_slice(), context.as_slice()]))
}

pub(super) fn encapsulate(key: &RecipientKey) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
    encapsulate_with(key, 0, &[])
}

/// Archives always use flag 0 without associated data. Tests also build the
/// flagged, data-bound buffer envelopes that the 2.0.3 runtime wrote.
fn encapsulate_with(
    key: &RecipientKey,
    flag: u8,
    aad: &[u8],
) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
    let mut entropy = open_entropy()?;
    let mut coins = Zeroizing::new(B32::default());
    entropy.read_exact(coins.as_mut_slice())?;
    let (ct, shared) = kem_encapsulate(key, &coins)?;
    let mut x = Zeroizing::new([0; 32]);
    entropy.read_exact(&mut *x)?;
    let ephemeral = StaticSecret::from(*x);
    let peer = ephemeral.diffie_hellman(&key.x_public());

    let mut envelope = vec![0; ENVELOPE];
    envelope[0] = key.mode.enc_type();
    envelope[1..5].copy_from_slice(&(SDK_BLOB as u32).to_le_bytes());
    envelope[5..PREFIX].copy_from_slice(&(SDK_HEADER as u32).to_le_bytes());
    let (header, out) = envelope[PREFIX..].split_at_mut(SDK_HEADER);
    header[..8].copy_from_slice(SUITE);
    header[7] = flag;
    let context = recipient_context(key, flag, aad);
    header[FINGERPRINT].copy_from_slice(&context[32..64]);
    entropy.read_exact(&mut header[NONCE])?;
    header[CT].copy_from_slice(&ct);
    header[EPHEMERAL].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
    header[CONTEXT].copy_from_slice(&context);
    let wrap = wrap_keys(&shared, &peer, header, &context)?;
    header[COMMITMENT].copy_from_slice(wrap.commitment.as_slice());
    let mut session = Zeroizing::new([0; WRAPPED]);
    entropy.read_exact(&mut *session)?;
    let archive = crate::password::sdk_archive_keys(&session);
    let nonce = (&header[NONCE]).try_into().expect("SDK nonce length");
    let tag = wrap
        .cipher
        .encrypt_inout_detached(
            nonce,
            &[aad, &*header].concat(),
            session.as_mut_slice().into(),
        )
        .map_err(|_| invalid("SDK session encryption failed"))?;
    out[..WRAPPED].copy_from_slice(session.as_slice());
    out[WRAPPED..].copy_from_slice(&tag);
    Ok((archive, envelope))
}

// The archive and easy SDK share the same authenticated v2 recipient header.
fn reader_keys(key: &RecipientKey, header: &[u8]) -> io::Result<WrapKeys> {
    if &header[..8] != SUITE {
        return Err(envelope_error());
    }
    sdk_reader_keys(key, header, &[]).map_err(|err| match err {
        SdkKeyError::Envelope | SdkKeyError::Commitment => envelope_error(),
        SdkKeyError::Key(err) => err,
    })
}

fn envelope_error() -> io::Error {
    crate::ArchiveError::RecipientAuthentication("invalid SDK recipient envelope").into()
}

/// Failure classes the 2.0.3 runtime reports as -7 and -8 respectively.
pub(super) enum SdkKeyError {
    Envelope,
    Commitment,
    Key(io::Error),
}

/// Buffer envelopes may also carry the forward-secrecy flag and caller data.
/// Archive recipients stay on the fixed suite through `reader_keys`.
fn sdk_reader_keys(key: &RecipientKey, header: &[u8], aad: &[u8]) -> Result<WrapKeys, SdkKeyError> {
    let flag = header[7];
    if header[..7] != SUITE[..7] {
        return Err(SdkKeyError::Envelope);
    }
    if flag > 1 {
        return Err(SdkKeyError::Commitment);
    }
    let context = recipient_context(key, flag, aad);
    if header[RESERVED].iter().any(|&x| x != 0) || header[FINGERPRINT] != context[32..64] {
        return Err(SdkKeyError::Envelope);
    }
    if header[CONTEXT] != context {
        return Err(SdkKeyError::Commitment);
    }
    let ct = (&header[CT]).try_into().expect("SDK KEM ciphertext length");
    let shared = kem_decapsulate(key, ct).map_err(SdkKeyError::Key)?;
    let peer = PublicKey::from(*x_bytes(&header[EPHEMERAL]));
    let dh = key.x_private().diffie_hellman(&peer);
    let wrap = wrap_keys(&shared, &dh, header, &context).map_err(|_| SdkKeyError::Envelope)?;
    if !bool::from(wrap.commitment.as_slice().ct_eq(&header[COMMITMENT])) {
        return Err(SdkKeyError::Commitment);
    }
    Ok(wrap)
}

/// The AEAD covers the caller's associated data followed by the header.
/// Test-only version 1 writer; the preview never writes ML-KEM-768 data.
#[cfg(all(test, feature = "full-sdk-fields"))]
fn seal_v1(
    key: &RecipientKey,
    aad: &[u8],
    plain: &[u8],
    reserved: u8,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut entropy = open_entropy()?;
    let mut coins = Zeroizing::new(B32::default());
    entropy.read_exact(coins.as_mut_slice())?;
    let (ct, shared) = kem_encapsulate(key, &coins)?;
    let mut x = Zeroizing::new([0; 32]);
    entropy.read_exact(&mut *x)?;
    let ephemeral = StaticSecret::from(*x);
    let dh = ephemeral.diffie_hellman(&key.x_public());
    let mut header = vec![0; SDK_HEADER_V1];
    header[..8].copy_from_slice(SUITE_V1);
    header[RESERVED].fill(reserved);
    let public = &key.bytes[key.mode.header_len()..key.mode.public_end()];
    header[FINGERPRINT].copy_from_slice(&legacy_public_fingerprint(public.try_into().unwrap()));
    entropy.read_exact(&mut header[NONCE])?;
    header[CT].copy_from_slice(&ct);
    header[EPHEMERAL].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
    let hybrid = hkdf(
        b"ZUPTSDK-v1/kem-hybrid",
        &[shared.as_slice(), dh.as_bytes()],
        &[&header[CT], &header[EPHEMERAL]],
    );
    let wrap = WrapKeys::derive(&[hybrid.as_slice()]);
    header[COMMITMENT].copy_from_slice(wrap.commitment.as_slice());
    let mut sealed = plain.to_vec();
    let nonce = (&header[NONCE]).try_into().unwrap();
    let tag = wrap
        .cipher
        .encrypt_inout_detached(
            nonce,
            &[aad, &header].concat(),
            sealed.as_mut_slice().into(),
        )
        .map_err(|_| invalid("test v1 sealing failed"))?;
    sealed.extend_from_slice(&tag);
    Ok((header, sealed))
}

/// Version 1 has no context block: the hybrid secret alone keys the AEAD.
/// Associated data enters only the AEAD, never the key commitment.
#[cfg(feature = "full-sdk-fields")]
fn sdk_v1_reader_keys(key: &RecipientKey, header: &[u8]) -> Result<WrapKeys, SdkKeyError> {
    if header.len() != SDK_HEADER_V1 || &header[..8] != SUITE_V1 {
        return Err(SdkKeyError::Envelope);
    }
    let public = &key.bytes[key.mode.header_len()..key.mode.public_end()];
    let fingerprint = legacy_public_fingerprint(
        public
            .try_into()
            .expect("fixed historical recipient public key length"),
    );
    // The 2.0.3 version 1 writer left uninitialized heap bytes, including
    // process addresses, in the reserved range. They are not checked, but the
    // AEAD still authenticates them as part of the header.
    if header[FINGERPRINT] != fingerprint {
        return Err(SdkKeyError::Envelope);
    }
    let ct = (&header[CT]).try_into().expect("SDK KEM ciphertext length");
    let shared = kem_decapsulate(key, ct).map_err(SdkKeyError::Key)?;
    let peer = PublicKey::from(*x_bytes(&header[EPHEMERAL]));
    let dh = key.x_private().diffie_hellman(&peer);
    if !dh.was_contributory() {
        return Err(SdkKeyError::Envelope);
    }
    let hybrid = hkdf(
        b"ZUPTSDK-v1/kem-hybrid",
        &[shared.as_slice(), dh.as_bytes()],
        &[&header[CT], &header[EPHEMERAL]],
    );
    let wrap = WrapKeys::derive(&[hybrid.as_slice()]);
    if !bool::from(wrap.commitment.as_slice().ct_eq(&header[COMMITMENT])) {
        return Err(SdkKeyError::Commitment);
    }
    Ok(wrap)
}

fn open_payload(
    wrap: &WrapKeys,
    header: &[u8],
    aad: &[u8],
    sealed: &[u8],
    plain: &mut [u8],
) -> io::Result<()> {
    // Both callers validate the fixed tag length and the plaintext length first.
    let mut associated = Vec::new();
    associated
        .try_reserve_exact(aad.len() + header.len())
        .map_err(|_| invalid("SDK associated data allocation failed"))?;
    associated.extend_from_slice(aad);
    associated.extend_from_slice(header);
    let (ciphertext, tag) = sealed.split_at(plain.len());
    let nonce = (&header[NONCE]).try_into().expect("fixed SDK nonce");
    let input_output = chacha20poly1305::aead::inout::InOutBuf::new(ciphertext, plain)
        .expect("equal SDK buffer lengths");
    wrap.cipher
        .decrypt_inout_detached(
            nonce,
            &associated,
            input_output,
            tag.try_into().expect("fixed SDK tag"),
        )
        .map_err(|_| {
            crate::ArchiveError::RecipientAuthentication("invalid SDK recipient envelope").into()
        })
}

pub(super) fn decapsulate(key: &RecipientKey, envelope: &[u8]) -> io::Result<Zeroizing<[u8; 64]>> {
    if envelope.len() != ENVELOPE
        || envelope[0] != key.mode.enc_type()
        || envelope[1..5] != (SDK_BLOB as u32).to_le_bytes()
        || envelope[5..PREFIX] != (SDK_HEADER as u32).to_le_bytes()
    {
        return Err(invalid("invalid SDK recipient envelope length or type"));
    }
    let (header, sealed) = envelope[PREFIX..].split_at(SDK_HEADER);
    let wrap = reader_keys(key, header)?;
    let mut session = Zeroizing::new([0; WRAPPED]);
    open_payload(&wrap, header, &[], sealed, session.as_mut_slice())?;
    Ok(crate::password::sdk_archive_keys(&session))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::pq::Mode;

    #[test]
    fn hkdf_matches_python_hmac_sha3_256() {
        let left: [u8; 32] = std::array::from_fn(|n| n as u8);
        let right: [u8; 32] = std::array::from_fn(|n| n as u8 + 32);
        let key = hkdf(
            b"ZUPTSDK-v1/kem-hybrid",
            &[&left, &right],
            &[b"ciphertext", b"ephemeral"],
        );
        assert_eq!(
            *key,
            [
                0xb6, 0xe6, 0xb0, 0xa1, 0x70, 0xb6, 0xaa, 0x90, 0x91, 0x88, 0xc3, 0xdc, 0x7b, 0xbf,
                0xf1, 0x9e, 0x7e, 0x5d, 0x32, 0xce, 0x1d, 0x78, 0x8c, 0xb8, 0xe3, 0x47, 0x35, 0xb0,
                0xc3, 0xeb, 0xfb, 0xba
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn sdk_roles_and_authenticated_fields_are_checked() {
        let key = RecipientKey::generate(Mode::Sdk).unwrap();
        let private_scalar = &key.bytes[key.mode.public_end() + ML_PRIVATE..][..32];
        assert_eq!(private_scalar[0] & 7, 0);
        assert_eq!(private_scalar[31] & 192, 64);
        let public = key.public_bytes().unwrap();
        assert_eq!(public.len(), 1254);
        assert_eq!(key.bytes.len(), 3686);
        assert_eq!(&public[..6], b"ZKEY\x01\x01");
        assert_eq!(&key.bytes[..6], b"ZKEY\x01\x02");
        assert!(RecipientKey::read(public.as_slice(), Mode::Hybrid, false).is_err());
        assert!(RecipientKey::read(public.as_slice(), Mode::Sdk, true).is_err());
        let public = RecipientKey::read(public.as_slice(), Mode::Sdk, false).unwrap();
        let private = RecipientKey::read(key.bytes.as_slice(), Mode::Sdk, true).unwrap();
        let (archive, envelope) = public.encapsulate().unwrap();
        assert!(bool::from(
            archive
                .as_slice()
                .ct_eq(private.decapsulate(&envelope).unwrap().as_slice())
        ));
        for index in [
            0,
            1,
            5,
            PREFIX,
            PREFIX + 4,
            PREFIX + 5,
            PREFIX + 6,
            PREFIX + 7,
            PREFIX + FINGERPRINT.start,
            PREFIX + NONCE.start,
            PREFIX + CT.start,
            PREFIX + RESERVED.start,
            PREFIX + EPHEMERAL.start,
            PREFIX + COMMITMENT.start,
            PREFIX + CONTEXT.start,
            PREFIX + SDK_HEADER,
            ENVELOPE - 1,
        ] {
            let mut corrupted = envelope.clone();
            corrupted[index] ^= 1;
            assert!(
                private.decapsulate(&corrupted).is_err(),
                "accepted modified byte at {index}"
            );
        }
        assert!(private.decapsulate(&envelope[..ENVELOPE - 1]).is_err());
    }
}
