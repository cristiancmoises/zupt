// SPDX-License-Identifier: AGPL-3.0-or-later
//! PQVVBOX1 keys and the type-5, 32-byte session-key wrapper.
//! The linked ZUPT 5.2.x CLI supplies FIPS 203 primitives to libpqvaptvupt.
//! The standalone 0.6.0 library uses the older matrix convention and KDF.
use super::{
    invalid, open_entropy, x_bytes, Mode, RecipientKey, ML_CIPHERTEXT, ML_PRIVATE, ML_PUBLIC, X_KEY,
};
use ctutils::CtEq;
use hmac::{Hmac, Mac};
#[allow(deprecated)] // PQVVBOX1 serializes the expanded key, including its public component.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    zupt_sdk_legacy, Seed, B32,
};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use std::io::{self, Read};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const FILE_HEADER: usize = 9;
const SIZE: usize = 1216;
const PREFIX: usize = 5;
pub(super) const ENVELOPE: usize = PREFIX + SIZE;
const MAGIC: &[u8; 16] = b"pqvaptvupt-v1\0\0\0";
const CT: std::ops::Range<usize> = 16..16 + ML_CIPHERTEXT;
const EPHEMERAL: std::ops::Range<usize> = CT.end..CT.end + X_KEY;
const NONCE: std::ops::Range<usize> = EPHEMERAL.end..EPHEMERAL.end + 16;
const TAG: std::ops::Range<usize> = NONCE.end..NONCE.end + 32;
const BODY: std::ops::Range<usize> = TAG.end..SIZE;
type Mac256 = Hmac<Sha256>;

#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum PrivateProfile {
    Fips203,
    Legacy,
}

fn private_encoding(key: &RecipientKey) -> &[u8] {
    &key.bytes[FILE_HEADER..FILE_HEADER + ML_PRIVATE]
}

fn scalar(key: &RecipientKey) -> StaticSecret {
    StaticSecret::from(*x_bytes(&key.bytes[FILE_HEADER + ML_PRIVATE..]))
}

fn public_kem(key: &RecipientKey) -> io::Result<EncapsulationKey> {
    let encoded = (&key.bytes[FILE_HEADER..FILE_HEADER + ML_PUBLIC])
        .try_into()
        .expect("PQ-box public key width");
    EncapsulationKey::new(encoded).map_err(|_| invalid("invalid PQ-box public key"))
}

fn same_secrets(a: B32, b: B32) -> bool {
    let a = Zeroizing::new(a);
    let b = Zeroizing::new(b);
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

#[allow(deprecated)]
pub(super) fn validate(key: &RecipientKey, private: bool) -> io::Result<Option<PrivateProfile>> {
    if !private {
        public_kem(key)?;
        let peer = PublicKey::from(*x_bytes(&key.bytes[FILE_HEADER + ML_PUBLIC..]));
        if !StaticSecret::from([0; X_KEY])
            .diffie_hellman(&peer)
            .was_contributory()
        {
            return Err(invalid("non-contributory PQ-box public key"));
        }
        return Ok(None);
    }
    let raw = private_encoding(key);
    let encoded = raw.try_into().expect("PQ-box expanded key width");
    let dk = DecapsulationKey::from_expanded(encoded)
        .map_err(|_| invalid("invalid PQ-box private key"))?;
    let canonical = Zeroizing::new(dk.to_expanded_bytes());
    if !bool::from(canonical.as_slice().ct_eq(raw)) {
        return Err(invalid("noncanonical PQ-box private key"));
    }
    // A private key contains both halves of its KEM pair. Identify its
    // matrix convention on import, without using unauthenticated envelope
    // data to select the algorithm or needing an RNG for existing archives.
    let mut challenge = Zeroizing::new(B32::default());
    Sha3_256::new()
        .chain_update(b"ZUPT PQ-box key consistency")
        .chain_update(raw)
        .finalize_into(&mut challenge);
    let (ct, expected) = dk.encapsulation_key().encapsulate_deterministic(&challenge);
    if same_secrets(expected, dk.decapsulate(&ct)) {
        return Ok(Some(PrivateProfile::Fips203));
    }
    let dk = zupt_sdk_legacy::DecapsulationKey::from_expanded(encoded)
        .map_err(|_| invalid("invalid legacy PQ-box private key"))?;
    let (ct, expected) = dk.encapsulation_key().encapsulate_deterministic(&challenge);
    if same_secrets(expected, dk.decapsulate(&ct)) {
        return Ok(Some(PrivateProfile::Legacy));
    }
    Err(invalid("inconsistent PQ-box key pair"))
}

#[allow(deprecated)]
pub(super) fn generate() -> io::Result<RecipientKey> {
    let mode = Mode::PqBox;
    let mut entropy = open_entropy()?;
    let mut seed = Zeroizing::new(Seed::default());
    entropy.read_exact(seed.as_mut_slice())?;
    let dk = DecapsulationKey::from_seed(*seed);
    let encoded = Zeroizing::new(dk.to_expanded_bytes());
    let mut bytes = Zeroizing::new(vec![0; mode.file_len(true)]);
    bytes[..8].copy_from_slice(mode.magic());
    bytes[8] = b'S';
    bytes[FILE_HEADER..FILE_HEADER + ML_PRIVATE].copy_from_slice(&encoded);
    let x = &mut bytes[FILE_HEADER + ML_PRIVATE..];
    entropy.read_exact(x)?;
    x[0] &= 248;
    x[31] = (x[31] & 127) | 64;
    Ok(RecipientKey {
        mode,
        bytes,
        box_secret: Some(PrivateProfile::Fips203),
    })
}

#[allow(deprecated)]
pub(super) fn public_bytes(key: &RecipientKey) -> io::Result<Vec<u8>> {
    if key.box_secret.is_none() {
        return Ok(key.bytes.to_vec());
    }
    // Both profiles embed a byte-identical encoding of the public component
    // within their expanded secret. Parsing here does no encryption.
    let encoded = private_encoding(key)
        .try_into()
        .expect("PQ-box expanded key width");
    let dk = DecapsulationKey::from_expanded(encoded)
        .map_err(|_| invalid("invalid PQ-box private key"))?;
    let mut bytes = vec![0; key.mode.file_len(false)];
    bytes[..8].copy_from_slice(key.mode.magic());
    bytes[8] = b'P';
    bytes[FILE_HEADER..FILE_HEADER + ML_PUBLIC].copy_from_slice(&dk.encapsulation_key().to_bytes());
    bytes[FILE_HEADER + ML_PUBLIC..].copy_from_slice(PublicKey::from(&scalar(key)).as_bytes());
    Ok(bytes)
}

fn mac(key: &[u8]) -> Mac256 {
    <Mac256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length")
}

fn wrap_keys(ml: &B32, x: &[u8; 32], nonce: &[u8]) -> Zeroizing<[u8; 64]> {
    // RFC 5869, exactly two SHA-256 output blocks. Keep both blocks in the
    // guarded destination and avoid an extra unguarded copy of the previous block.
    let mut extract = mac(nonce);
    Mac::update(&mut extract, ml);
    Mac::update(&mut extract, x);
    let mut prk = Zeroizing::new([0; 32]);
    sha3::digest::FixedOutput::finalize_into(extract, (&mut *prk).into());
    let mut second = mac(prk.as_slice());
    let mut first = second.clone();
    let mut keys = Zeroizing::new([0; 64]);
    let (t1, t2) = keys.split_at_mut(32);
    Mac::update(&mut first, b"pqvv-seal-v1\x01");
    sha3::digest::FixedOutput::finalize_into(first, t1.try_into().expect("first HKDF block"));
    Mac::update(&mut second, t1);
    Mac::update(&mut second, b"pqvv-seal-v1\x02");
    sha3::digest::FixedOutput::finalize_into(second, t2.try_into().expect("second HKDF block"));
    keys
}

fn crypt_body(key: &[u8], nonce: &[u8], body: &mut [u8; 32]) {
    let mut cipher =
        crate::aes_ctr::AesCtr::new(key, nonce).expect("AES-256-CTR key and IV widths");
    cipher
        .try_apply_keystream(body)
        .expect("a 32-byte body cannot exhaust the counter");
}

fn authenticate(sealed: &[u8], mac_key: &[u8]) -> Mac256 {
    let mut auth = mac(mac_key);
    Mac::update(&mut auth, &sealed[..TAG.start]);
    Mac::update(&mut auth, &sealed[BODY]);
    auth
}

fn archive_keys(session: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut keys = Zeroizing::new([0; 64]);
    for (out, label) in keys
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip([b"ZUPT-BOX-ENC-KEY", b"ZUPT-BOX-MAC-KEY"])
    {
        Sha3_256::new()
            .chain_update(session)
            .chain_update(label)
            .finalize_into(out.into());
    }
    keys
}

pub(super) fn encapsulate(key: &RecipientKey) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
    if key.box_secret.is_some() {
        return Err(invalid("public PQ-box recipient key required"));
    }
    let mut entropy = open_entropy()?;
    let mut coins = Zeroizing::new(B32::default());
    entropy.read_exact(coins.as_mut_slice())?;
    let (ct, shared) = public_kem(key)?.encapsulate_deterministic(&coins);
    let ml = Zeroizing::new(shared);
    let mut ephemeral = Zeroizing::new([0; X_KEY]);
    entropy.read_exact(&mut *ephemeral)?;
    let ephemeral = StaticSecret::from(*ephemeral);
    let peer = PublicKey::from(*x_bytes(&key.bytes[FILE_HEADER + ML_PUBLIC..]));
    let dh = ephemeral.diffie_hellman(&peer);
    if !dh.was_contributory() {
        return Err(invalid("non-contributory PQ-box public key"));
    }
    let mut envelope = vec![0; ENVELOPE];
    envelope[0] = key.mode.enc_type();
    envelope[1..PREFIX].copy_from_slice(&(SIZE as u32).to_le_bytes());
    let sealed = &mut envelope[PREFIX..];
    sealed[..MAGIC.len()].copy_from_slice(MAGIC);
    sealed[CT].copy_from_slice(&ct);
    sealed[EPHEMERAL].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
    entropy.read_exact(&mut sealed[NONCE])?;
    let wrap = wrap_keys(&ml, dh.as_bytes(), &sealed[NONCE]);
    let mut session = Zeroizing::new([0; 32]);
    entropy.read_exact(&mut *session)?;
    let archive = archive_keys(&session);
    crypt_body(&wrap[..32], &sealed[NONCE], &mut session);
    sealed[BODY].copy_from_slice(session.as_slice());
    let tag = authenticate(sealed, &wrap[32..]).finalize().into_bytes();
    sealed[TAG].copy_from_slice(&tag);
    Ok((archive, envelope))
}

#[allow(deprecated)]
pub(super) fn decapsulate(key: &RecipientKey, envelope: &[u8]) -> io::Result<Zeroizing<[u8; 64]>> {
    if envelope.len() != ENVELOPE
        || envelope[0] != key.mode.enc_type()
        || envelope[1..PREFIX] != (SIZE as u32).to_le_bytes()
    {
        return Err(invalid("invalid PQ-box envelope length or type"));
    }
    let sealed = &envelope[PREFIX..];
    if &sealed[..MAGIC.len()] != MAGIC {
        return Err(invalid("invalid PQ-box magic"));
    }
    let profile = key
        .box_secret
        .ok_or_else(|| invalid("private PQ-box recipient key required"))?;
    let encoded = private_encoding(key)
        .try_into()
        .expect("PQ-box expanded key width");
    let ct: &Ciphertext = (&sealed[CT])
        .try_into()
        .expect("PQ-box KEM ciphertext width");
    let ml = Zeroizing::new(match profile {
        PrivateProfile::Fips203 => DecapsulationKey::from_expanded(encoded)
            .map_err(|_| invalid("invalid PQ-box private key"))?
            .decapsulate(ct),
        PrivateProfile::Legacy => zupt_sdk_legacy::DecapsulationKey::from_expanded(encoded)
            .map_err(|_| invalid("invalid legacy PQ-box private key"))?
            .decapsulate(ct),
    });
    let peer = PublicKey::from(*x_bytes(&sealed[EPHEMERAL]));
    let dh = scalar(key).diffie_hellman(&peer);
    if !dh.was_contributory() {
        return Err(invalid("non-contributory PQ-box ephemeral key"));
    }
    let wrap = wrap_keys(&ml, dh.as_bytes(), &sealed[NONCE]);
    let computed: [u8; 32] = Mac::finalize(authenticate(sealed, &wrap[32..]))
        .into_bytes()
        .into();
    let tag: &[u8; 32] = sealed[TAG].try_into().expect("32-byte PQ-box tag");
    if !zupt_jasmin::mac_equal(&computed, tag) {
        return Err(crate::ArchiveError::RecipientAuthentication(
            "invalid PQ-box authentication tag",
        )
        .into());
    }
    let mut session = Zeroizing::new([0; 32]);
    session.copy_from_slice(&sealed[BODY]);
    crypt_body(&wrap[..32], &sealed[NONCE], &mut session);
    Ok(archive_keys(&session))
}

#[cfg(test)]
mod tests;
