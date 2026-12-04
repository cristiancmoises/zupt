// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native recipient KEM operations. External SDK and PQ-box envelopes have their own transcripts.
use super::{derive, invalid, open_entropy, x_bytes, Mode, RecipientKey, NONCE, X_KEY};
use ctutils::CtEq;
use hmac::{Hmac, KeyInit, Mac};
#[allow(deprecated)] // The wire formats contain FIPS 203 expanded keys.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    array::sizes::{U32, U64},
    kem::{Ciphertext, Decapsulate, Decapsulator, FromSeed, Kem, KeyExport, TryKeyInit},
    ml_kem_1024, ml_kem_768, MlKem1024, MlKem768, Seed, B32,
};
use sha2::Sha512;
use sha3::{Digest, Sha3_256};
use std::io::{self, Read};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

#[allow(deprecated)]
pub(super) fn write_ml_keys<K>(mode: Mode, seed: &Seed, bytes: &mut [u8])
where
    K: FromSeed<SeedSize = U64>,
    K::DecapsulationKey: ExpandedKeyEncoding,
{
    let (private, public) = K::from_seed(seed);
    let head = mode.header_len();
    bytes[head..head + mode.ml_public_len()].copy_from_slice(&public.to_bytes());
    let start = mode.public_end();
    bytes[start..start + mode.ml_private_len()]
        .copy_from_slice(&Zeroizing::new(private.to_expanded_bytes()));
}

type EncapsulateWithCoins<K> = fn(&<K as Kem>::EncapsulationKey, &B32) -> (Ciphertext<K>, B32);

impl RecipientKey {
    fn ml_public<K: Kem>(&self) -> io::Result<K::EncapsulationKey> {
        let head = self.mode.header_len();
        K::EncapsulationKey::new_from_slice(&self.bytes[head..head + self.mode.ml_public_len()])
            .map_err(|_| invalid("invalid ML-KEM public key"))
    }

    fn expanded_bytes(&self) -> io::Result<&[u8]> {
        if self.bytes[5] != self.mode.role(true) {
            return Err(invalid("private recipient key required"));
        }
        let start = self.mode.public_end();
        Ok(&self.bytes[start..start + self.mode.ml_private_len()])
    }

    #[allow(deprecated)]
    fn ml_private<K: Kem>(&self) -> io::Result<K::DecapsulationKey>
    where
        K::DecapsulationKey: ExpandedKeyEncoding,
    {
        let encoded = self
            .expanded_bytes()?
            .try_into()
            .map_err(|_| invalid("invalid ML-KEM private key length"))?;
        K::DecapsulationKey::from_expanded_bytes(encoded)
            .map_err(|_| invalid("invalid ML-KEM private key"))
    }

    #[allow(deprecated)]
    pub(super) fn validate_ml<K>(&self, encapsulate: EncapsulateWithCoins<K>) -> io::Result<()>
    where
        K: Kem<SharedKeySize = U32>,
        K::DecapsulationKey: ExpandedKeyEncoding + Decapsulate,
    {
        let public = self.ml_public::<K>()?;
        if self.bytes[5] == self.mode.role(false) {
            return Ok(());
        }
        let encoded = self.expanded_bytes()?;
        let private = self.ml_private::<K>()?;
        let canonical = Zeroizing::new(private.to_expanded_bytes());
        if private.encapsulation_key() != &public
            || !bool::from(canonical.as_slice().ct_eq(encoded))
        {
            return Err(invalid("inconsistent ML-KEM key encoding"));
        }
        // Expanded keys lack a generation seed. Check the private polynomial with
        // a private deterministic challenge so restores do not need OS entropy.
        let mut challenge = Zeroizing::new(B32::default());
        Sha3_256::new()
            .chain_update(b"ZUPT expanded key consistency")
            .chain_update(encoded)
            .finalize_into(&mut challenge);
        let (ct, expected) = encapsulate(&public, &challenge);
        let expected = Zeroizing::new(expected);
        let actual = Zeroizing::new(private.decapsulate(&ct));
        if !bool::from(expected.as_slice().ct_eq(actual.as_slice())) {
            return Err(invalid("inconsistent ML-KEM key pair"));
        }
        Ok(())
    }

    fn encapsulate_ml<K: Kem>(
        &self,
        coins: &B32,
        output: &mut [u8],
        encapsulate: EncapsulateWithCoins<K>,
    ) -> io::Result<Zeroizing<B32>> {
        let (ct, secret) = encapsulate(&self.ml_public::<K>()?, coins);
        output.copy_from_slice(&ct);
        Ok(Zeroizing::new(secret))
    }

    pub(super) fn encapsulate_native(&self) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
        let mut entropy = open_entropy()?;
        let mut coins = Zeroizing::new(B32::default());
        entropy.read_exact(coins.as_mut_slice())?;
        let mut envelope = vec![0; self.mode.envelope_len()];
        envelope[0] = self.mode.enc_type();
        let ct_end = 1 + self.mode.ct_len();
        let nonce = envelope.len() - NONCE;
        let ct = &mut envelope[1..ct_end];
        let ml_secret = if self.mode.is_ml1024() {
            self.encapsulate_ml::<MlKem1024>(
                &coins,
                ct,
                ml_kem_1024::EncapsulationKey::encapsulate_deterministic,
            )?
        } else {
            self.encapsulate_ml::<MlKem768>(
                &coins,
                ct,
                ml_kem_768::EncapsulationKey::encapsulate_deterministic,
            )?
        };
        let dh = if self.mode.x_len() != 0 {
            let mut x = Zeroizing::new([0; X_KEY]);
            entropy.read_exact(x.as_mut())?;
            let ephemeral = StaticSecret::from(*x);
            envelope[ct_end..nonce].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
            Some(ephemeral.diffie_hellman(&self.x_public()))
        } else {
            None
        };
        entropy.read_exact(&mut envelope[nonce..])?;
        Ok((self.native_keys(ml_secret, dh, &envelope)?, envelope))
    }

    pub(super) fn decapsulate_native(&self, envelope: &[u8]) -> io::Result<Zeroizing<[u8; 64]>> {
        let ct_end = 1 + self.mode.ct_len();
        let nonce = envelope.len() - NONCE;
        let ct = &envelope[1..ct_end];
        let secret = if self.mode.is_ml1024() {
            self.ml_private::<MlKem1024>()?.decapsulate_slice(ct)
        } else {
            self.ml_private::<MlKem768>()?.decapsulate_slice(ct)
        }
        .map_err(|_| invalid("invalid ML-KEM ciphertext length"))?;
        let ml_secret = Zeroizing::new(secret);
        let dh = if self.mode.x_len() != 0 {
            let peer = PublicKey::from(*x_bytes(&envelope[ct_end..nonce]));
            Some(self.x_private().diffie_hellman(&peer))
        } else {
            None
        };
        self.native_keys(ml_secret, dh, envelope)
    }

    fn native_keys(
        &self,
        mut ml_secret: Zeroizing<B32>,
        dh: Option<SharedSecret>,
        envelope: &[u8],
    ) -> io::Result<Zeroizing<[u8; 64]>> {
        if dh.as_ref().is_some_and(|secret| !secret.was_contributory()) {
            return Err(invalid("non-contributory X25519 key"));
        }
        if self.mode.is_ml1024() {
            let public = &self.bytes[self.mode.header_len()..self.mode.public_end()];
            return Ok(derive_v2(&ml_secret, dh.as_ref(), envelope, public));
        }
        if let Some(dh) = dh {
            for (byte, other) in ml_secret.iter_mut().zip(dh.as_bytes()) {
                *byte ^= other;
            }
        }
        Ok(derive(
            self.mode,
            &ml_secret,
            &envelope[1..envelope.len() - NONCE],
        ))
    }
}

/// ZUPT v2 uses RFC 5869 HKDF-SHA-512. Extract consumes the 32-byte ML-KEM
/// secret followed, for suite 7, by the 32-byte X25519 secret. Expand's info
/// is the complete envelope (including suite and nonce) followed by the raw
/// recipient ML-KEM and optional X25519 public keys, all fixed-width by suite.
/// Its single 64-byte output block supplies the AES and HMAC keys in order.
fn derive_v2(
    ml_secret: &B32,
    dh: Option<&SharedSecret>,
    envelope: &[u8],
    public: &[u8],
) -> Zeroizing<[u8; 64]> {
    let mut extract = hkdf::HkdfExtract::<Sha512>::new(Some(b"ZUPT-ML-KEM-1024-v2"));
    extract.input_ikm(ml_secret.as_slice());
    if let Some(dh) = dh {
        extract.input_ikm(dh.as_bytes());
    }
    let (mut prk, _) = extract.finalize();
    let mut expand = Hmac::<Sha512>::new_from_slice(&prk).expect("64-byte HKDF pseudorandom key");
    prk.as_mut_slice().zeroize();
    // Write T(1) directly into the guarded result, avoiding an extra secret copy.
    Mac::update(&mut expand, envelope);
    Mac::update(&mut expand, public);
    Mac::update(&mut expand, &[1]);
    let mut output = Zeroizing::new([0; 64]);
    sha2::digest::FixedOutput::finalize_into(expand, (&mut *output).into());
    output
}
