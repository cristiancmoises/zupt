// SPDX-License-Identifier: AGPL-3.0-or-later
//! Key schedule shared by the historical SDK recipient and password envelopes.
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use hkdf::SimpleHkdfExtract;
use hmac::SimpleHmac;
use sha3::Sha3_256;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn hkdf(salt: &[u8], inputs: &[&[u8]], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut extract = SimpleHkdfExtract::<Sha3_256>::new(Some(salt));
    for input in inputs {
        extract.input_ikm(input);
    }
    let (mut prk, _) = extract.finalize();
    // The SDK profile uses exactly one RFC 5869 expansion block. Finalize it
    // directly into guarded storage; the general expand routine retains T(1).
    let mut expand =
        <SimpleHmac<Sha3_256> as hmac::KeyInit>::new_from_slice(&prk).expect("32-byte HMAC key");
    prk.as_mut_slice().zeroize();
    for part in info {
        hmac::Mac::update(&mut expand, part);
    }
    hmac::Mac::update(&mut expand, &[1]);
    let mut output = Zeroizing::new([0; 32]);
    sha3::digest::FixedOutput::finalize_into(expand, (&mut *output).into());
    output
}

/// RFC 5869 with two expansion blocks and empty info, for the historical
/// stream key schedule: `T(1) || T(2)` where `T(2) = HMAC(PRK, T(1) || 0x02)`.
#[cfg(feature = "full-sdk-fields")]
pub(crate) fn hkdf_two_blocks(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut extract = SimpleHkdfExtract::<Sha3_256>::new(Some(salt));
    extract.input_ikm(ikm);
    let (mut prk, _) = extract.finalize();
    let block = |previous: &[u8], counter: u8, out: &mut [u8; 32]| {
        let mut expand = <SimpleHmac<Sha3_256> as hmac::KeyInit>::new_from_slice(&prk)
            .expect("32-byte HMAC key");
        hmac::Mac::update(&mut expand, previous);
        hmac::Mac::update(&mut expand, &[counter]);
        sha3::digest::FixedOutput::finalize_into(expand, out.into());
    };
    let mut output = Zeroizing::new([0; 64]);
    let mut first = Zeroizing::new([0; 32]);
    block(&[], 1, &mut first);
    block(
        &*first,
        2,
        (&mut output[32..]).try_into().expect("32-byte block"),
    );
    output[..32].copy_from_slice(&*first);
    prk.as_mut_slice().zeroize();
    output
}

pub(crate) struct WrapKeys {
    pub(crate) cipher: XChaCha20Poly1305,
    pub(crate) commitment: Zeroizing<[u8; 32]>,
}

impl WrapKeys {
    pub(crate) fn derive(inputs: &[&[u8]]) -> Self {
        let encryption = hkdf(b"ZUPTSDK-v1/aead-key", inputs, &[]);
        Self {
            cipher: XChaCha20Poly1305::new((&*encryption).into()),
            commitment: hkdf(b"ZUPTSDK-v1/key-commitment", inputs, &[]),
        }
    }
}
