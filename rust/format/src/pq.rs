// SPDX-License-Identifier: AGPL-3.0-or-later
//! ZUPT recipient keys and their authenticated encryption envelopes.
use crate::entropy::open as open_entropy;
use crate::{checksum::xxh64, invalid};
use ctutils::CtEq;
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Seed, B32,
};
use sha3::{Digest, Sha3_256, Sha3_512};
use std::io::{self, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod keyfile;
#[cfg(windows)]
#[path = "pq/keyfile_windows.rs"]
pub mod keyfile;
mod pqbox;
mod sdk;

const HEADER: usize = 8;
const CHECKSUM: usize = 8;
const ML_PUBLIC: usize = 1184;
const ML_PRIVATE: usize = 2400;
const ML_CIPHERTEXT: usize = 1088;
const X_KEY: usize = 32;
const NONCE: usize = 16;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Mode {
    Hybrid,
    PqOnly,
    Sdk,
    PqBox,
}

impl Mode {
    fn magic(self) -> &'static [u8] {
        match self {
            Self::Hybrid | Self::Sdk => b"ZKEY",
            Self::PqOnly => b"ZPQK",
            Self::PqBox => b"PQVVBOX1",
        }
    }

    pub fn enc_type(self) -> u8 {
        match self {
            Self::Hybrid => 2,
            Self::PqOnly => 6,
            Self::Sdk => 3,
            Self::PqBox => 5,
        }
    }

    fn x_len(self) -> usize {
        match self {
            Self::Hybrid | Self::Sdk | Self::PqBox => X_KEY,
            Self::PqOnly => 0,
        }
    }

    fn header_len(self) -> usize {
        match self {
            Self::Sdk => 6,
            Self::PqBox => 9,
            _ => HEADER,
        }
    }

    fn checksum_len(self) -> usize {
        match self {
            Self::Sdk => 32,
            Self::PqBox => 0,
            _ => CHECKSUM,
        }
    }

    fn role(self, private: bool) -> u8 {
        if self == Self::PqBox {
            if private {
                b'S'
            } else {
                b'P'
            }
        } else {
            u8::from(private) + u8::from(self == Self::Sdk)
        }
    }

    fn public_end(self) -> usize {
        self.header_len() + ML_PUBLIC + self.x_len()
    }

    fn file_len(self, private: bool) -> usize {
        if self == Self::PqBox && private {
            return self.header_len() + ML_PRIVATE + X_KEY;
        }
        self.public_end()
            + if private {
                ML_PRIVATE + self.x_len()
            } else {
                0
            }
            + self.checksum_len()
    }

    pub fn envelope_len(self) -> usize {
        match self {
            Self::Sdk => sdk::ENVELOPE,
            Self::PqBox => pqbox::ENVELOPE,
            _ => 1 + ML_CIPHERTEXT + self.x_len() + NONCE,
        }
    }
}

/// The key file is retained in one fixed-capacity, zeroizing allocation.
pub struct RecipientKey {
    mode: Mode,
    bytes: Zeroizing<Vec<u8>>,
    // PQVVBOX1 secret files predate a wire identifier for their KEM profile.
    box_secret: Option<pqbox::PrivateProfile>,
}

fn key_checksum(mode: Mode, payload: &[u8], output: &mut [u8]) {
    if mode == Mode::Sdk {
        let output = output.try_into().expect("SDK SHA3-256 key checksum");
        Sha3_256::new().chain_update(payload).finalize_into(output);
    } else {
        output.copy_from_slice(&xxh64(payload).to_le_bytes());
    }
}

fn checksum_record(mode: Mode, bytes: &mut [u8]) {
    let (payload, trailer) = bytes.split_at_mut(bytes.len() - mode.checksum_len());
    key_checksum(mode, payload, trailer);
}

fn x_bytes(bytes: &[u8]) -> &[u8; X_KEY] {
    bytes.try_into().expect("fixed-width X25519 field")
}

fn mix_x25519(ikm: &mut B32, secret: &StaticSecret, peer: &PublicKey) -> io::Result<()> {
    let shared = secret.diffie_hellman(peer);
    if !shared.was_contributory() {
        return Err(invalid("non-contributory X25519 key"));
    }
    for (byte, other) in ikm.iter_mut().zip(shared.as_bytes()) {
        *byte ^= other;
    }
    Ok(())
}

fn derive(mode: Mode, ikm: &B32, transcript: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut hash = Sha3_512::new();
    hash.update(ikm);
    hash.update(transcript);
    // The C hybrid label includes the terminating NUL in its 15-byte field.
    hash.update(match mode {
        Mode::Hybrid => b"ZUPT-HYBRID-v1\0",
        Mode::PqOnly => b"ZUPT-PQ-ONLY-v1",
        Mode::Sdk | Mode::PqBox => {
            unreachable!("sealed recipient modes derive keys from a session key")
        }
    });
    let mut keys = Zeroizing::new([0; 64]);
    hash.finalize_into((&mut *keys).into());
    keys
}

impl RecipientKey {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn read(mut input: impl Read, mode: Mode, require_private: bool) -> io::Result<Self> {
        let mut header = [0; 9];
        let head = mode.header_len();
        input.read_exact(&mut header[..head])?;
        let role = if mode == Mode::PqBox {
            header[8]
        } else {
            header[5]
        };
        let private = role == mode.role(true);
        let prefix_valid = if mode == Mode::PqBox {
            &header[..8] == mode.magic()
        } else {
            &header[..4] == mode.magic()
                && header[4] == 1
                && header[6..head].iter().all(|&b| b == 0)
        };
        if !prefix_valid
            || (!private && role != mode.role(false))
            || (require_private && !private)
            || (mode == Mode::PqBox && private != require_private)
        {
            return Err(invalid("invalid recipient key header or role"));
        }
        let mut bytes = Zeroizing::new(vec![0; mode.file_len(private)]);
        bytes[..head].copy_from_slice(&header[..head]);
        input.read_exact(&mut bytes[head..])?;
        let mut trailing = Zeroizing::new([0; 1]);
        loop {
            match input.read(trailing.as_mut()) {
                Ok(0) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
                Ok(_) => return Err(invalid("trailing recipient key data")),
            }
        }
        let mut key = Self {
            mode,
            bytes,
            box_secret: None,
        };
        if mode == Mode::PqBox {
            key.box_secret = pqbox::validate(&key, private)?;
        } else {
            let (payload, trailer) = key.bytes.split_at(key.bytes.len() - mode.checksum_len());
            let mut expected = [0; 32];
            key_checksum(mode, payload, &mut expected[..trailer.len()]);
            if &expected[..trailer.len()] != trailer {
                return Err(invalid("invalid recipient key checksum"));
            }
            key.validate()?;
        }
        Ok(key)
    }

    fn ml_public(&self) -> io::Result<EncapsulationKey> {
        let head = self.mode.header_len();
        let encoded = (&self.bytes[head..head + ML_PUBLIC])
            .try_into()
            .expect("fixed-width ML-KEM public key");
        EncapsulationKey::new(encoded).map_err(|_| invalid("invalid ML-KEM public key"))
    }

    #[allow(deprecated)] // Native v1 key files store the FIPS 203 expanded key.
    fn ml_private(&self) -> io::Result<DecapsulationKey> {
        if self.bytes[5] != self.mode.role(true) {
            return Err(invalid("private recipient key required"));
        }
        let start = self.mode.public_end();
        let encoded = (&self.bytes[start..start + ML_PRIVATE])
            .try_into()
            .expect("fixed-width expanded ML-KEM key");
        DecapsulationKey::from_expanded(encoded).map_err(|_| invalid("invalid ML-KEM private key"))
    }

    fn x_public(&self) -> PublicKey {
        PublicKey::from(*x_bytes(
            &self.bytes[self.mode.header_len() + ML_PUBLIC..self.mode.public_end()],
        ))
    }

    fn x_private(&self) -> StaticSecret {
        let start = self.mode.public_end() + ML_PRIVATE;
        StaticSecret::from(*x_bytes(&self.bytes[start..start + X_KEY]))
    }

    #[allow(deprecated)]
    fn validate(&self) -> io::Result<()> {
        use ml_kem::ExpandedKeyEncoding;
        let public = self.ml_public()?;
        if self.bytes[5] == self.mode.role(false) {
            if self.mode.x_len() != 0 {
                // Any clamped scalar maps a low-order point to the identity.
                let probe = StaticSecret::from([0; X_KEY]).diffie_hellman(&self.x_public());
                if !probe.was_contributory() {
                    return Err(invalid("non-contributory X25519 public key"));
                }
            }
            return Ok(());
        }
        let private = self.ml_private()?;
        let start = self.mode.public_end();
        let encoded = &self.bytes[start..start + ML_PRIVATE];
        let canonical = Zeroizing::new(private.to_expanded_bytes());
        if private.encapsulation_key() != &public
            || !bool::from(canonical.as_slice().ct_eq(encoded))
        {
            return Err(invalid("inconsistent ML-KEM key encoding"));
        }
        // Expanded keys do not carry the generation seed. Check that the private
        // polynomial actually decrypts for the supplied public key. This local
        // challenge and both test secrets stay private; restores need no OS RNG.
        let mut challenge = Zeroizing::new(B32::default());
        Sha3_256::new()
            .chain_update(b"ZUPT expanded key consistency")
            .chain_update(encoded)
            .finalize_into(&mut challenge);
        let (expected, actual) = if self.mode == Mode::Sdk {
            let (ct, expected) = sdk::kem_encapsulate(self, &challenge)?;
            (expected, sdk::kem_decapsulate(self, &ct)?)
        } else {
            let (ct, expected) = public.encapsulate_deterministic(&challenge);
            (
                Zeroizing::new(expected),
                Zeroizing::new(private.decapsulate(&ct)),
            )
        };
        if !bool::from(expected.as_slice().ct_eq(actual.as_slice())) {
            return Err(invalid("inconsistent ML-KEM key pair"));
        }
        if self.mode.x_len() != 0
            && PublicKey::from(&self.x_private()).as_bytes() != self.x_public().as_bytes()
        {
            return Err(invalid("inconsistent X25519 key pair"));
        }
        Ok(())
    }

    #[allow(deprecated)]
    pub fn generate(mode: Mode) -> io::Result<Self> {
        use ml_kem::ExpandedKeyEncoding;
        if mode == Mode::PqBox {
            return pqbox::generate();
        }
        let mut entropy = open_entropy()?;
        let mut seed = Zeroizing::new(Seed::default());
        entropy.read_exact(seed.as_mut_slice())?;
        let (public, expanded) = if mode == Mode::Sdk {
            let private = ml_kem::zupt_sdk_legacy::DecapsulationKey::from_seed(*seed);
            (
                private.encapsulation_key().to_bytes(),
                Zeroizing::new(private.to_expanded_bytes()),
            )
        } else {
            let private = DecapsulationKey::from_seed(*seed);
            (
                private.encapsulation_key().to_bytes(),
                Zeroizing::new(private.to_expanded_bytes()),
            )
        };
        let mut bytes = Zeroizing::new(vec![0; mode.file_len(true)]);
        bytes[..4].copy_from_slice(mode.magic());
        bytes[4..6].copy_from_slice(&[1, mode.role(true)]);
        let head = mode.header_len();
        bytes[head..head + ML_PUBLIC].copy_from_slice(&public);
        let start = mode.public_end();
        bytes[start..start + ML_PRIVATE].copy_from_slice(&expanded);
        if mode.x_len() != 0 {
            let x = &mut bytes[start + ML_PRIVATE..start + ML_PRIVATE + X_KEY];
            entropy.read_exact(x)?;
            if mode == Mode::Sdk {
                // The frozen SDK stores a clamped scalar in its private key file.
                x[0] &= 248;
                x[31] = (x[31] & 127) | 64;
            }
            let secret = StaticSecret::from(*x_bytes(x));
            bytes[head + ML_PUBLIC..start].copy_from_slice(PublicKey::from(&secret).as_bytes());
        }
        checksum_record(mode, &mut bytes);
        Ok(Self {
            mode,
            bytes,
            box_secret: None,
        })
    }

    pub fn public_bytes(&self) -> io::Result<Vec<u8>> {
        if self.mode == Mode::PqBox {
            return pqbox::public_bytes(self);
        }
        let end = self.mode.public_end();
        let mut bytes = vec![0; self.mode.file_len(false)];
        bytes[..end].copy_from_slice(&self.bytes[..end]);
        bytes[5] = self.mode.role(false);
        checksum_record(self.mode, &mut bytes);
        Ok(bytes)
    }

    pub fn write_private(&self, mut out: impl Write) -> io::Result<()> {
        let role = if self.mode == Mode::PqBox {
            self.bytes[8]
        } else {
            self.bytes[5]
        };
        if role != self.mode.role(true) {
            return Err(invalid("private recipient key required"));
        }
        out.write_all(&self.bytes)
    }

    pub(crate) fn encapsulate(&self) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
        match self.mode {
            Mode::Sdk => return sdk::encapsulate(self),
            Mode::PqBox => return pqbox::encapsulate(self),
            _ => {}
        }
        let mut entropy = open_entropy()?;
        let mut coins = Zeroizing::new(B32::default());
        entropy.read_exact(coins.as_mut_slice())?;
        let (ct, shared) = self.ml_public()?.encapsulate_deterministic(&coins);
        let mut ikm = Zeroizing::new(shared);
        let mut envelope = vec![0; self.mode.envelope_len()];
        let ct_end = 1 + ML_CIPHERTEXT;
        let nonce = envelope.len() - NONCE;
        envelope[0] = self.mode.enc_type();
        envelope[1..ct_end].copy_from_slice(&ct);
        if self.mode == Mode::Hybrid {
            let mut x = Zeroizing::new([0; X_KEY]);
            entropy.read_exact(x.as_mut())?;
            let ephemeral = StaticSecret::from(*x);
            mix_x25519(&mut ikm, &ephemeral, &self.x_public())?;
            envelope[ct_end..nonce].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
        }
        entropy.read_exact(&mut envelope[nonce..])?;
        Ok((derive(self.mode, &ikm, &envelope[1..nonce]), envelope))
    }

    pub(crate) fn decapsulate(&self, envelope: &[u8]) -> io::Result<Zeroizing<[u8; 64]>> {
        if envelope.len() != self.mode.envelope_len() || envelope[0] != self.mode.enc_type() {
            return Err(invalid("invalid recipient envelope"));
        }
        match self.mode {
            Mode::Sdk => return sdk::decapsulate(self, envelope),
            Mode::PqBox => return pqbox::decapsulate(self, envelope),
            _ => {}
        }
        let ct_end = 1 + ML_CIPHERTEXT;
        let nonce = envelope.len() - NONCE;
        let ct: &Ciphertext = envelope[1..ct_end]
            .try_into()
            .expect("fixed-width ML-KEM ciphertext");
        let mut ikm = Zeroizing::new(self.ml_private()?.decapsulate(ct));
        if self.mode == Mode::Hybrid {
            let peer = PublicKey::from(*x_bytes(&envelope[ct_end..nonce]));
            mix_x25519(&mut ikm, &self.x_private(), &peer)?;
        }
        Ok(derive(self.mode, &ikm, &envelope[1..nonce]))
    }
}

#[cfg(test)]
mod tests;
