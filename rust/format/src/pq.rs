// SPDX-License-Identifier: AGPL-3.0-or-later
//! ZUPT recipient keys and their authenticated encryption envelopes.
use crate::entropy::open as open_entropy;
use crate::{checksum::xxh64, invalid};
use ml_kem::{ml_kem_1024, ml_kem_768, zupt_sdk_legacy, MlKem1024, MlKem768, Seed, B32};
use sha3::{Digest, Sha3_256, Sha3_512};
use std::io::{self, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod keyfile;
#[cfg(windows)]
#[path = "pq/keyfile_windows.rs"]
pub mod keyfile;
mod native;
mod pqbox;
mod sdk;
#[cfg(feature = "full-sdk-fields")]
pub use sdk::{
    legacy_public_fingerprint, LegacySdkBlob, LegacySdkReadError, LEGACY_SDK_PUBLIC_BYTES,
};

const HEADER: usize = 8;
const CHECKSUM: usize = 8;
const ML_PUBLIC: usize = 1184;
const ML_PRIVATE: usize = 2400;
const ML_CIPHERTEXT: usize = 1088;
const X_KEY: usize = 32;
const NONCE: usize = 16;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Mode {
    /// Native key version 1, ML-KEM-768 plus X25519.
    Hybrid,
    /// Native key version 1, ML-KEM-768.
    PqOnly,
    /// Native key version 2, ML-KEM-1024 plus X25519.
    Hybrid1024,
    /// Native key version 2, ML-KEM-1024.
    PqOnly1024,
    Sdk,
    PqBox,
}

impl Mode {
    fn magic(self) -> &'static [u8] {
        match self {
            Self::Hybrid | Self::Hybrid1024 | Self::Sdk => b"ZKEY",
            Self::PqOnly | Self::PqOnly1024 => b"ZPQK",
            Self::PqBox => b"PQVVBOX1",
        }
    }

    pub fn enc_type(self) -> u8 {
        match self {
            Self::Hybrid => 2,
            Self::PqOnly => 6,
            Self::Hybrid1024 => 7,
            Self::PqOnly1024 => 8,
            Self::Sdk => 3,
            Self::PqBox => 5,
        }
    }

    fn x_len(self) -> usize {
        match self {
            Self::Hybrid | Self::Hybrid1024 | Self::Sdk | Self::PqBox => X_KEY,
            Self::PqOnly | Self::PqOnly1024 => 0,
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

    fn is_ml1024(self) -> bool {
        matches!(self, Self::Hybrid1024 | Self::PqOnly1024)
    }

    fn key_version(self) -> u8 {
        if self.is_ml1024() {
            2
        } else {
            1
        }
    }

    fn ml_public_len(self) -> usize {
        if self.is_ml1024() {
            1568
        } else {
            ML_PUBLIC
        }
    }

    fn ml_private_len(self) -> usize {
        if self.is_ml1024() {
            3168
        } else {
            ML_PRIVATE
        }
    }

    fn ct_len(self) -> usize {
        if self.is_ml1024() {
            1568
        } else {
            ML_CIPHERTEXT
        }
    }

    fn public_end(self) -> usize {
        self.header_len() + self.ml_public_len() + self.x_len()
    }

    fn file_len(self, private: bool) -> usize {
        if self == Self::PqBox && private {
            return self.header_len() + ML_PRIVATE + X_KEY;
        }
        self.public_end()
            + if private {
                self.ml_private_len() + self.x_len()
            } else {
                0
            }
            + self.checksum_len()
    }

    pub fn envelope_len(self) -> usize {
        match self {
            Self::Sdk => sdk::ENVELOPE,
            Self::PqBox => pqbox::ENVELOPE,
            _ => 1 + self.ct_len() + self.x_len() + NONCE,
        }
    }
}

/// A same-directory pair must stay distinct even if the public entry is
/// concurrently removed between the two create-new publications.
#[cfg(feature = "full-sdk-fields")]
fn ambiguous_key_names(left: &[u8], right: &[u8]) -> bool {
    if [left, right]
        .iter()
        .any(|name| name.contains(&b'~') || matches!(name.last(), Some(b' ' | b'.')))
    {
        return true;
    }
    if left.is_ascii() && right.is_ascii() {
        return left.eq_ignore_ascii_case(right);
    }
    // Unicode case folding and normalization depend on the filesystem. Distinct
    // ASCII extensions provide a separator that survives both operations.
    fn extension(name: &[u8]) -> Option<&[u8]> {
        let dot = name.iter().rposition(|&c| c == b'.')?;
        let ext = &name[dot + 1..];
        (!ext.is_empty() && ext.iter().all(u8::is_ascii_alphanumeric)).then_some(ext)
    }
    match (extension(left), extension(right)) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => true,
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

fn derive(mode: Mode, ikm: &B32, transcript: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut hash = Sha3_512::new();
    hash.update(ikm);
    hash.update(transcript);
    // The C hybrid label includes the terminating NUL in its 15-byte field.
    hash.update(match mode {
        Mode::Hybrid => b"ZUPT-HYBRID-v1\0",
        Mode::PqOnly => b"ZUPT-PQ-ONLY-v1",
        _ => {
            unreachable!("legacy SHA3 derivation requires a v1 native key")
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

    /// The easy recipient ABI requires the exact on-disk key family and role.
    #[cfg(feature = "full-sdk-fields")]
    pub fn is_hybrid1024_role(&self, private: bool) -> bool {
        self.mode == Mode::Hybrid1024 && self.bytes[5] == self.mode.role(private)
    }

    /// Expose only the validated public role of a historical full-SDK key.
    #[cfg(feature = "full-sdk-fields")]
    pub fn legacy_sdk_public_material(&self) -> Option<&[u8; LEGACY_SDK_PUBLIC_BYTES]> {
        if self.mode != Mode::Sdk || self.bytes[5] != self.mode.role(false) {
            return None;
        }
        self.bytes[self.mode.header_len()..self.mode.public_end()]
            .try_into()
            .ok()
    }

    /// Read the requested recipient family. A native 1024 selector accepts its
    /// version-1 counterpart, and `mode()` reports the suite actually loaded.
    /// A native 768 selector accepts only version 1.
    pub fn read(mut input: impl Read, mode: Mode, require_private: bool) -> io::Result<Self> {
        let mut header = [0; 9];
        let head = mode.header_len();
        input.read_exact(&mut header[..head])?;
        let mode = match (mode, header[4]) {
            (Mode::Hybrid1024, 1) => Mode::Hybrid,
            (Mode::PqOnly1024, 1) => Mode::PqOnly,
            _ => mode,
        };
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
                && header[4] == mode.key_version()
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

    fn x_public(&self) -> PublicKey {
        PublicKey::from(*x_bytes(
            &self.bytes[self.mode.header_len() + self.mode.ml_public_len()..self.mode.public_end()],
        ))
    }

    fn x_private(&self) -> StaticSecret {
        let start = self.mode.public_end() + self.mode.ml_private_len();
        StaticSecret::from(*x_bytes(&self.bytes[start..start + X_KEY]))
    }

    fn validate(&self) -> io::Result<()> {
        match self.mode {
            Mode::Hybrid1024 | Mode::PqOnly1024 => self.validate_ml::<MlKem1024>(
                ml_kem_1024::EncapsulationKey::encapsulate_deterministic,
            )?,
            Mode::Sdk => self.validate_ml::<zupt_sdk_legacy::MlKem768>(
                zupt_sdk_legacy::EncapsulationKey::encapsulate_deterministic,
            )?,
            Mode::Hybrid | Mode::PqOnly => self
                .validate_ml::<MlKem768>(ml_kem_768::EncapsulationKey::encapsulate_deterministic)?,
            Mode::PqBox => unreachable!("PQ-box uses its own key parser"),
        }
        if self.bytes[5] == self.mode.role(false) {
            if self.mode.x_len() != 0 {
                let public = self.x_public();
                if self.mode.is_ml1024() {
                    // V2 binds the wire encoding. Require the unique u-coordinate
                    // a matching private key exports, in [0, 2^255 - 19).
                    let mut prime = [0xff; X_KEY];
                    prime[0] = 0xed;
                    prime[X_KEY - 1] = 0x7f;
                    if public.as_bytes().iter().rev().ge(prime.iter().rev()) {
                        return Err(invalid("noncanonical X25519 public key"));
                    }
                }
                // Any clamped scalar maps a low-order point to the identity.
                let probe = StaticSecret::from([0; X_KEY]).diffie_hellman(&public);
                if !probe.was_contributory() {
                    return Err(invalid("non-contributory X25519 public key"));
                }
            }
            return Ok(());
        }
        if self.mode.x_len() != 0
            && PublicKey::from(&self.x_private()).as_bytes() != self.x_public().as_bytes()
        {
            return Err(invalid("inconsistent X25519 key pair"));
        }
        Ok(())
    }

    pub fn generate(mode: Mode) -> io::Result<Self> {
        if mode == Mode::PqBox {
            return pqbox::generate();
        }
        let mut entropy = open_entropy()?;
        let mut seed = Zeroizing::new(Seed::default());
        entropy.read_exact(seed.as_mut_slice())?;
        let mut bytes = Zeroizing::new(vec![0; mode.file_len(true)]);
        bytes[..4].copy_from_slice(mode.magic());
        bytes[4..6].copy_from_slice(&[mode.key_version(), mode.role(true)]);
        match mode {
            Mode::Hybrid1024 | Mode::PqOnly1024 => {
                native::write_ml_keys::<MlKem1024>(mode, &seed, &mut bytes)
            }
            Mode::Sdk => {
                native::write_ml_keys::<zupt_sdk_legacy::MlKem768>(mode, &seed, &mut bytes)
            }
            Mode::Hybrid | Mode::PqOnly => {
                native::write_ml_keys::<MlKem768>(mode, &seed, &mut bytes)
            }
            Mode::PqBox => unreachable!("PQ-box uses its own key generator"),
        }
        let start = mode.public_end();
        if mode.x_len() != 0 {
            let x_start = start + mode.ml_private_len();
            let x = &mut bytes[x_start..x_start + X_KEY];
            entropy.read_exact(x)?;
            if mode == Mode::Sdk {
                // The frozen SDK stores a clamped scalar in its private key file.
                x[0] &= 248;
                x[31] = (x[31] & 127) | 64;
            }
            let secret = StaticSecret::from(*x_bytes(x));
            bytes[start - X_KEY..start].copy_from_slice(PublicKey::from(&secret).as_bytes());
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
        self.encapsulate_native()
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
        self.decapsulate_native(envelope)
    }
}

#[cfg(test)]
mod tests;
