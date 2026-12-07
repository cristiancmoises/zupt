// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authenticated archive keys from bounded password KDFs or native PQ recipients.
use crate::{checksum::xxh64, invalid, read_wire};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::io::{self, Read, Seek, SeekFrom};
use zeroize::Zeroizing;

pub(crate) mod argon2;
mod block;
mod encrypt;
mod legacy_disk;
mod reader;
pub(crate) mod v17;
pub use block::BlockHeader;
pub(crate) use encrypt::Encryption;
pub use encrypt::PasswordKdf;
pub(crate) use legacy_disk::visit_legacy_disk;

const MAX_ITERATIONS: u32 = 100_000_000;

/// Work limits checked before processing unauthenticated KDF parameters.
/// Set either Argon2 field to zero to disable that KDF. Argon2's memory budget
/// covers its workspace; ordinary reader buffers and process overhead are extra.
#[derive(Clone, Copy)]
pub struct KdfLimits {
    pub pbkdf2_iterations: u32,
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
}

impl KdfLimits {
    /// Current C profiles: PBKDF2 600,000 rounds or Argon2id 256 MiB / 3 passes.
    pub const STANDARD: Self = Self {
        pbkdf2_iterations: 600_000,
        argon2_memory_kib: 262_144,
        argon2_iterations: 3,
    };
}

fn derive(
    password: &[u8],
    salt: &[u8; 32],
    iterations: u32,
    budget: u32,
) -> io::Result<Zeroizing<[u8; 64]>> {
    if iterations == 0 || iterations > MAX_ITERATIONS || iterations > budget {
        return Err(invalid("PBKDF2 iterations exceed permitted range"));
    }
    let mut material = Zeroizing::new([0; 64]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, material.as_mut());
    Ok(material)
}

/// Domain separation shared by SDK recipient sessions and SDK Argon2 passwords.
pub(crate) fn sdk_archive_keys(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    use sha3::{Digest, Sha3_256};
    let mut keys = Zeroizing::new([0; 64]);
    for (output, label) in keys
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip([b"ZUPT-SDK-ENC-KEY", b"ZUPT-SDK-MAC-KEY"])
    {
        let hash = Zeroizing::new(
            Sha3_256::new()
                .chain_update(seed)
                .chain_update(label)
                .finalize(),
        );
        output.copy_from_slice(&hash);
    }
    keys
}

/// Authenticate only the fixed archive metadata with a PBKDF2 password.
/// Success does not verify encrypted INDEX, COMMENT or DATA blocks.
///
/// max_iterations is the caller's CPU-work limit for the untrusted KDF
/// parameter. Current C writers use 600,000 iterations. Keys and intermediate
/// hash state are wiped on drop. The caller owns and must protect the password.
pub fn authenticate_metadata(
    input: &mut (impl Read + Seek),
    password: &[u8],
    max_iterations: u32,
) -> io::Result<()> {
    authenticate(input, password, max_iterations).map(drop)
}

/// Keys whose archive header and footer have passed authentication.
/// Key material is wiped on drop and is never exposed through Debug or accessors.
pub struct PasswordKeyring(EncryptedBlocks);

impl PasswordKeyring {
    /// Transfer the block keys without granting the recipient a metadata-authentication claim.
    pub fn into_blocks(self) -> EncryptedBlocks {
        self.0
    }

    /// Fixed metadata whose header and footer passed HMAC verification.
    pub fn metadata(&self) -> &crate::UnverifiedMetadata {
        &self.0.metadata
    }
}
impl std::ops::Deref for PasswordKeyring {
    type Target = EncryptedBlocks;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Keys for verifying encrypted blocks. A trusted legacy source can lack a
/// header/footer authenticator. This type alone makes no metadata trust claim.
/// Instances can only come from the strict reader or the explicit legacy API.
pub struct EncryptedBlocks {
    keys: Zeroizing<[u8; 64]>,
    flags: u32,
    pub(crate) metadata: crate::UnverifiedMetadata,
    pub(crate) body_start: u64,
}

/// Authenticate PBKDF2 metadata with the supplied CPU budget. Argon2id stays
/// disabled; use `authenticate_with_limits` to opt into its memory cost.
pub fn authenticate(
    input: &mut (impl Read + Seek),
    password: &[u8],
    max_iterations: u32,
) -> io::Result<PasswordKeyring> {
    authenticate_with_limits(
        input,
        password,
        KdfLimits {
            pbkdf2_iterations: max_iterations,
            argon2_memory_kib: 0,
            argon2_iterations: 0,
        },
    )
}

/// Authenticate fixed metadata before permitting block decoding. Unknown KDF
/// profiles and costs exceeding the caller's limits are rejected before KDF
/// allocation. Argon2id uses the C MODERATE profile, including legacy headers.
pub fn authenticate_with_limits(
    input: &mut (impl Read + Seek),
    password: &[u8],
    limits: KdfLimits,
) -> io::Result<PasswordKeyring> {
    validate_password(password)?;
    authenticate_envelope(input, None, |envelope| {
        password_keys(password, limits, envelope)
    })
}

fn validate_password(password: &[u8]) -> io::Result<()> {
    if password.is_empty() || password.len() > 255 || password.contains(&0) {
        return Err(invalid("password must contain 1 to 255 non-NUL bytes"));
    }
    Ok(())
}

fn password_keys(
    password: &[u8],
    limits: KdfLimits,
    envelope: &[u8],
) -> io::Result<Zeroizing<[u8; 64]>> {
    Ok(match (envelope[0], envelope.len()) {
        (1, 53) => derive(
            password,
            envelope[1..33].try_into().unwrap(),
            u32::from_le_bytes(envelope[49..53].try_into().unwrap()),
            limits.pbkdf2_iterations,
        )?,
        (4, 33 | 34) => {
            if envelope.len() == 34 && !matches!(envelope[33], 0 | 1) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported Argon2id profile",
                ));
            }
            argon2::derive(password, &envelope[1..17], limits)?
        }
        _ => return Err(invalid("unsupported password envelope")),
    })
}

/// Authenticate a supported recipient archive with a validated private key.
/// Metadata authentication completes before INDEX/COMMENT/DATA can be decoded.
pub fn authenticate_recipient(
    input: &mut (impl Read + Seek),
    recipient: &crate::pq::RecipientKey,
) -> io::Result<PasswordKeyring> {
    authenticate_envelope(input, Some(recipient.mode()), |envelope| {
        recipient.decapsulate(envelope)
    })
}

fn authenticate_envelope(
    input: &mut (impl Read + Seek),
    recipient: Option<crate::pq::Mode>,
    derive: impl FnOnce(&[u8]) -> io::Result<Zeroizing<[u8; 64]>>,
) -> io::Result<PasswordKeyring> {
    let wire = read_wire(input)?;
    let tag = wire
        .integrity_trailer
        .ok_or_else(|| invalid("missing authentication trailer"))?;
    let blocks = read_envelope(input, &wire, recipient, derive)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&blocks.keys[32..])
        .map_err(|_| invalid("invalid MAC key"))?;
    mac.update(&wire.header);
    mac.update(&wire.footer[..24]);
    let computed: [u8; 32] = mac.finalize().into_bytes().into();
    let tag: &[u8; 32] = tag
        .as_slice()
        .try_into()
        .map_err(|_| crate::ArchiveError::MetadataAuthentication)?;
    if !zupt_jasmin::mac_equal(&computed, tag) {
        return Err(crate::ArchiveError::MetadataAuthentication.into());
    }
    Ok(PasswordKeyring(blocks))
}

#[cfg(feature = "trusted-legacy-reader")]
pub enum LegacyCredential<'a> {
    Password(&'a [u8], KdfLimits),
    Recipient(&'a crate::pq::RecipientKey),
}

/// Open encrypted blocks of a caller-trusted historical v1.0–1.4 archive.
/// The header and footer are unauthenticated. Each INDEX, COMMENT and DATA
/// block still requires a valid MAC before its contents can be decoded.
/// A present or unrecognizable trailer cannot enter this path.
#[cfg(feature = "trusted-legacy-reader")]
pub fn open_trusted_legacy_blocks(
    input: &mut (impl Read + Seek),
    credential: LegacyCredential<'_>,
) -> io::Result<EncryptedBlocks> {
    let wire = read_wire(input)?;
    if !wire.decode().is_trusted_legacy_layout()? {
        return Err(invalid(
            "expected a trusted legacy archive without an integrity trailer",
        ));
    }
    match credential {
        LegacyCredential::Password(pw, limits) => {
            validate_password(pw)?;
            read_envelope(input, &wire, None, |e| password_keys(pw, limits, e))
        }
        LegacyCredential::Recipient(key) => {
            read_envelope(input, &wire, Some(key.mode()), |e| key.decapsulate(e))
        }
    }
}

fn read_envelope(
    input: &mut (impl Read + Seek),
    wire: &crate::WireMetadata,
    recipient: Option<crate::pq::Mode>,
    derive: impl FnOnce(&[u8]) -> io::Result<Zeroizing<[u8; 64]>>,
) -> io::Result<EncryptedBlocks> {
    let pq = recipient.is_some();
    let flags = u32::from_le_bytes(wire.header[8..12].try_into().unwrap());
    if flags & 1 == 0 || (flags & 8 != 0) != pq {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "archive encryption mode does not match supplied credentials",
        ));
    }
    if (flags & 1024 != 0 && flags & (1 | 128 | 256 | 512) != (1 | 128 | 256 | 512))
        || (flags & 512 != 0 && flags & 257 != 257)
    {
        return Err(invalid("inconsistent authenticated archive flags"));
    }
    let offset = u64::from_le_bytes(wire.header[36..44].try_into().unwrap());
    let tail = if wire.integrity_trailer.is_some() {
        64
    } else {
        32
    };
    let end = input.seek(SeekFrom::End(-tail))?;
    if offset < 64 || offset.checked_add(17).is_none_or(|stop| stop > end) {
        return Err(invalid("encryption header outside archive body"));
    }
    input.seek(SeekFrom::Start(offset))?;
    // Read canonical varints through a body-bounded reader. Validate supported
    // lengths before payload allocation or any expensive key derivation.
    let mut body = input.take(end - offset);
    let frame_version = if flags & v17::FLAG != 0 {
        v17::FRAME
    } else {
        1
    };
    if crate::index::fixed::<7>(&mut body)? != [0xbb, frame_version, 3, 0, 0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            if pq {
                "unsupported recipient envelope"
            } else {
                "unsupported password envelope"
            },
        ));
    }
    let length = crate::index::varint(&mut body)?;
    let stored = crate::index::varint(&mut body)?;
    let supported = if let Some(mode) = recipient {
        length == mode.envelope_len() as u64
    } else {
        matches!(length, 33 | 34 | 53)
    };
    if length != stored || !supported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            if pq {
                "unsupported recipient envelope"
            } else {
                "unsupported password envelope"
            },
        ));
    }
    let checksum = u64::from_le_bytes(crate::index::fixed(&mut body)?);
    let mut envelope = vec![0; length as usize];
    body.read_exact(&mut envelope)?;
    let body_start = body.into_inner().stream_position()?;
    if xxh64(&envelope) != checksum {
        return Err(invalid("encryption header checksum mismatch"));
    }
    let mut keys = derive(&envelope)?;
    if flags & v17::FLAG != 0 {
        keys = v17::frame_keys(keys, &envelope);
    }
    Ok(EncryptedBlocks {
        keys,
        flags,
        metadata: wire.decode(),
        body_start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn v17_checks_declared_footer_location_and_authenticated_index_extent() {
        use crate::{
            pq::{Mode, RecipientKey},
            writer,
        };
        let private = RecipientKey::generate(Mode::Hybrid1024).unwrap();
        let public = RecipientKey::read(
            private.public_bytes().unwrap().as_slice(),
            Mode::Hybrid1024,
            false,
        )
        .unwrap();
        let mut out = Cursor::new(Vec::new());
        writer::write_single_reader(
            &mut out,
            "data",
            3,
            &mut b"abc".as_slice(),
            writer::WriteOptions {
                block_size: 16,
                compression: writer::Compression::Store,
                layout: writer::Layout::Flat,
                index_level: 1,
                comment: Default::default(),
            },
            1,
            writer::DiskEncryption::Recipient(&public),
        )
        .unwrap();
        let mut bytes = out.into_inner();
        let keys = authenticate_recipient(&mut Cursor::new(&bytes), &private).unwrap();
        assert_eq!(keys.read_index(&mut Cursor::new(&bytes)).unwrap().len(), 1);
        let original = bytes.len() - 64;
        bytes.insert(original, 0xa5);
        assert!(authenticate_recipient(&mut Cursor::new(&bytes), &private).is_err());

        // A valid AIT for the new physical position cannot authenticate the
        // unclaimed byte between the INDEX and the footer.
        let actual = original + 1;
        bytes[actual + 16..actual + 24].copy_from_slice(&(actual as u64).to_le_bytes());
        let mut mac = Hmac::<Sha256>::new_from_slice(&keys.0.keys[32..]).unwrap();
        mac.update(&bytes[..64]);
        mac.update(&bytes[actual..actual + 24]);
        bytes[actual + 32..].copy_from_slice(&mac.finalize().into_bytes());
        let keys = authenticate_recipient(&mut Cursor::new(&bytes), &private).unwrap();
        assert_eq!(
            keys.read_index(&mut Cursor::new(&bytes))
                .unwrap_err()
                .to_string(),
            "encrypted index does not end at footer"
        );
    }

    #[test]
    fn sdk_session_labels_match_independent_sha3_vectors() {
        // Python hashlib SHA3-256 over bytes 0..31 and the exact C labels.
        assert_eq!(
            *sdk_archive_keys(&std::array::from_fn(|i| i as u8)),
            [
                0xc5, 0x0e, 0xa6, 0x23, 0x6b, 0x98, 0xa8, 0x48, 0x14, 0x11, 0xd9, 0xcb, 0xbb, 0xe7,
                0x8d, 0x4c, 0x32, 0x0e, 0x3f, 0x20, 0xf6, 0xdf, 0x70, 0xe9, 0x12, 0x7e, 0x6f, 0x44,
                0x38, 0x7e, 0x2d, 0x16, 0x35, 0x54, 0x91, 0x37, 0xa3, 0x61, 0xeb, 0x04, 0xcb, 0x7d,
                0x0c, 0xc7, 0x2f, 0x1f, 0x83, 0xc7, 0x57, 0x66, 0xb9, 0xde, 0x7a, 0x52, 0x68, 0x98,
                0xec, 0xc7, 0x2d, 0xdf, 0xb9, 0xf1, 0x82, 0x06
            ]
        );
    }
    #[test]
    fn existing_cpu_only_api_does_not_enable_argon2_memory() {
        for fixture in [
            include_bytes!("../tests/fixtures/argon2-modern.zupt").as_slice(),
            include_bytes!("../tests/fixtures/argon2-legacy.zupt").as_slice(),
            include_bytes!("../tests/fixtures/argon2-profile0.zupt").as_slice(),
        ] {
            let error = authenticate(&mut Cursor::new(fixture), b"fixture", u32::MAX)
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                "Argon2id profile exceeds caller's KDF limits"
            );
        }
    }

    #[test]
    fn rejects_unknown_argon2_profiles_before_derivation() {
        for profile in [2, 255] {
            let mut fixture = include_bytes!("../tests/fixtures/argon2-modern.zupt").to_vec();
            fixture[114] = profile;
            let checksum = xxh64(&fixture[81..115]).to_le_bytes();
            fixture[73..81].copy_from_slice(&checksum);
            let error = authenticate_with_limits(
                &mut Cursor::new(fixture),
                b"fixture",
                KdfLimits::STANDARD,
            )
            .err()
            .unwrap();
            assert_eq!(error.to_string(), "unsupported Argon2id profile");
        }
    }

    #[test]
    fn rejects_noncanonical_envelope_sizes_and_checksums() {
        let original = include_bytes!("../tests/fixtures/argon2-modern.zupt");
        for length in [0, 32, 35, 54, 127, 128, 255] {
            let mut fixture = original.to_vec();
            fixture[71] = length;
            fixture[72] = length;
            let error = authenticate_with_limits(
                &mut Cursor::new(fixture),
                b"fixture",
                KdfLimits::STANDARD,
            )
            .err()
            .unwrap();
            assert_eq!(error.to_string(), "unsupported password envelope");
        }
        let mut fixture = original.to_vec();
        fixture[73] ^= 1;
        let error =
            authenticate_with_limits(&mut Cursor::new(fixture), b"fixture", KdfLimits::STANDARD)
                .err()
                .unwrap();
        assert_eq!(error.to_string(), "encryption header checksum mismatch");
    }

    // Independently computed with Python hashlib/OpenSSL PBKDF2-HMAC-SHA256.
    #[test]
    fn derives_both_key_halves_from_binary_password_and_salt() {
        let salt = std::array::from_fn(|i| i as u8);
        let keys = derive(b"pass\0word", &salt, 4096, 4096).unwrap();
        assert_eq!(
            *keys,
            [
                179, 114, 28, 214, 116, 142, 152, 78, 8, 174, 9, 62, 62, 0, 89, 103, 167, 105, 223,
                235, 29, 176, 133, 213, 245, 16, 234, 4, 99, 236, 44, 124, 187, 242, 230, 44, 78,
                144, 123, 58, 85, 64, 238, 69, 97, 163, 204, 147, 22, 206, 185, 217, 94, 24, 104,
                186, 159, 160, 30, 91, 152, 30, 69, 144
            ]
        );
    }

    #[test]
    fn rejects_iteration_limits_before_derivation() {
        for (iterations, budget) in [
            (0, 600_000),
            (600_001, 600_000),
            (MAX_ITERATIONS + 1, u32::MAX),
        ] {
            assert!(derive(b"fixture", &[0; 32], iterations, budget).is_err());
        }
    }
}
