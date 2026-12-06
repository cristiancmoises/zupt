// SPDX-License-Identifier: AGPL-3.0-or-later
//! Historical full SDK binary password envelope and its C-facing error codes.
use super::{buffer, MESSAGE_LIMIT, TAG};
use crate::{
    entropy,
    password::argon2,
    sdk_crypto::{hkdf, WrapKeys},
};
use chacha20poly1305::AeadInOut;
use ctutils::CtEq;
use std::io::Read;
use zeroize::Zeroizing;

const HEADER: usize = 108;
const PREFIX: usize = 4;
const SALT: std::ops::Range<usize> = 20..52;
const NONCE: std::ops::Range<usize> = 52..76;
const COMMITMENT: std::ops::Range<usize> = 76..108;
const WRITE_MEMORY_KIB: u32 = 262144;
const WRITE_PASSES: u32 = 3;
const WRITE_LANES: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum PasswordBlobError {
    Argument = -1,
    Allocation = -2,
    Entropy = -3,
    Malformed = -4,
    Authentication = -5,
    Commitment = -8,
    Version = -9,
    Crypto = -16,
}

fn password_len(password: &[u8]) -> Result<(), PasswordBlobError> {
    if (1..=65536).contains(&password.len()) {
        Ok(())
    } else {
        Err(PasswordBlobError::Argument)
    }
}

/// Argon2id costs written to a password header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordCosts {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl PasswordCosts {
    /// The historical MODERATE preset, also used by the easy writer.
    pub const MODERATE: Self = Self {
        memory_kib: WRITE_MEMORY_KIB,
        passes: WRITE_PASSES,
        lanes: WRITE_LANES,
    };

    /// Costs this reader accepts from an untrusted header. Writers are held
    /// to the same bounds so that every envelope they produce stays readable.
    fn readable(self) -> bool {
        (19456..=WRITE_MEMORY_KIB).contains(&self.memory_kib)
            && (2..=WRITE_PASSES).contains(&self.passes)
            && (1..=16).contains(&self.lanes)
    }
}

/// Header length of the detached password envelope.
pub const PASSWORD_HEADER_LEN: usize = HEADER;

fn keys(password: &[u8], header: &[u8; HEADER]) -> Result<WrapKeys, PasswordBlobError> {
    let word = |at| u32::from_le_bytes(header[at..at + 4].try_into().expect("fixed SDK header"));
    let costs = PasswordCosts {
        memory_kib: word(8),
        passes: word(12),
        lanes: word(16),
    };
    if !costs.readable() {
        return Err(PasswordBlobError::Malformed);
    }
    let seed = argon2::derive_with_costs(
        password,
        &header[SALT],
        costs.memory_kib,
        costs.passes,
        costs.lanes,
    )
    .map_err(|_| PasswordBlobError::Crypto)?;
    let master = hkdf(b"ZUPTSDK-v1/password-mode", &[seed.as_slice()], &[]);
    Ok(WrapKeys::derive(&[master.as_slice()]))
}

/// The AEAD covers the caller's associated data followed by the header,
/// as the historical runtime arranged it.
fn associated(aad: &[u8], header: &[u8; HEADER]) -> Result<Vec<u8>, PasswordBlobError> {
    let mut joined = Vec::new();
    joined
        .try_reserve_exact(aad.len() + HEADER)
        .map_err(|_| PasswordBlobError::Allocation)?;
    joined.extend_from_slice(aad);
    joined.extend_from_slice(header);
    Ok(joined)
}

/// Encrypt into a detached 108-byte header and `ciphertext || tag`.
pub fn seal_password(
    password: &[u8],
    plain: &[u8],
    aad: &[u8],
    costs: PasswordCosts,
) -> Result<([u8; HEADER], Zeroizing<Vec<u8>>), PasswordBlobError> {
    password_len(password)?;
    if plain.len() as u64 >= MESSAGE_LIMIT || !costs.readable() {
        return Err(PasswordBlobError::Argument);
    }
    let size = plain
        .len()
        .checked_add(TAG)
        .ok_or(PasswordBlobError::Argument)?;
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(b"ZSDK\x01\x02\x01\0");
    header[8..12].copy_from_slice(&costs.memory_kib.to_le_bytes());
    header[12..16].copy_from_slice(&costs.passes.to_le_bytes());
    header[16..20].copy_from_slice(&costs.lanes.to_le_bytes());
    entropy::open()
        .and_then(|mut src| src.read_exact(&mut header[SALT.start..NONCE.end]))
        .map_err(|_| PasswordBlobError::Entropy)?;
    let wrap = keys(password, &header)?;
    header[COMMITMENT].copy_from_slice(wrap.commitment.as_slice());
    let associated = associated(aad, &header)?;
    let mut sealed = buffer(size).map_err(|_| PasswordBlobError::Allocation)?;
    let (message, tag) = sealed.split_at_mut(plain.len());
    message.copy_from_slice(plain);
    let nonce = (&header[NONCE]).try_into().expect("fixed SDK nonce");
    let mac = wrap
        .cipher
        .encrypt_inout_detached(nonce, &associated, message.into())
        .map_err(|_| PasswordBlobError::Crypto)?;
    tag.copy_from_slice(&mac);
    Ok((header, sealed))
}

/// Decrypt a detached header and `ciphertext || tag`.
pub fn open_password(
    password: &[u8],
    header: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PasswordBlobError> {
    password_len(password)?;
    let header: &[u8; HEADER] = header
        .try_into()
        .map_err(|_| PasswordBlobError::Malformed)?;
    if &header[..4] != b"ZSDK" {
        return Err(PasswordBlobError::Malformed);
    }
    if header[4] != 1 {
        return Err(PasswordBlobError::Version);
    }
    if header[5..7] != [2, 1] {
        return Err(PasswordBlobError::Malformed);
    }
    let len = sealed
        .len()
        .checked_sub(TAG)
        .ok_or(PasswordBlobError::Malformed)?;
    if len as u64 >= MESSAGE_LIMIT {
        return Err(PasswordBlobError::Malformed);
    }
    let wrap = keys(password, header)?;
    if !bool::from(wrap.commitment.as_slice().ct_eq(&header[COMMITMENT])) {
        return Err(PasswordBlobError::Commitment);
    }
    let associated = associated(aad, header)?;
    let mut plain = buffer(len).map_err(|_| PasswordBlobError::Allocation)?;
    let (ciphertext, tag) = sealed.split_at(len);
    plain.copy_from_slice(ciphertext);
    let nonce = (&header[NONCE]).try_into().expect("fixed SDK nonce");
    wrap.cipher
        .decrypt_inout_detached(
            nonce,
            &associated,
            plain.as_mut_slice().into(),
            tag.try_into().expect("fixed SDK tag"),
        )
        .map_err(|_| PasswordBlobError::Authentication)?;
    Ok(plain)
}

/// Easy writer framing: `u32 header length || header || ciphertext || tag`.
pub fn encrypt_password(
    password: &[u8],
    plain: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PasswordBlobError> {
    let (header, sealed) = seal_password(password, plain, &[], PasswordCosts::MODERATE)?;
    let size = sealed
        .len()
        .checked_add(PREFIX + HEADER)
        .ok_or(PasswordBlobError::Argument)?;
    let mut blob = buffer(size).map_err(|_| PasswordBlobError::Allocation)?;
    blob[..PREFIX].copy_from_slice(&(HEADER as u32).to_le_bytes());
    blob[PREFIX..PREFIX + HEADER].copy_from_slice(&header);
    blob[PREFIX + HEADER..].copy_from_slice(&sealed);
    Ok(blob)
}

pub fn decrypt_password(
    password: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PasswordBlobError> {
    let (prefix, framed) = blob
        .split_at_checked(PREFIX)
        .ok_or(PasswordBlobError::Malformed)?;
    let header_len = u32::from_le_bytes(prefix.try_into().expect("fixed SDK prefix")) as usize;
    let (header, sealed) = framed
        .split_at_checked(header_len)
        .ok_or(PasswordBlobError::Malformed)?;
    open_password(password, header, sealed, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    // OpenSSL 3.5.9 Argon2id, HMAC-SHA3-256 and libsodium 1.0.22 AEAD;
    // the historical SDK independently decrypts this lower-cost envelope.
    const LOW_COST: &[u8] = &[
        0x6c, 0x00, 0x00, 0x00, 0x5a, 0x53, 0x44, 0x4b, 0x01, 0x02, 0x01, 0x00, 0x00, 0x4c, 0x00,
        0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
        0x13, 0x14, 0x15, 0x16, 0x17, 0x03, 0xbd, 0x51, 0x66, 0xf7, 0x80, 0x46, 0xa3, 0x88, 0x29,
        0x56, 0x62, 0x29, 0x16, 0x7b, 0x6a, 0x69, 0xde, 0xde, 0x09, 0x35, 0xed, 0xa3, 0x4d, 0xff,
        0x24, 0xef, 0x8b, 0x2c, 0x60, 0xb2, 0xdb, 0x24, 0x95, 0xac, 0xe9, 0x29, 0xc1, 0xc0, 0x9e,
        0x7b, 0x01, 0xaa, 0x6b, 0x6c, 0x94, 0x8d, 0x12, 0xb8, 0x38, 0xfd, 0x83, 0xe6, 0x3b,
    ];

    // Produced by the frozen 2.1.5 easy writer with the MODERATE preset.
    const HISTORICAL: &[u8] = &[
        0x6c, 0x00, 0x00, 0x00, 0x5a, 0x53, 0x44, 0x4b, 0x01, 0x02, 0x01, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xe3, 0x23, 0x28, 0x09, 0xf4, 0x45,
        0x7d, 0xce, 0x73, 0xba, 0x6d, 0x56, 0x45, 0xcb, 0x68, 0x72, 0xed, 0x6d, 0x4d, 0x0b, 0xd6,
        0xde, 0x72, 0xf7, 0x36, 0x0e, 0xd7, 0x7e, 0x45, 0xba, 0x77, 0x58, 0xa6, 0x4b, 0x71, 0x8b,
        0x8b, 0xfb, 0x62, 0xa5, 0x53, 0x58, 0xac, 0x16, 0xc4, 0xf5, 0x64, 0xcd, 0x99, 0x4b, 0xf7,
        0x25, 0xe6, 0x6c, 0xc0, 0x32, 0xb9, 0x6e, 0x1f, 0x26, 0x9d, 0x38, 0x76, 0x8d, 0x89, 0x5d,
        0xa0, 0x68, 0xcb, 0x66, 0x65, 0xf9, 0xc3, 0xe0, 0xb6, 0xca, 0xa6, 0x42, 0x16, 0x8b, 0xab,
        0x77, 0xce, 0xde, 0xa4, 0x09, 0xa0, 0x71, 0xf7, 0xc2, 0x06, 0xdb, 0xd5, 0x70, 0x87, 0x68,
        0xc4, 0x62, 0x72, 0xa5, 0xf2, 0xdb, 0x80, 0xf8, 0xf3, 0xfa, 0x1d, 0x38, 0xc0, 0x02, 0xe6,
        0x5a, 0xdc, 0x86, 0xb7, 0x6e, 0x0a, 0xd7, 0xce, 0x61, 0xa2, 0x24, 0xa9, 0x5b, 0x6a, 0x43,
        0xa1, 0x95, 0x55, 0x47, 0xfc, 0x93, 0x68, 0xcc, 0x34, 0x98,
    ];

    #[test]
    fn reads_historical_and_independently_generated_password_blobs() {
        assert_eq!(
            &**decrypt_password(b"synthetic\xff", LOW_COST).unwrap(),
            b"wire\0\xff"
        );
        assert_eq!(
            &**decrypt_password(b"migration-password\xff", HISTORICAL).unwrap(),
            &std::array::from_fn::<_, 32, _>(|i| i as u8)
        );
    }

    #[test]
    fn rejects_invalid_framing_and_costs_before_key_derivation() {
        use PasswordBlobError::{Argument, Malformed, Version};
        let pw = b"synthetic\xff";
        assert_eq!(decrypt_password(b"", b"").unwrap_err(), Malformed);
        assert_eq!(decrypt_password(b"", LOW_COST).unwrap_err(), Argument);
        assert_eq!(
            decrypt_password(&[42; 65537], LOW_COST).unwrap_err(),
            Argument
        );
        for size in [0, 3, PREFIX + HEADER - 1, PREFIX + HEADER + TAG - 1] {
            assert_eq!(
                decrypt_password(pw, &LOW_COST[..size]).unwrap_err(),
                Malformed
            );
        }
        for (pos, word) in [
            (0, 107),
            (0, 109),
            (0, u32::MAX),
            (12, 19455),
            (12, WRITE_MEMORY_KIB + 1),
            (16, 1),
            (16, WRITE_PASSES + 1),
            (20, 0),
            (20, 17),
        ] {
            let mut changed = LOW_COST.to_vec();
            changed[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
            assert_eq!(decrypt_password(pw, &changed).unwrap_err(), Malformed);
        }
        for (pos, err) in [
            (4, Malformed),
            (8, Version),
            (9, Malformed),
            (10, Malformed),
        ] {
            let mut changed = LOW_COST.to_vec();
            changed[pos] ^= 1;
            assert_eq!(decrypt_password(pw, &changed).unwrap_err(), err);
        }
    }

    #[test]
    fn verifies_commitment_and_authenticates_header_ciphertext_and_tag() {
        use PasswordBlobError::{Authentication, Commitment};
        let pw = b"synthetic\xff";
        assert_eq!(
            decrypt_password(b"other", LOW_COST).unwrap_err(),
            Commitment
        );
        for (pos, err) in [
            (24, Commitment),
            (80, Commitment),
            (11, Authentication),
            (56, Authentication),
            (112, Authentication),
            (LOW_COST.len() - 1, Authentication),
        ] {
            let mut changed = LOW_COST.to_vec();
            changed[pos] ^= 1;
            assert_eq!(decrypt_password(pw, &changed).unwrap_err(), err);
        }
    }

    #[test]
    fn detached_envelopes_bind_caller_data_and_costs() {
        use PasswordBlobError::{Argument, Authentication, Malformed};
        let pw = b"synthetic\xff";
        let low = PasswordCosts {
            memory_kib: 19456,
            passes: 2,
            lanes: 1,
        };
        let (header, sealed) = seal_password(pw, b"hello", b"AD", low).unwrap();
        assert_eq!(&header[8..20], &[0, 0x4c, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(sealed.len(), 5 + TAG);
        assert_eq!(
            &**open_password(pw, &header, &sealed, b"AD").unwrap(),
            b"hello"
        );
        for aad in [&b""[..], b"AE", b"ADX"] {
            assert_eq!(
                open_password(pw, &header, &sealed, aad).unwrap_err(),
                Authentication
            );
        }
        assert_eq!(
            open_password(pw, &header[..HEADER - 1], &sealed, b"AD").unwrap_err(),
            Malformed
        );
        assert_eq!(
            open_password(pw, &header, &sealed[..TAG - 1], b"AD").unwrap_err(),
            Malformed
        );
        let (header, sealed) = seal_password(pw, b"", b"", low).unwrap();
        assert_eq!(sealed.len(), TAG);
        assert!(open_password(pw, &header, &sealed, b"").unwrap().is_empty());
        for costs in [
            PasswordCosts {
                memory_kib: 19455,
                ..low
            },
            PasswordCosts {
                memory_kib: 1 << 20,
                passes: 4,
                lanes: 4,
            },
            PasswordCosts { passes: 1, ..low },
            PasswordCosts { lanes: 17, ..low },
        ] {
            assert_eq!(seal_password(pw, b"x", b"", costs).unwrap_err(), Argument);
        }
    }
}
