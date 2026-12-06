// SPDX-License-Identifier: AGPL-3.0-or-later
//! Standalone string fields emitted by the historical libvuptsdk 2.1.5 runtime.
//! Wire bytes are standard padded Base64 of nonce || ciphertext || tag.
use crate::{entropy, invalid, ArchiveError};
use base64ct::{Base64, Encoding};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};

mod password_blob;
pub mod recipient;
pub mod stream;
pub use password_blob::{
    decrypt_password, encrypt_password, open_password, seal_password, PasswordBlobError,
    PasswordCosts, PASSWORD_HEADER_LEN,
};

const NONCE: usize = 24;
const TAG: usize = 16;
// The IETF stream cipher reserves its first 64-byte block for the MAC key.
const MESSAGE_LIMIT: u64 = u32::MAX as u64 * 64;

fn buffer(len: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(len)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// Compare public-length slices using the same constant-time primitive as recipient authentication.
pub fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    bool::from(ctutils::CtEq::ct_eq(a, b))
}

/// Historical full SDK field key, Argon2id v1.3 at 256 MiB, three passes and one lane.
pub fn derive_key(password: &[u8], salt: &[u8; 16]) -> io::Result<Zeroizing<[u8; 32]>> {
    crate::password::argon2::derive_seed(password, salt)
}

pub fn random_salt() -> io::Result<[u8; 16]> {
    read_salt(entropy::open().map_err(io::Error::other)?)
}

fn read_salt(mut source: impl Read) -> io::Result<[u8; 16]> {
    let mut salt = [0; 16];
    source.read_exact(&mut salt).map_err(io::Error::other)?;
    Ok(salt)
}

pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    encrypt_with_entropy(
        key,
        plaintext,
        &mut entropy::open().map_err(io::Error::other)?,
    )
}

fn encrypt_with_entropy(
    key: &[u8; 32],
    plaintext: &[u8],
    random: &mut impl Read,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if plaintext.len() as u64 >= MESSAGE_LIMIT {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let size = plaintext
        .len()
        .checked_add(NONCE + TAG)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut frame = buffer(size)?;
    let (nonce, sealed) = frame.split_at_mut(NONCE);
    random.read_exact(nonce).map_err(io::Error::other)?;
    let (message, tag) = sealed.split_at_mut(plaintext.len());
    message.copy_from_slice(plaintext);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = (&*nonce)
        .try_into()
        .map_err(|_| invalid("invalid field nonce size"))?;
    let mac = cipher
        .encrypt_inout_detached(nonce, b"", message.into())
        .map_err(|_| io::Error::other("field encryption failed"))?;
    tag.copy_from_slice(&mac);
    let len = Base64::encoded_len(&frame);
    if len == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut text = buffer(len)?;
    Base64::encode(&frame, &mut text).map_err(|_| invalid("invalid field encoding size"))?;
    Ok(text)
}

pub fn decrypt(key: &[u8; 32], text: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    if !text.len().is_multiple_of(4) || text.len() < 56 {
        return Err(invalid("invalid encoded field length"));
    }
    // Dividing before multiplying also bounds the decoded length on 32-bit hosts.
    let decoded_bound = text.len() / 4 * 3;
    // At most two decoded bytes are absent due to Base64 padding.
    if decoded_bound as u64 >= MESSAGE_LIMIT + (NONCE + TAG + 2) as u64 {
        return Err(invalid("field exceeds cipher message limit"));
    }
    let mut frame = buffer(decoded_bound)?;
    let len = Base64::decode(text, &mut frame)
        .map_err(|_| invalid("invalid encoded field"))?
        .len();
    let message_len = len
        .checked_sub(NONCE + TAG)
        .ok_or_else(|| invalid("truncated field"))?;
    if message_len as u64 >= MESSAGE_LIMIT {
        return Err(invalid("field exceeds cipher message limit"));
    }
    let (nonce, sealed) = frame[..len].split_at_mut(NONCE);
    let (message, tag) = sealed.split_at_mut(message_len);
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(
            (&*nonce)
                .try_into()
                .map_err(|_| invalid("invalid field nonce size"))?,
            b"",
            message.into(),
            (&*tag)
                .try_into()
                .map_err(|_| invalid("invalid field tag size"))?,
        )
        .map_err(|_| ArchiveError::BlockAuthentication)?;
    frame.copy_within(NONCE..NONCE + message_len, 0);
    frame[message_len..].zeroize();
    frame.truncate(message_len);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_key_matches_historical_and_libsodium_outputs() {
        // Both libvuptsdk 2.1.5 and libsodium crypto_pwhash ALG_ARGON2ID13.
        let expected = [
            0xf3, 0x39, 0xdb, 0xbd, 0xd1, 0x97, 0xd3, 0xc0, 0x7c, 0x5d, 0x26, 0x04, 0x3e, 0xec,
            0xc7, 0xe5, 0x12, 0x93, 0x3f, 0x94, 0x53, 0x34, 0x4d, 0xfb, 0x75, 0xc1, 0x9f, 0xd1,
            0x39, 0xf2, 0xfc, 0xc3,
        ];
        assert_eq!(*derive_key(b"", &[0; 16]).unwrap(), expected);
    }

    #[test]
    fn field_salt_requires_sixteen_entropy_bytes() {
        assert_eq!(read_salt(&[0xa5; 16][..]).unwrap(), [0xa5; 16]);
        assert_eq!(
            read_salt(&[0xa5; 15][..]).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn independent_and_frozen_field_vectors() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let nonce: [u8; NONCE] = std::array::from_fn(|i| i as u8);
        // Produced independently with libsodium 1.0.22, including both padding lengths.
        for (plain, wire) in [
            (
                b"".as_slice(),
                b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXLTUaZc0avlkfItwSacgtkA==".as_slice(),
            ),
            (
                b"a",
                b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX/3P/Kv/CF5cns66Ihbv1puQ=",
            ),
            (
                b"ab",
                b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX/6AoubSUxyrvXJDdTkyG18Uz",
            ),
        ] {
            assert_eq!(
                encrypt_with_entropy(&key, plain, &mut nonce.as_slice())
                    .unwrap()
                    .as_slice(),
                wire
            );
            assert_eq!(decrypt(&key, wire).unwrap().as_slice(), plain);
        }
        // Captured from the frozen 2.1.5 oracle, distributed as libvuptsdk.so.2.0.3.
        let wire = b"U5aQhDkX/eCP5ainzyCJzmXZNYrAsIyX5DXXXiYRm8mpjpUkGYB174xaE9pGPWa+AAqNKpUFmrMPWtkj/FCCtA==";
        assert_eq!(
            decrypt(&key, wire).unwrap().as_slice(),
            "Campo de teste — café".as_bytes()
        );
        assert!(decrypt(&[0; 32], wire).is_err());
    }

    #[test]
    fn altered_fields_require_authentication_and_complete_frames() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let vector = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX/3P/Kv/CF5cns66Ihbv1puQ=";
        let mut scratch = [0u8; 64];
        let original = Base64::decode(vector, &mut scratch).unwrap();
        for at in [0, NONCE, original.len() - 1] {
            let mut damaged = original.to_vec();
            damaged[at] ^= 1;
            let mut encoded = [0u8; 64];
            let text = Base64::encode(&damaged, &mut encoded).unwrap();
            let err = decrypt(&key, text.as_bytes()).unwrap_err();
            assert!(matches!(
                err.get_ref().and_then(|e| e.downcast_ref::<ArchiveError>()),
                Some(ArchiveError::BlockAuthentication)
            ));
        }
        let mut malformed = vector.to_vec();
        malformed[4] = b'=';
        let mut noncanonical = vector.to_vec();
        let last_digit = vector.len() - 2;
        assert_eq!(noncanonical[last_digit], b'Q');
        noncanonical[last_digit] = b'R';
        for wire in [
            b"".as_slice(),
            b"AA==",
            &vector[..vector.len() - 1],
            &malformed,
            &noncanonical,
        ] {
            let err = decrypt(&key, wire).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err
                .get_ref()
                .and_then(|e| e.downcast_ref::<ArchiveError>())
                .is_none());
        }
    }

    #[test]
    fn incomplete_entropy_cannot_seal_a_field() {
        let err =
            encrypt_with_entropy(&[0; 32], b"x", &mut [0u8; NONCE - 1].as_slice()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);

        struct Unavailable;
        impl Read for Unavailable {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(
            encrypt_with_entropy(&[0; 32], b"", &mut Unavailable)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }
}
