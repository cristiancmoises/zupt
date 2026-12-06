// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use ctutils::CtEq;
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_768::DecapsulationKey,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn mlkem768_matches_openssl_reference() {
    // OpenSSL 3.5.9 ML-KEM-768, hexseed=00..3f, encapsulation hexikme=00..1f.
    // Pin SHA3-256 digests of the raw ek, ciphertext and shared secret.
    let seed: [u8; 64] = std::array::from_fn(|i| i as u8);
    let coins: [u8; 32] = std::array::from_fn(|i| i as u8);
    let private = DecapsulationKey::from_seed(seed.into());
    let public = private.encapsulation_key();
    let (ct, shared) = public.encapsulate_deterministic((&coins).into());
    assert_eq!(
        Sha3_256::digest(public.to_bytes()).as_slice(),
        hex("a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7")
    );
    assert_eq!(
        Sha3_256::digest(ct).as_slice(),
        hex("59b53ea25088a7ab010aea8d187fb2542fff153cadfaaf9a4b11f47a1b2588e5")
    );
    assert_eq!(
        Sha3_256::digest(shared).as_slice(),
        hex("cf4dc4b71a193b5a345f0aadabe1afbcfca56cb4879622469303b76350a303bc")
    );
    assert!(bool::from(
        shared.as_slice().ct_eq(private.decapsulate(&ct).as_slice())
    ));
}

#[test]
fn native_transcript_matches_sha3_reference() {
    let ikm = B32::from([2u8; 32]);
    let mut transcript = vec![3u8; ML_CIPHERTEXT];
    assert_eq!(
        derive(Mode::PqOnly, &ikm, &transcript).as_slice(),
        hex(concat!(
            "dafcaf948b0784e74a2a48b30c2fa510c10491bc9b4a491beca804d7a65a85cc",
            "dacd39baa2e48693e616e5f2d66ccd71044b702e112866c2e40b94c15055fe15"
        ))
    );
    transcript.extend([4; X_KEY]);
    assert_eq!(
        derive(Mode::Hybrid, &ikm, &transcript).as_slice(),
        hex(concat!(
            "5ab226b746212029caae9d410d3b568e61399b065517ac06b8bacf06c5347976",
            "34268e8de15ce365c0067454323f5499f10b95b266d396656538a67d5b134a18"
        ))
    );
}

#[cfg(any(unix, windows))]
#[test]
fn generated_recipient_keys_round_trip_each_wire_profile() -> io::Result<()> {
    for mode in [Mode::Hybrid, Mode::PqOnly, Mode::Sdk, Mode::PqBox] {
        let private = RecipientKey::generate(mode)?;
        let public = RecipientKey::read(private.public_bytes()?.as_slice(), mode, false)?;
        let (sent, envelope) = public.encapsulate()?;
        let received = private.decapsulate(&envelope)?;
        assert!(
            sent.as_slice() == received.as_slice(),
            "recipient key mismatch"
        );
    }
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn rejects_rechecksummed_inconsistent_private_key() {
    let mode = Mode::Hybrid;
    let key = RecipientKey::generate(mode).unwrap();
    let start = mode.public_end();
    for index in [HEADER, start + 1152 + ML_PUBLIC, start + ML_PRIVATE + 8] {
        let mut bytes = Zeroizing::new(key.bytes.to_vec());
        bytes[index] ^= 1;
        checksum_record(mode, &mut bytes);
        assert!(RecipientKey::read(bytes.as_slice(), mode, false).is_err());
    }
    // Canonical but unrelated PKE decryption polynomial. Header, outer
    // public key, embedded public key, H(ek) and checksum all still agree.
    let mut bytes = Zeroizing::new(key.bytes.to_vec());
    bytes[start..start + 1152].fill(0);
    checksum_record(mode, &mut bytes);
    assert!(RecipientKey::read(bytes.as_slice(), mode, true).is_err());
}

#[cfg(any(unix, windows))]
#[test]
fn rejects_noncanonical_mlkem_key_and_low_order_curve_points() {
    let mode = Mode::Hybrid;
    let key = RecipientKey::generate(mode).unwrap();
    let mut bytes = key.public_bytes().unwrap();
    bytes[HEADER..HEADER + 3].fill(0xff);
    checksum_record(mode, &mut bytes);
    assert!(RecipientKey::read(bytes.as_slice(), mode, false).is_err());
    let mut bytes = key.public_bytes().unwrap();
    bytes[HEADER + ML_PUBLIC..mode.public_end()].fill(0);
    checksum_record(mode, &mut bytes);
    assert!(RecipientKey::read(bytes.as_slice(), mode, false).is_err());
    let (_, mut envelope) = key.encapsulate().unwrap();
    envelope[1 + ML_CIPHERTEXT..1 + ML_CIPHERTEXT + X_KEY].fill(0);
    assert!(key.decapsulate(&envelope).is_err());
}

#[cfg(not(any(unix, windows)))]
#[test]
fn generation_requires_supported_os_entropy() {
    let err = RecipientKey::generate(Mode::Hybrid)
        .err()
        .expect("entropy unavailable");
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
}

#[test]
#[allow(deprecated)] // Pin the native v2 expanded on-disk key representation.
fn mlkem1024_envelopes_match_independent_vectors() -> io::Result<()> {
    use ml_kem::{ml_kem_1024, ExpandedKeyEncoding};

    // OpenSSL 3.5.9: ML-KEM-1024 hexseed 00..3f and hexikme 00..1f.
    // Hybrid also uses RFC 7748 section 6.1 Alice (recipient) and Bob (sender).
    // Expected archive keys computed from those outputs with Python hmac/SHA-512.
    let seed: [u8; 64] = std::array::from_fn(|i| i as u8);
    let coins: [u8; 32] = std::array::from_fn(|i| i as u8);
    let dk = ml_kem_1024::DecapsulationKey::from_seed(seed.into());
    let ek = dk.encapsulation_key().to_bytes();
    let (ct, shared) = dk
        .encapsulation_key()
        .encapsulate_deterministic((&coins).into());
    for (bytes, expected) in [
        (
            ek.as_slice(),
            "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
        ),
        (
            ct.as_slice(),
            "50cf749566751752bf5f08f2b581c4e40c6a6574e169062b87885ed88dd5ac96",
        ),
        (
            shared.as_slice(),
            "469ccf7af62331c4ccaed7fe970bcc7853e11e6bb814d87c0a49bab5504eedc6",
        ),
    ] {
        assert_eq!(Sha3_256::digest(bytes).as_slice(), hex(expected));
    }
    // OpenSSL decapsulation and SHAKE256(z || modified ciphertext) agree
    // on the implicit-rejection secret for each single-bit change.
    for (index, expected) in [
        (
            0,
            "1c9437917b358135fbbdb412ef7ff253205dc69bc818b6bc04c690614f157e11",
        ),
        (
            ct.len() - 1,
            "3c54e26bacb988874afa74641df1cbaf19a09f827a61fe8908de5807f80e2b83",
        ),
    ] {
        let mut modified = ct;
        modified[index] ^= 1;
        let rejected = dk.decapsulate(&modified);
        assert_eq!(Sha3_256::digest(rejected).as_slice(), hex(expected));
    }
    for (mode, id, expected) in [
        (
            Mode::Hybrid1024,
            7,
            concat!(
                "c0a8756ed1b0f944d92221f33ce4999508e0d957a820e493439af6446a3ffc8c",
                "ada5b2995b9c333d0015982c7e6c0f3c6e3b338f966e4dccf73236342363b9c2"
            ),
        ),
        (
            Mode::PqOnly1024,
            8,
            concat!(
                "804fb373bdb28c2e44ad86ffd6503352505eb6b8664d32edc1dec9b8dcfcdb45",
                "cbc2723651ba5c624e30da8b0ed39586b0a7b043b97a6774a9498b2e0bea9f37"
            ),
        ),
    ] {
        let mut key = mode.magic().to_vec();
        key.extend([2, 1, 0, 0]);
        key.extend_from_slice(&ek);
        let mut envelope = vec![id];
        envelope.extend_from_slice(&ct);
        if id == 7 {
            key.extend(hex(
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            ));
            envelope.extend(hex(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ));
        }
        key.extend_from_slice(&dk.to_expanded_bytes());
        if id == 7 {
            key.extend(hex(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            ));
        }
        key.extend(xxh64(&key).to_le_bytes());
        envelope.extend(0..16);
        let key = RecipientKey::read(key.as_slice(), mode, true)?;
        assert_eq!(key.decapsulate(&envelope)?.as_slice(), hex(expected));
        *envelope.last_mut().unwrap() ^= 1;
        assert_ne!(key.decapsulate(&envelope)?.as_slice(), hex(expected));
        if id == 7 {
            envelope[1569..1601].fill(0);
            assert!(key.decapsulate(&envelope).is_err());
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn mlkem1024_key_versions_and_sizes_select_exact_suites() -> io::Result<()> {
    for (mode, legacy, id, public_size, private_size, envelope_size) in [
        (Mode::Hybrid1024, Mode::Hybrid, 7, 1616, 4816, 1617),
        (Mode::PqOnly1024, Mode::PqOnly, 8, 1584, 4752, 1585),
    ] {
        let private = RecipientKey::generate(mode)?;
        let public = private.public_bytes()?;
        assert_eq!(
            (public[4], public.len(), private.bytes.len()),
            (2, public_size, private_size)
        );
        assert!(RecipientKey::read(public.as_slice(), legacy, false).is_err());
        assert!(RecipientKey::read(public.as_slice(), mode, true).is_err());
        assert!(RecipientKey::read(&public[..public.len() - 1], mode, false).is_err());
        let mut extended = public.clone();
        extended.push(0);
        assert!(RecipientKey::read(extended.as_slice(), mode, false).is_err());
        for version in [0, 1, 3, 255] {
            let mut bytes = public.clone();
            bytes[4] = version;
            checksum_record(mode, &mut bytes);
            assert!(RecipientKey::read(bytes.as_slice(), mode, false).is_err());
        }
        let mut invalid_ek = public.clone();
        invalid_ek[HEADER..HEADER + 3].fill(0xff);
        checksum_record(mode, &mut invalid_ek);
        assert!(RecipientKey::read(invalid_ek.as_slice(), mode, false).is_err());
        if mode == Mode::Hybrid1024 {
            let mut noncanonical_x = public.clone();
            noncanonical_x[mode.public_end() - 1] |= 0x80;
            checksum_record(mode, &mut noncanonical_x);
            assert!(RecipientKey::read(noncanonical_x.as_slice(), mode, false).is_err());
            // Also reject p+9, an alias for the contributory base point u=9.
            let field = &mut noncanonical_x[mode.public_end() - X_KEY..mode.public_end()];
            field.fill(0xff);
            field[0] = 0xf6;
            field[X_KEY - 1] = 0x7f;
            checksum_record(mode, &mut noncanonical_x);
            assert!(RecipientKey::read(noncanonical_x.as_slice(), mode, false).is_err());
        }
        let mut private_bytes = Zeroizing::new(private.bytes.to_vec());
        private_bytes[mode.public_end()..mode.public_end() + 1536].fill(0);
        checksum_record(mode, &mut private_bytes);
        assert!(RecipientKey::read(private_bytes.as_slice(), mode, true).is_err());
        let public = RecipientKey::read(public.as_slice(), mode, false)?;
        let (keys, mut envelope) = public.encapsulate()?;
        assert_eq!((envelope[0], envelope.len()), (id, envelope_size));
        assert!(bool::from(
            keys.as_slice()
                .ct_eq(private.decapsulate(&envelope)?.as_slice())
        ));
        assert!(public.decapsulate(&envelope).is_err());
        assert!(private.decapsulate(&envelope[..envelope_size - 1]).is_err());
        envelope[0] = legacy.enc_type();
        assert!(private.decapsulate(&envelope).is_err());
        let old = RecipientKey::generate(legacy)?;
        let old = RecipientKey::read(old.bytes.as_slice(), mode, true)?;
        assert_eq!(old.mode(), legacy);
        let (sent, envelope) = old.encapsulate()?;
        assert_eq!(envelope[0], legacy.enc_type());
        assert!(bool::from(
            sent.as_slice()
                .ct_eq(old.decapsulate(&envelope)?.as_slice())
        ));
        assert!(private.decapsulate(&envelope).is_err());
    }
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn mlkem1024_archive_rejects_rechecksummed_envelope_changes() -> io::Result<()> {
    use crate::password::authenticate_recipient;
    use crate::writer::{write_single_reader, Compression, DiskEncryption, Layout, WriteOptions};
    use std::io::Cursor;

    for mode in [Mode::Hybrid1024, Mode::PqOnly1024] {
        let key = RecipientKey::generate(mode)?;
        let mut archive = Cursor::new(Vec::new());
        write_single_reader(
            &mut archive,
            "member",
            3,
            &mut &b"abc"[..],
            WriteOptions {
                block_size: 128,
                compression: Compression::Store,
                layout: Layout::Flat,
                index_level: 3,
                comment: Default::default(),
            },
            1,
            DiskEncryption::Recipient(&key),
        )?;
        authenticate_recipient(&mut archive, &key)?;
        let (metadata, _) = crate::inspect_metadata(&mut archive)?;
        archive.set_position(metadata.encryption_header_offset + 7);
        let size = crate::index::varint(&mut archive)? as usize;
        assert_eq!(size, mode.envelope_len());
        assert_eq!(crate::index::varint(&mut archive)?, size as u64);
        let checksum = archive.position() as usize;
        let start = checksum + 8;
        let envelope = &archive.get_ref()[start..start + size];
        let original = key.decapsulate(envelope)?;
        let mut fields = vec![(0, 1), (1, 1), (size - 1, 1)];
        if mode == Mode::Hybrid1024 {
            // RFC 7748 ignores this bit for DH; the transcript still authenticates it.
            fields.push((size - NONCE - 1, 0x80));
        }
        for (offset, mask) in fields {
            let mut bytes = archive.get_ref().clone();
            bytes[start + offset] ^= mask;
            let envelope = &bytes[start..start + size];
            if offset != 0 {
                assert!(!bool::from(
                    key.decapsulate(envelope)?
                        .as_slice()
                        .ct_eq(original.as_slice())
                ));
            }
            let tag = xxh64(envelope).to_le_bytes();
            bytes[checksum..start].copy_from_slice(&tag);
            let error = authenticate_recipient(&mut Cursor::new(bytes), &key)
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                if offset == 0 {
                    "invalid recipient envelope"
                } else {
                    "metadata authentication failed"
                }
            );
        }
    }
    Ok(())
}
