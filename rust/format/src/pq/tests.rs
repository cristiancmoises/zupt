// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;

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
