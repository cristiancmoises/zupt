// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn box_keys_and_body_match_python_and_openssl() {
    let ml = B32::from(std::array::from_fn::<_, 32, _>(|i| i as u8));
    let x = std::array::from_fn(|i| i as u8 + 32);
    let nonce = std::array::from_fn::<_, 16, _>(|i| i as u8);
    let mut session = std::array::from_fn(|i| i as u8);
    let wrap = wrap_keys(&ml, &x, &nonce);
    assert_eq!(
        wrap.as_slice(),
        hex(concat!(
            "c25e4cb1d6e17fc70c3ac770d4643a44066304bc58adac6f6800353e4ccd8f6b",
            "f1c151b1278a1c144e319e2dee3d50e16e0c3ae5d840c10bb47c65d56c39afa7"
        ))
    );
    assert_eq!(
        archive_keys(&session).as_slice(),
        hex(concat!(
            "738ef6a96f4e5aa1977d5f14e1239bafc9cd40db837f0287b25808a2a0f15784",
            "52de08eb6f051c840060e9a4d380f46217c1df71b2b79b2cada55fcb4278ad34"
        ))
    );
    crypt_body(&wrap[..32], &nonce, &mut session);
    assert_eq!(
        session.as_slice(),
        hex("77dfa04f3a79bc12952f4fadf1bbf78e9b58ff841d49cab0d14cf0201c1760a0")
    );
}

#[test]
#[allow(deprecated)]
fn identifies_legacy_secret_by_its_key_pair() {
    use ml_kem::ExpandedKeyEncoding;
    let mode = Mode::PqBox;
    let dk = zupt_sdk_legacy::DecapsulationKey::from_seed(Seed::from([0x71; 64]));
    let expanded = Zeroizing::new(dk.to_expanded_bytes());
    let mut bytes = Zeroizing::new(vec![0; mode.file_len(true)]);
    bytes[..FILE_HEADER].copy_from_slice(b"PQVVBOX1S");
    bytes[FILE_HEADER..FILE_HEADER + ML_PRIVATE].copy_from_slice(&expanded);
    bytes[FILE_HEADER + ML_PRIVATE..].fill(0x68);
    let key = RecipientKey::read(bytes.as_slice(), mode, true).unwrap();
    assert!(key.box_secret == Some(PrivateProfile::Legacy));
    let public = key.public_bytes().unwrap();
    assert_eq!(
        &public[FILE_HEADER..FILE_HEADER + ML_PUBLIC],
        dk.encapsulation_key().to_bytes().as_slice()
    );
    bytes[FILE_HEADER..FILE_HEADER + 1152].fill(0);
    assert!(RecipientKey::read(bytes.as_slice(), mode, true).is_err());
}

#[cfg(unix)]
#[test]
fn checks_box_roles_and_all_authenticated_fields() {
    let mode = Mode::PqBox;
    let key = RecipientKey::generate(mode).unwrap();
    let mut pk = key.public_bytes().unwrap();
    assert_eq!(pk.len(), 1225);
    assert_eq!(key.bytes.len(), 2441);
    assert_eq!(&pk[..FILE_HEADER], b"PQVVBOX1P");
    assert_eq!(&key.bytes[..FILE_HEADER], b"PQVVBOX1S");
    assert!(RecipientKey::read(key.bytes.as_slice(), mode, false).is_err());
    assert!(RecipientKey::read(pk.as_slice(), mode, true).is_err());
    assert!(key.encapsulate().is_err());
    let public = RecipientKey::read(pk.as_slice(), mode, false).unwrap();
    let private = RecipientKey::read(key.bytes.as_slice(), mode, true).unwrap();
    assert!(private.box_secret == Some(PrivateProfile::Fips203));
    pk[FILE_HEADER + ML_PUBLIC..].fill(0);
    assert!(RecipientKey::read(pk.as_slice(), mode, false).is_err());
    let (archive, envelope) = public.encapsulate().unwrap();
    assert!(bool::from(
        archive
            .as_slice()
            .ct_eq(private.decapsulate(&envelope).unwrap().as_slice())
    ));
    assert!(public.decapsulate(&envelope).is_err());
    for i in [
        0,
        1,
        PREFIX,
        PREFIX + CT.start,
        PREFIX + EPHEMERAL.start,
        PREFIX + NONCE.start,
        PREFIX + TAG.start,
        PREFIX + BODY.start,
    ] {
        let mut bad = envelope.clone();
        bad[i] ^= 1;
        assert!(
            private.decapsulate(&bad).is_err(),
            "accepted mutation at {i}"
        );
    }
    let mut bad = envelope;
    bad[PREFIX + EPHEMERAL.start..PREFIX + EPHEMERAL.end].fill(0);
    assert!(private.decapsulate(&bad).is_err());
    assert!(private.decapsulate(&bad[..bad.len() - 1]).is_err());
}
