// SPDX-License-Identifier: AGPL-3.0-or-later
//! Select a single key-file format from its version on the same open descriptor.
use super::*;

fn read_error(err: io::Error) -> Error {
    let code = match err.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => -6,
        _ => -3,
    };
    Error::new(code, err.to_string())
}

pub(super) fn read(mut input: impl Read, private: bool) -> Result<RecipientKey> {
    let mut prefix = [0; 6];
    input.read_exact(&mut prefix).map_err(read_error)?;
    let mode = match &prefix[..5] {
        b"ZKEY\x01" => Mode::Sdk,
        b"ZKEY\x02" => Mode::Hybrid1024,
        _ => return Err(Error::new(-6, "unrecognized full-SDK or native key file")),
    };
    RecipientKey::read(prefix.as_slice().chain(input), mode, private).map_err(read_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_private_projects_to_serializable_public_only() {
        let private = RecipientKey::generate(Mode::Sdk).unwrap();
        let public_bytes = private.public_bytes().unwrap();
        let mut secret = zeroize::Zeroizing::new(Vec::new());
        private.write_private(&mut *secret).unwrap();
        let loaded = Key::Recipient(read(secret.as_slice(), true).unwrap(), None);
        let public = public(&loaded).unwrap();
        let Key::Recipient(material, _) = public else {
            panic!("expected validated key")
        };
        assert_eq!(material.mode(), Mode::Sdk);
        assert_eq!(
            material.legacy_sdk_public_material().unwrap().as_slice(),
            &public_bytes[6..1222]
        );
        assert!(material.write_private(io::sink()).is_err());
        assert!(matches!(loaded.recipient(), Err(error) if error.code == -13));
        assert!(matches!(read(public_bytes.as_slice(), true), Err(error) if error.code == -6));
        let native_v1 = RecipientKey::generate(Mode::Hybrid)
            .unwrap()
            .public_bytes()
            .unwrap();
        assert!(matches!(read(native_v1.as_slice(), false), Err(error) if error.code == -6));
    }
}
