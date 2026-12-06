// SPDX-License-Identifier: AGPL-3.0-or-later
//! `zuptsdk_inspect_header`: unauthenticated summary of an SDK header.
//!
//! The rules were measured on the 2.0.3 runtime: the magic and an 8-byte
//! minimum are checked before the output changes; afterwards the output is
//! cleared and filled from the header bytes even when a later length or mode
//! check fails. Version and AEAD bytes are reported without validation.
use super::*;

/// Mirrors the historical `zuptsdk_header_info_t`.
#[repr(C)]
pub struct HeaderInfo {
    pub format_version: i32,
    pub mode: i32,
    pub aead: i32,
    pub argon2id_memory_kib: u32,
    pub argon2id_iterations: u32,
    pub argon2id_lanes: u32,
    pub recipient_fingerprint: [u8; 32],
}

const RECIPIENT_MODE: u8 = 1;
const PASSWORD_MODE: u8 = 2;
const PASSWORD_HEADER: usize = 108;
const RECIPIENT_HEADER_MIN: usize = 1312;

fn word(header: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(
        header[at..at + 4]
            .try_into()
            .expect("checked header length"),
    )
}

fn inspect(header: &[u8], info: &mut HeaderInfo) -> Result<()> {
    if header.len() < 8 || &header[..4] != b"ZSDK" {
        return Err(Error::new(-4, "not an SDK header"));
    }
    *info = HeaderInfo {
        format_version: header[4].into(),
        mode: header[5].into(),
        aead: header[6].into(),
        argon2id_memory_kib: 0,
        argon2id_iterations: 0,
        argon2id_lanes: 0,
        recipient_fingerprint: [0; 32],
    };
    match header[5] {
        PASSWORD_MODE if header.len() >= PASSWORD_HEADER => {
            info.argon2id_memory_kib = word(header, 8);
            info.argon2id_iterations = word(header, 12);
            info.argon2id_lanes = word(header, 16);
            Ok(())
        }
        RECIPIENT_MODE if header.len() >= RECIPIENT_HEADER_MIN => {
            info.recipient_fingerprint.copy_from_slice(&header[8..40]);
            Ok(())
        }
        PASSWORD_MODE | RECIPIENT_MODE => Err(Error::new(-4, "truncated SDK header")),
        _ => Err(Error::new(-4, "unknown SDK header mode")),
    }
}

/// Reports header fields only; nothing here is authenticated.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_inspect_header(
    header: *const u8,
    header_len: usize,
    info: *mut HeaderInfo,
) -> i32 {
    guard(|| {
        let info = info.as_mut().ok_or_else(|| invalid("null header info"))?;
        if header.is_null() {
            return Err(invalid("null header"));
        }
        inspect(bytes(header, header_len)?, info)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank() -> HeaderInfo {
        HeaderInfo {
            format_version: -7,
            mode: -7,
            aead: -7,
            argon2id_memory_kib: 7,
            argon2id_iterations: 7,
            argon2id_lanes: 7,
            recipient_fingerprint: [0xee; 32],
        }
    }

    #[test]
    fn matches_measured_2_0_3_rules() {
        let mut password = [0u8; PASSWORD_HEADER];
        password[..8].copy_from_slice(b"ZSDK\x01\x02\x01\0");
        password[8..12].copy_from_slice(&262_144u32.to_le_bytes());
        password[12..16].copy_from_slice(&3u32.to_le_bytes());
        password[16..20].copy_from_slice(&4u32.to_le_bytes());
        let mut info = blank();
        assert_eq!(
            unsafe { zuptsdk_inspect_header(password.as_ptr(), 108, &mut info) },
            0
        );
        assert_eq!((info.format_version, info.mode, info.aead), (1, 2, 1));
        assert_eq!(
            (
                info.argon2id_memory_kib,
                info.argon2id_iterations,
                info.argon2id_lanes
            ),
            (262_144, 3, 4)
        );

        // Short or foreign input leaves the output untouched.
        let mut info = blank();
        assert_eq!(
            unsafe { zuptsdk_inspect_header(password.as_ptr(), 7, &mut info) },
            -4
        );
        assert_eq!((info.mode, info.argon2id_lanes), (-7, 7));
        // A truncated password header is reported after clearing the output.
        assert_eq!(
            unsafe { zuptsdk_inspect_header(password.as_ptr(), 107, &mut info) },
            -4
        );
        assert_eq!(
            (
                info.format_version,
                info.mode,
                info.aead,
                info.argon2id_lanes
            ),
            (1, 2, 1, 0)
        );

        let mut recipient = [0u8; RECIPIENT_HEADER_MIN];
        recipient[..8].copy_from_slice(b"ZSDK\x02\x01\x03\x01");
        recipient[8..40].copy_from_slice(&[0xb3; 32]);
        let mut info = blank();
        assert_eq!(
            unsafe { zuptsdk_inspect_header(recipient.as_ptr(), 1312, &mut info) },
            0
        );
        assert_eq!((info.format_version, info.mode, info.aead), (2, 1, 3));
        assert_eq!(info.recipient_fingerprint, [0xb3; 32]);
        assert_eq!(
            unsafe { zuptsdk_inspect_header(recipient.as_ptr(), 1311, &mut info) },
            -4
        );
        assert_eq!(info.recipient_fingerprint, [0; 32]);
        recipient[5] = 3;
        assert_eq!(
            unsafe { zuptsdk_inspect_header(recipient.as_ptr(), 1312, &mut info) },
            -4
        );
        assert_eq!(info.mode, 3);

        assert_eq!(
            unsafe { zuptsdk_inspect_header(ptr::null(), 108, &mut info) },
            -1
        );
        assert_eq!(
            unsafe { zuptsdk_inspect_header(password.as_ptr(), 108, ptr::null_mut()) },
            -1
        );
    }
}
