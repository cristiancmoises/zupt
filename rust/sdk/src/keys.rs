// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::{fs::File, io::Write};
#[cfg(unix)]
use std::{fs::Metadata as KeyIdentity, fs::OpenOptions, os::unix::fs::OpenOptionsExt};
use zupt_format::pq::Mode;
#[cfg(windows)]
use zupt_linux_io::FileIdentity as KeyIdentity;

#[cfg(feature = "full-sdk-fields")]
mod lifecycle;
#[cfg(feature = "full-sdk-fields")]
mod serialized;

// Keep the serialized bytes inside the handle allocated by the caller's hooks.
#[cfg_attr(feature = "full-sdk-fields", expect(clippy::large_enum_variant))]
pub(super) enum Key {
    Recipient(RecipientKey, Option<KeyIdentity>),
    #[cfg(feature = "full-sdk-fields")]
    Serialized(zeroize::Zeroizing<[u8; zupt_format::pq::LEGACY_SDK_PUBLIC_BYTES]>),
}

impl Key {
    pub(super) fn recipient(&self) -> Result<&RecipientKey> {
        match self {
            #[cfg(feature = "full-sdk-fields")]
            Self::Recipient(key, _) if key.mode() == Mode::Sdk => {
                Err(Error::new(-13, "historical full-SDK handle is read-only"))
            }
            Self::Recipient(key, _) => Ok(key),
            #[cfg(feature = "full-sdk-fields")]
            Self::Serialized(_) => Err(Error::new(
                -6,
                "serialized public material is not a validated recipient key",
            )),
        }
    }

    pub(super) fn identity(&self) -> Option<&KeyIdentity> {
        match self {
            Self::Recipient(_, identity) => identity.as_ref(),
            #[cfg(feature = "full-sdk-fields")]
            Self::Serialized(_) => None,
        }
    }
}

fn public(key: &Key) -> Result<Key> {
    let recipient = match key {
        Key::Recipient(recipient, _) => recipient,
        #[cfg(feature = "full-sdk-fields")]
        Key::Serialized(_) => {
            return Err(Error::new(-6, "raw public material is not a validated key"))
        }
    };
    let encoded = recipient.public_bytes()?;
    #[cfg(unix)]
    let identity = key.identity().cloned();
    #[cfg(windows)]
    let identity = key.identity().copied();
    Ok(Key::Recipient(
        RecipientKey::read(encoded.as_slice(), recipient.mode(), false)?,
        identity,
    ))
}
#[cfg(unix)]
fn open_key(path: &Path) -> Result<(File, KeyIdentity)> {
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let identity = input.metadata()?;
    if !identity.is_file() {
        return Err(Error::new(-6, "key must be a regular file"));
    }
    Ok((input, identity))
}

#[cfg(windows)]
fn open_key(path: &Path) -> Result<(File, KeyIdentity)> {
    let input = zupt_linux_io::open_credential(path)?;
    let identity = zupt_linux_io::file_identity(&input)?;
    Ok((input, identity))
}

#[cfg(feature = "full-sdk-fields")]
pub(super) fn legacy_sdk_private(path: &Path) -> Result<RecipientKey> {
    let (input, _) = open_key(path)?;
    RecipientKey::read(input, Mode::Sdk, true).map_err(|err| Error::new(-6, err.to_string()))
}

#[cfg(feature = "full-sdk-fields")]
pub(super) fn native_sdk_key(path: &Path, private: bool) -> Result<RecipientKey> {
    let (input, _) = open_key(path)?;
    let key = RecipientKey::read(input, Mode::Hybrid1024, private)
        .map_err(|err| Error::new(-6, err.to_string()))?;
    if !key.is_hybrid1024_role(private) {
        return Err(Error::new(
            -6,
            "expected hybrid ML-KEM-1024 key with the selected role",
        ));
    }
    Ok(key)
}

unsafe fn read(path_ptr: *const c_char, private: bool) -> Result<Key> {
    let (input, identity) = open_key(path(path_ptr)?)?;
    #[cfg(feature = "full-sdk-fields")]
    let recipient = lifecycle::read(input, private)?;
    #[cfg(not(feature = "full-sdk-fields"))]
    let recipient = RecipientKey::read(input, Mode::Hybrid1024, private)
        .map_err(|e| Error::new(-6, e.to_string()))?;
    let key = Key::Recipient(recipient, Some(identity));
    // A public handle never retains the private portion of a combined key.
    if private {
        Ok(key)
    } else {
        public(&key)
    }
}
unsafe fn key_out(out: *mut *mut Key, make: impl FnOnce() -> Result<Key>) -> Result<()> {
    #[cfg(not(feature = "full-sdk-fields"))]
    {
        out_handle(out, make)
    }
    #[cfg(feature = "full-sdk-fields")]
    {
        if out.is_null() {
            return Err(invalid("null key output pointer"));
        }
        // The historical full ABI preserves the caller's slot on all failures.
        let handle = memory::create_handle(make()?)?;
        out.write(handle);
        Ok(())
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_keypair_generate(_: *mut Ctx, out: *mut *mut Key) -> i32 {
    guard(|| {
        key_out(out, || {
            RecipientKey::generate(Mode::Hybrid1024)
                .map(|key| Key::Recipient(key, None))
                .map_err(|err| Error::new(-18, err.to_string()))
        })
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_keypair_save_private(key: *const Key, p: *const c_char) -> i32 {
    guard(|| {
        let key = required(key)?.recipient()?;
        let target = path(p)?;
        #[cfg(feature = "full-sdk-fields")]
        if !key.is_hybrid1024_role(true) {
            return Err(Error::new(-6, "native private key required"));
        }
        stage::publish_file(target, 0o600, |f| Ok(key.write_private(f)?))
    })
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_keypair_save_public(key: *const Key, p: *const c_char) -> i32 {
    guard(|| {
        let data = required(key)?.recipient()?.public_bytes()?;
        stage::publish_file(path(p)?, 0o644, |f| Ok(f.write_all(&data)?))
    })
}
unsafe fn destroy_key(key: *mut Key) {
    #[cfg(feature = "full-sdk-fields")]
    {
        if !key.is_null() {
            ptr::drop_in_place(key);
            memory::zuptsdk_secure_zero(key.cast(), std::mem::size_of::<Key>());
            memory::zuptsdk_free(key.cast());
        }
    }
    #[cfg(not(feature = "full-sdk-fields"))]
    destroy(key)
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_keypair_destroy(key: *mut Key) {
    destroy_key(key)
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_privkey_load(p: *const c_char, out: *mut *mut Key) -> i32 {
    guard(|| key_out(out, || read(p, true)))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_pubkey_load(p: *const c_char, out: *mut *mut Key) -> i32 {
    guard(|| key_out(out, || read(p, false)))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_privkey_get_public(key: *const Key, out: *mut *mut Key) -> i32 {
    guard(|| key_out(out, || public(required(key)?)))
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_pubkey_destroy(key: *mut Key) {
    destroy_key(key)
}
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_privkey_destroy(key: *mut Key) {
    destroy_key(key)
}
