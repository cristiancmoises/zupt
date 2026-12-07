// SPDX-License-Identifier: AGPL-3.0-or-later
//! JNI entry points of co.securityops.zupt.core.archive.DesktopNative.
//!
//! Archives and outputs are app-private files named by absolute ASCII paths:
//! the input is opened read-only and the output must already exist, created by
//! the app with private permissions; it is truncated, never created here.
//! Passwords are copied into memory that is cleared on drop.
//! Errors become UnsupportedOperationException for unsupported archives and
//! IOException otherwise; a pending VM exception is never replaced, and a
//! panic is reported as an IOException instead of crossing the boundary.
#![allow(clippy::missing_safety_doc)]

#[allow(
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals,
    dead_code,
    clippy::all
)]
mod jni {
    include!(env!("ZUPT_JNI_BINDINGS"));
}

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use zeroize::Zeroizing;

enum Failure {
    /// A Java exception is already pending.
    Pending,
    Io(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

unsafe fn pending(env: *mut jni::JNIEnv) -> bool {
    ((**env).ExceptionCheck.unwrap())(env) != 0
}

unsafe fn throw(env: *mut jni::JNIEnv, failure: Failure) {
    let Failure::Io(error) = failure else { return };
    if pending(env) {
        return;
    }
    let class = if error.kind() == io::ErrorKind::Unsupported {
        c"java/lang/UnsupportedOperationException"
    } else {
        c"java/io/IOException"
    };
    let message = CString::new(error.to_string().replace('\0', " "))
        .unwrap_or_else(|_| c"Desktop archive error".to_owned());
    let class = ((**env).FindClass.unwrap())(env, class.as_ptr());
    if !class.is_null() {
        ((**env).ThrowNew.unwrap())(env, class, message.as_ptr());
    }
}

/// Run `body` and turn its failure or panic into a Java exception.
unsafe fn guarded<T>(
    env: *mut jni::JNIEnv,
    fallback: T,
    body: impl FnOnce() -> Result<T, Failure>,
) -> T {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(value)) => value,
        Ok(Err(failure)) => {
            throw(env, failure);
            fallback
        }
        Err(_) => {
            throw(
                env,
                Failure::Io(io::Error::other("Desktop archive reader failed")),
            );
            fallback
        }
    }
}

unsafe fn path(env: *mut jni::JNIEnv, string: jni::jstring) -> Result<String, Failure> {
    if string.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Missing file path").into());
    }
    let length = ((**env).GetStringUTFLength.unwrap())(env, string);
    let chars = ((**env).GetStringLength.unwrap())(env, string);
    if pending(env) {
        return Err(Failure::Pending);
    }
    // Modified UTF-8 equals ASCII only when every character is one byte.
    if !(1..=4096).contains(&length) || length != chars {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "File paths must be ASCII").into());
    }
    let mut bytes = vec![0u8; length as usize + 1];
    ((**env).GetStringUTFRegion.unwrap())(env, string, 0, chars, bytes.as_mut_ptr().cast());
    if pending(env) {
        return Err(Failure::Pending);
    }
    bytes.truncate(length as usize);
    if !bytes.is_ascii() || bytes.contains(&0) || bytes.first() != Some(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "File paths must be absolute ASCII",
        )
        .into());
    }
    Ok(String::from_utf8(bytes).expect("ASCII"))
}

unsafe fn input(env: *mut jni::JNIEnv, string: jni::jstring) -> Result<File, Failure> {
    Ok(File::open(path(env, string)?)?)
}

unsafe fn output(env: *mut jni::JNIEnv, string: jni::jstring) -> Result<File, Failure> {
    Ok(OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path(env, string)?)?)
}

unsafe fn password(
    env: *mut jni::JNIEnv,
    array: jni::jbyteArray,
) -> Result<Option<Zeroizing<Vec<u8>>>, Failure> {
    if array.is_null() {
        return Ok(None);
    }
    let length = ((**env).GetArrayLength.unwrap())(env, array);
    if !(1..=255).contains(&length) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid password length").into());
    }
    let mut bytes = Zeroizing::new(vec![0u8; length as usize]);
    ((**env).GetByteArrayRegion.unwrap())(env, array, 0, length, bytes.as_mut_ptr().cast());
    if pending(env) {
        return Err(Failure::Pending);
    }
    Ok(Some(bytes))
}

unsafe fn byte_array(env: *mut jni::JNIEnv, data: &[u8]) -> Result<jni::jbyteArray, Failure> {
    let length = jni::jsize::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "Listing too large"))?;
    let array = ((**env).NewByteArray.unwrap())(env, length);
    if array.is_null() {
        return Err(Failure::Pending);
    }
    ((**env).SetByteArrayRegion.unwrap())(env, array, 0, length, data.as_ptr().cast());
    if pending(env) {
        return Err(Failure::Pending);
    }
    Ok(array)
}

/// DesktopNative.probe(archive): header flags, bit 0 encrypted, bit 1 recipient.
#[no_mangle]
pub unsafe extern "system" fn Java_co_securityops_zupt_core_archive_DesktopNative_probe(
    env: *mut jni::JNIEnv,
    _receiver: jni::jobject,
    archive: jni::jstring,
) -> jni::jint {
    guarded(env, -1, || {
        Ok(crate::probe(&mut input(env, archive)?)? as jni::jint)
    })
}

/// DesktopNative.list(archive, password): the encoded listing after checking every member.
#[no_mangle]
pub unsafe extern "system" fn Java_co_securityops_zupt_core_archive_DesktopNative_list(
    env: *mut jni::JNIEnv,
    _receiver: jni::jobject,
    archive: jni::jstring,
    secret: jni::jbyteArray,
) -> jni::jbyteArray {
    guarded(env, ptr::null_mut(), || {
        let secret = password(env, secret)?;
        let entries = crate::list(&mut input(env, archive)?, secret.as_deref().map(|s| &s[..]))?;
        byte_array(env, &crate::encode_listing(&entries)?)
    })
}

/// DesktopNative.verify(archive, password): throws unless every member checks out.
#[no_mangle]
pub unsafe extern "system" fn Java_co_securityops_zupt_core_archive_DesktopNative_verify(
    env: *mut jni::JNIEnv,
    _receiver: jni::jobject,
    archive: jni::jstring,
    secret: jni::jbyteArray,
) {
    guarded(env, (), || {
        let secret = password(env, secret)?;
        crate::verify(&mut input(env, archive)?, secret.as_deref().map(|s| &s[..]))?;
        Ok(())
    })
}

/// DesktopNative.extract(archive, password, index, output): the member size. The
/// output is only valid when the call returns without an exception.
#[no_mangle]
pub unsafe extern "system" fn Java_co_securityops_zupt_core_archive_DesktopNative_extract(
    env: *mut jni::JNIEnv,
    _receiver: jni::jobject,
    archive: jni::jstring,
    secret: jni::jbyteArray,
    index: jni::jint,
    destination: jni::jstring,
) -> jni::jlong {
    guarded(env, -1, || {
        let index = usize::try_from(index)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid member index"))?;
        let secret = password(env, secret)?;
        let mut out = BufWriter::new(output(env, destination)?);
        let entry = crate::extract(
            &mut input(env, archive)?,
            secret.as_deref().map(|s| &s[..]),
            index,
            &mut out,
        )?;
        out.into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        Ok(entry.size as jni::jlong)
    })
}

/// DesktopNative.stage(archive, password, output): every member written to output in
/// archive order, after which the encoded listing is returned. The output is
/// only valid when the call returns without an exception.
#[no_mangle]
pub unsafe extern "system" fn Java_co_securityops_zupt_core_archive_DesktopNative_stage(
    env: *mut jni::JNIEnv,
    _receiver: jni::jobject,
    archive: jni::jstring,
    secret: jni::jbyteArray,
    destination: jni::jstring,
) -> jni::jbyteArray {
    guarded(env, ptr::null_mut(), || {
        let secret = password(env, secret)?;
        let mut out = BufWriter::new(output(env, destination)?);
        let entries = crate::stage(
            &mut input(env, archive)?,
            secret.as_deref().map(|s| &s[..]),
            &mut out,
        )?;
        out.into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        byte_array(env, &crate::encode_listing(&entries)?)
    })
}
