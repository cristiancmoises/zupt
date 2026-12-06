// SPDX-License-Identifier: AGPL-3.0-or-later
//! Recipient buffer operations and the bounded file wrappers that share them.
use super::*;
#[cfg(unix)]
use std::fs::File;
use zupt_format::pq::{LegacySdkBlob, LegacySdkReadError};
use zupt_format::sdk_fields::recipient::{self, RecipientBlob};

enum Operation<'a> {
    Encrypt(&'a [u8], RecipientKey),
    DecryptV3(RecipientBlob<'a>, RecipientKey),
    DecryptV2(LegacySdkBlob<'a>, RecipientKey),
}

fn legacy_error(error: LegacySdkReadError) -> Error {
    Error::new(error as i32, format!("SDK recipient blob: {error:?}"))
}

impl<'a> Operation<'a> {
    fn encrypt(input: &'a [u8], key_path: Result<&Path>) -> Result<Self> {
        recipient::check_plain_size(input.len()).map_err(recipient_error)?;
        Ok(Self::Encrypt(
            input,
            keys::native_sdk_key(key_path?, false)?,
        ))
    }

    fn decrypt(input: &'a [u8], key_path: Result<&Path>) -> Result<Self> {
        if RecipientBlob::recognizes(input) {
            let framed = RecipientBlob::parse(input).map_err(recipient_error)?;
            Ok(Self::DecryptV3(
                framed,
                keys::native_sdk_key(key_path?, true)?,
            ))
        } else {
            let framed = LegacySdkBlob::parse(input).map_err(legacy_error)?;
            let path = key_path.map_err(|_| Error::new(-3, "invalid recipient key path"))?;
            Ok(Self::DecryptV2(framed, keys::legacy_sdk_private(path)?))
        }
    }

    fn run(self) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Encrypt(input, key) => recipient::encrypt(&key, input).map_err(recipient_error),
            Self::DecryptV3(framed, key) => framed.decrypt(&key).map_err(recipient_error),
            Self::DecryptV2(framed, key) => framed.decrypt(&key).map_err(legacy_error),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_encrypt(
    public_path: *const c_char,
    plaintext: *const u8,
    size: usize,
    blob_out: *mut *mut u8,
    blob_len: *mut usize,
) -> i32 {
    guard(|| {
        if public_path.is_null() || blob_out.is_null() || blob_len.is_null() {
            return Err(invalid("null recipient blob argument"));
        }
        let data = Operation::encrypt(bytes(plaintext, size)?, path(public_path))?.run()?;
        memory::return_data(&data, blob_out, blob_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_decrypt(
    private_path: *const c_char,
    blob: *const u8,
    size: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    guard(|| {
        if private_path.is_null() || plaintext_out.is_null() || plaintext_len.is_null() {
            return Err(invalid("null recipient blob argument"));
        }
        let data = Operation::decrypt(bytes(blob, size)?, path(private_path))?.run()?;
        memory::return_data(&data, plaintext_out, plaintext_len)
    })
}

// This ABI passes userdata last and has no cancellation return value.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void)>;

fn io_error(error: impl fmt::Display) -> Error {
    Error::new(-3, error.to_string())
}

fn read_input(path: &Path, encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
    }
    .map_err(io_error)?;
    #[cfg(windows)]
    let mut file = zupt_linux_io::open_regular(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(io_error("expected a regular file"));
    }
    let data = read_sized(&mut file, meta.len(), encrypt)?;
    stage::close(file).map_err(io_error)?;
    Ok(data)
}

fn read_sized(reader: &mut impl Read, len: u64, encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let max_wire = recipient::MAX_PLAIN + if encrypt { 0 } else { recipient::OVERHEAD };
    if len > max_wire as u64 {
        return Err(Error::new(-15, "recipient file is too large"));
    }
    let len = len as usize;
    let mut prefix = [0; 9];
    let prefetched = if !encrypt && len > recipient::MAX_PLAIN {
        reader.read_exact(&mut prefix).map_err(io_error)?;
        // The historical parser uses the little-endian header length in the prefix.
        // Enforce its body limit before reserving an entire file buffer.
        if !RecipientBlob::recognizes(&prefix) {
            let header = u32::from_le_bytes(prefix[..4].try_into().expect("four prefix bytes"));
            if len as u64 > recipient::MAX_PLAIN as u64 + u64::from(header) + 4 + 16 {
                return Err(Error::new(-15, "recipient file is too large"));
            }
        }
        prefix.len()
    } else {
        0
    };
    let mut data = Zeroizing::new(Vec::new());
    data.try_reserve_exact(len)
        .map_err(|_| Error::new(-2, "input allocation failed"))?;
    data.resize(len, 0);
    data[..prefetched].copy_from_slice(&prefix[..prefetched]);
    reader
        .read_exact(&mut data[prefetched..])
        .map_err(io_error)?;
    if reader.read(&mut [0; 1]).map_err(io_error)? != 0 {
        return Err(io_error("input grew during read"));
    }
    Ok(data)
}

unsafe fn file_operation(
    key: *const c_char,
    input: *const c_char,
    output: *const c_char,
    progress: Progress,
    userdata: *mut c_void,
    encrypt: bool,
) -> i32 {
    guard(|| {
        let key = path(key)?.to_owned();
        let input = path(input)?.to_owned();
        let output = path(output)?.to_owned();
        let data = read_input(&input, encrypt)?;
        let destination = stage::Destination::new(&output).map_err(io_error);
        let operation = if encrypt {
            Operation::encrypt(&data, Ok(&key))
        } else {
            Operation::decrypt(&data, Ok(&key))
        };
        // Foreign code may change directories, replace a key path or reenter the SDK.
        // All paths have been resolved and key loading errors are retained across this call.
        if let Some(callback) = progress {
            callback(0, data.len() as u64, userdata);
        }
        let result = operation?.run()?;
        if let Some(callback) = progress {
            let done = if encrypt { data.len() } else { result.len() } as u64;
            callback(done, done, userdata);
        }
        destination?.publish_new(&result).map_err(io_error)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_encrypt_file(
    key: *const c_char,
    input: *const c_char,
    output: *const c_char,
    progress: Progress,
    userdata: *mut c_void,
) -> i32 {
    file_operation(key, input, output, progress, userdata, true)
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_easy_decrypt_file(
    key: *const c_char,
    input: *const c_char,
    output: *const c_char,
    progress: Progress,
    userdata: *mut c_void,
) -> i32 {
    file_operation(key, input, output, progress, userdata, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recipient_files_check_caps_and_exact_input_length() {
        let mut empty = &b""[..];
        assert_eq!(
            read_sized(&mut empty, (recipient::MAX_PLAIN + 1) as u64, true)
                .unwrap_err()
                .code,
            -15
        );
        assert_eq!(
            read_sized(
                &mut empty,
                (recipient::MAX_PLAIN + recipient::OVERHEAD + 1) as u64,
                false
            )
            .unwrap_err()
            .code,
            -15
        );
        let prefix = [0x80, 5, 0, 0, b'Z', b'S', b'D', b'K', 2];
        assert_eq!(
            read_sized(
                &mut prefix.as_slice(),
                (recipient::MAX_PLAIN + 1429) as u64,
                false
            )
            .unwrap_err()
            .code,
            -15
        );
        assert_eq!(read_sized(&mut empty, 1, true).unwrap_err().code, -3);
        assert_eq!(read_sized(&mut &b"ab"[..], 1, true).unwrap_err().code, -3);
        assert_eq!(*read_sized(&mut &b"ab"[..], 2, true).unwrap(), b"ab");
    }
}
