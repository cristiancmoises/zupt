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

/// Detached-envelope file APIs need the preview-only password and parameter
/// modules, which the libvuptsdk-base profile omits.
#[cfg(not(feature = "libvuptsdk-base"))]
mod detached {
    use super::*;

    /// Read a regular file of at most `cap` bytes, rejecting growth during the read.
    fn read_regular(path: &Path, cap: u64) -> Result<Zeroizing<Vec<u8>>> {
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
        if meta.len() > cap {
            return Err(Error::new(-15, "input file is too large"));
        }
        let mut data = Zeroizing::new(Vec::new());
        data.try_reserve_exact(meta.len() as usize)
            .map_err(|_| Error::new(-2, "input allocation failed"))?;
        data.resize(meta.len() as usize, 0);
        file.read_exact(&mut data).map_err(io_error)?;
        if file.read(&mut [0; 1]).map_err(io_error)? != 0 {
            return Err(io_error("input grew during read"));
        }
        stage::close(file).map_err(io_error)?;
        Ok(data)
    }

    /// Detached envelopes on disk are `header || ciphertext || tag` with no length
    /// prefix, as 2.0.3 wrote them. Unlike 2.0.3, outputs are created privately
    /// and atomically and never replace an existing entry.
    const FILE_PLAIN_MAX: usize = recipient::MAX_PLAIN;
    const PASSWORD_HEADER: usize = zupt_format::sdk_fields::PASSWORD_HEADER_LEN;
    const RECIPIENT_V1_HEADER: usize = 1312;
    const FILE_TAG: usize = 16;

    unsafe fn detached_file(
        input: *const c_char,
        output: *const c_char,
        cap: usize,
        run: impl FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        let input = path(input)?.to_owned();
        let output = path(output)?.to_owned();
        let data = read_regular(&input, cap as u64)?;
        let destination = stage::Destination::new(&output).map_err(io_error)?;
        let result = run(&data)?;
        destination.publish_new(&result).map_err(io_error)
    }

    fn split_header(data: &[u8], header: usize) -> Result<(&[u8], &[u8])> {
        data.split_at_checked(header)
            .ok_or_else(|| Error::new(-4, "file is shorter than its header"))
    }

    #[no_mangle]
    pub unsafe extern "C" fn zuptsdk_encrypt_file_password(
        _ctx: *mut Ctx,
        pw: *const Secure,
        params: *const crate::params::PasswordParams,
        input: *const c_char,
        output: *const c_char,
        aad: *const u8,
        aad_len: usize,
    ) -> i32 {
        guard(|| {
            let password = crate::password::password(pw)?;
            let aad = crate::password::associated(aad, aad_len)?;
            let costs =
                params
                    .as_ref()
                    .map_or(zupt_format::sdk_fields::PasswordCosts::MODERATE, |p| {
                        zupt_format::sdk_fields::PasswordCosts {
                            memory_kib: p.memory_kib,
                            passes: p.iterations,
                            lanes: p.lanes,
                        }
                    });
            detached_file(input, output, FILE_PLAIN_MAX, |plain| {
                let (header, sealed) =
                    zupt_format::sdk_fields::seal_password(password, plain, aad, costs)
                        .map_err(crate::password::blob_error)?;
                let mut file = Zeroizing::new(Vec::new());
                file.try_reserve_exact(header.len() + sealed.len())
                    .map_err(|_| Error::new(-2, "output allocation failed"))?;
                file.extend_from_slice(&header);
                file.extend_from_slice(&sealed);
                Ok(file)
            })
        })
    }

    #[no_mangle]
    pub unsafe extern "C" fn zuptsdk_decrypt_file_password(
        _ctx: *mut Ctx,
        pw: *const Secure,
        input: *const c_char,
        output: *const c_char,
        aad: *const u8,
        aad_len: usize,
    ) -> i32 {
        guard(|| {
            let password = crate::password::password(pw)?;
            let aad = crate::password::associated(aad, aad_len)?;
            let cap = FILE_PLAIN_MAX + PASSWORD_HEADER + FILE_TAG;
            detached_file(input, output, cap, |data| {
                let (header, sealed) = split_header(data, PASSWORD_HEADER)?;
                zupt_format::sdk_fields::open_password(password, header, sealed, aad)
                    .map_err(crate::password::blob_error)
            })
        })
    }

    /// New recipient data is written only for native ML-KEM-1024 keys.
    #[no_mangle]
    pub unsafe extern "C" fn zuptsdk_encrypt_file_pq(
        _ctx: *mut Ctx,
        _public: *const Key,
        _input: *const c_char,
        _output: *const c_char,
        _aad: *const u8,
        _aad_len: usize,
    ) -> i32 {
        guard(|| {
            Err(Error::new(
                -13,
                "new ML-KEM-768 recipient envelopes are not written by this preview",
            ))
        })
    }

    /// Reads version 1 files, as 2.0.3 did through `zuptsdk_decrypt_pq`.
    #[no_mangle]
    pub unsafe extern "C" fn zuptsdk_decrypt_file_pq(
        _ctx: *mut Ctx,
        private: *const Key,
        input: *const c_char,
        output: *const c_char,
        aad: *const u8,
        aad_len: usize,
    ) -> i32 {
        guard(|| {
            let key = match required(private)? {
                Key::Recipient(key, _) => key,
                Key::Serialized(_) => {
                    return Err(Error::new(
                        -6,
                        "serialized public material is not a private key",
                    ))
                }
            };
            let aad = crate::password::associated(aad, aad_len)?;
            let cap = FILE_PLAIN_MAX + RECIPIENT_V1_HEADER + FILE_TAG;
            detached_file(input, output, cap, |data| {
                let (header, sealed) = split_header(data, RECIPIENT_V1_HEADER)?;
                LegacySdkBlob::detached(header, sealed)
                    .and_then(|blob| blob.decrypt_v1_with_aad(key, aad))
                    .map_err(legacy_error)
            })
        })
    }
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
