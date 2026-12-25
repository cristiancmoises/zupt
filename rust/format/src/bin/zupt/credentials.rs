// SPDX-License-Identifier: AGPL-3.0-or-later
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) type Identity = std::fs::Metadata;
#[cfg(windows)]
pub(super) type Identity = zupt_linux_io::FileIdentity;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
};
use zeroize::Zeroizing;

#[cfg(unix)]
#[path = "credentials/terminal.rs"]
mod terminal;

#[cfg(any(windows, test))]
#[path = "credentials/windows_prompt.rs"]
mod windows_prompt;

/// Credential selection for an archive writer or disk operation. Parsing all
/// options before resolving the selection avoids prompting on conflicting input.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) enum Selection {
    Password(Source),
    Recipient(OsString, zupt_format::pq::Mode),
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) enum Material {
    Password(Zeroizing<Vec<u8>>),
    Recipient(zupt_format::pq::RecipientKey),
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Selection {
    pub(super) fn take_option(
        slot: &mut Option<Self>,
        arg: &OsStr,
        args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    ) -> io::Result<bool> {
        if !is_option(arg) && super::recipient_mode(arg).is_none() {
            return Ok(false);
        }
        if slot.is_some() {
            return Err(invalid("duplicate or conflicting encryption credentials"));
        }
        *slot = Some(if let Some(mode) = super::recipient_mode(arg) {
            Self::Recipient(
                args.next()
                    .ok_or_else(|| invalid("missing recipient key"))?,
                mode,
            )
        } else {
            Self::Password(Source::parse(arg, args)?)
        });
        Ok(true)
    }

    pub(super) fn resolve(self, writing: bool) -> io::Result<(Material, Option<Identity>)> {
        match self {
            Self::Password(source) => {
                let resolved = source.resolve(writing)?;
                Ok((Material::Password(resolved.password), resolved.identity))
            }
            Self::Recipient(path, mode) => {
                let file = open_credential_file(path.as_ref())?;
                let identity = identity(&file)?;
                let key = zupt_format::pq::RecipientKey::read(file, mode, !writing)?;
                Ok((Material::Recipient(key), identity))
            }
        }
    }
}

pub(super) enum Source {
    Argument(OsString),
    File(OsString),
    Fd(i32),
    VaultStdin,
    Prompt,
}

pub(super) struct Resolved {
    pub(super) password: Zeroizing<Vec<u8>>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(super) identity: Option<Identity>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn is_option(arg: &OsStr) -> bool {
    arg == "-p"
        || arg == "--password"
        || arg == "--pass-file"
        || arg == "--pass-fd"
        || arg == "--password-prompt"
}

impl Source {
    pub(super) fn parse(
        option: &OsStr,
        args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    ) -> io::Result<Self> {
        if option == "--password-prompt" {
            Ok(Self::Prompt)
        } else if option == "-p" || option == "--password" {
            if args
                .peek()
                .is_some_and(|value| !value.as_encoded_bytes().starts_with(b"-"))
            {
                Ok(Self::Argument(args.next().expect("peeked password")))
            } else {
                Ok(Self::Prompt)
            }
        } else if option == "--pass-file" {
            args.next()
                .map(Self::File)
                .ok_or_else(|| invalid("--pass-file requires a path"))
        } else if option == "--pass-fd" {
            let value = args
                .next()
                .ok_or_else(|| invalid("--pass-fd requires a descriptor number"))?;
            let fd = value
                .to_str()
                .and_then(|s| s.trim_ascii_start().parse::<i32>().ok())
                .filter(|&n| n >= 0)
                .ok_or_else(|| invalid("invalid descriptor for --pass-fd"))?;
            Ok(Self::Fd(fd))
        } else {
            Err(invalid("unknown password source"))
        }
    }

    pub(super) fn resolve(self, confirm: bool) -> io::Result<Resolved> {
        let require_lf = matches!(self, Self::VaultStdin);
        let file = match self {
            Self::Argument(value) => {
                let password = validate_argument(value)?;
                return Ok(Resolved {
                    password,
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    identity: None,
                });
            }
            Self::File(path) => open_credential_file(path.as_ref())?,
            Self::Fd(fd) => duplicate(fd)?,
            Self::VaultStdin => duplicate(0)?,
            Self::Prompt => {
                return Ok(Resolved {
                    password: prompt(confirm)?,
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    identity: None,
                });
            }
        };
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let identity = identity(&file)?;
        let password = password_line(file, false, require_lf)?;
        Ok(Resolved {
            password,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            identity,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn identity(file: &File) -> io::Result<Option<Identity>> {
    file.metadata().map(Some)
}

#[cfg(windows)]
use zupt_linux_io::console::{credential_identity as identity, duplicate_fd as duplicate};

pub(super) fn open_credential_file(path: &std::path::Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        zupt_linux_io::open_credential(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

#[cfg(unix)]
fn duplicate(fd: i32) -> io::Result<File> {
    use std::os::fd::FromRawFd;
    loop {
        // Let the kernel validate the user's integer. An invalid number cannot
        // satisfy the safety contract of BorrowedFd::borrow_raw.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if copy >= 0 {
            // SAFETY: F_DUPFD_CLOEXEC returned a newly owned, open descriptor.
            return Ok(unsafe { File::from_raw_fd(copy) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn duplicate(_: i32) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "password descriptors require POSIX support",
    ))
}

#[cfg(unix)]
use terminal::prompt;

#[cfg(windows)]
use windows_prompt::prompt;

#[cfg(not(any(unix, windows)))]
fn prompt(_: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure password prompt requires POSIX terminal support",
    ))
}

fn validate_argument(value: OsString) -> io::Result<Zeroizing<Vec<u8>>> {
    let password = Zeroizing::new(value.into_encoded_bytes());
    if password.is_empty() {
        return Err(invalid("password cannot be empty"));
    }
    if password.len() > 255 {
        return Err(invalid("password exceeds 255 bytes"));
    }
    Ok(password)
}

#[cfg(any(unix, test))]
fn read_line(input: impl Read, terminal: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    password_line(input, terminal, false)
}

fn password_line(
    mut input: impl Read,
    terminal: bool,
    require_lf: bool,
) -> io::Result<Zeroizing<Vec<u8>>> {
    // Reserve the entire supported length so growing a buffer never releases
    // an allocation containing part of the password.
    let mut password = Zeroizing::new(Vec::with_capacity(255));
    let mut byte = Zeroizing::new([0u8; 1]);
    let mut rejected = None;
    loop {
        match input.read(&mut *byte) {
            Ok(0) if require_lf => return Err(invalid("unterminated vault password line")),
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted && !terminal => continue,
            Err(e) => return Err(e),
        }
        if rejected.is_some() {
            continue;
        }
        if byte[0] == 0 {
            rejected = Some("password contains a NUL byte");
        } else if password.len() == 255 {
            rejected = Some("password exceeds 255 bytes");
        } else {
            password.push(byte[0]);
        }
        if !terminal {
            if let Some(message) = rejected {
                return Err(invalid(message));
            }
        }
        // A rejected terminal line must be consumed with echo still off.
    }
    if let Some(message) = rejected {
        return Err(invalid(message));
    }
    if !terminal && password.last() == Some(&b'\r') {
        password.pop();
    }
    if password.is_empty() {
        return Err(invalid("password cannot be empty"));
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_password_consumes_only_a_non_option_argument() {
        let mut literal = [OsString::from("secret"), OsString::from("archive.zupt")]
            .into_iter()
            .peekable();
        assert!(is_option(OsStr::new("-p")));
        let source = Source::parse(OsStr::new("-p"), &mut literal).unwrap();
        assert!(matches!(source, Source::Argument(_)));
        assert_eq!(literal.next().as_deref(), Some(OsStr::new("archive.zupt")));

        let mut next_option = [OsString::from("--pass-file"), OsString::from("password")]
            .into_iter()
            .peekable();
        assert!(matches!(
            Source::parse(OsStr::new("--password"), &mut next_option).unwrap(),
            Source::Prompt
        ));
        assert_eq!(
            next_option.next().as_deref(),
            Some(OsStr::new("--pass-file"))
        );

        let mut missing = std::iter::empty::<OsString>().peekable();
        assert!(matches!(
            Source::parse(OsStr::new("-p"), &mut missing).unwrap(),
            Source::Prompt
        ));
    }

    #[test]
    fn literal_password_is_bounded_and_owned_in_zeroizing_memory() {
        assert_eq!(
            &*validate_argument(OsString::from("secret")).unwrap(),
            b"secret"
        );
        assert!(validate_argument(OsString::from("")).is_err());
        assert!(validate_argument(OsString::from("x".repeat(256))).is_err());
        assert!(validate_argument(OsString::from("x".repeat(255))).is_ok());

        let resolved = Source::Argument(OsString::from("secret"))
            .resolve(true)
            .unwrap();
        assert_eq!(&*resolved.password, b"secret");
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(resolved.identity.is_none());
    }

    #[test]
    fn streams_preserve_binary_bytes_and_check_the_bound_before_stripping_cr() {
        assert_eq!(
            &*read_line(&b"binary\xff\r\nignored"[..], false).unwrap(),
            b"binary\xff"
        );
        assert!(read_line(&vec![b'p'; 255][..], false).is_ok());
        assert!(read_line(&vec![b'p'; 256][..], false).is_err());
        assert!(read_line(&[vec![b'p'; 255], b"\r\n".to_vec()].concat()[..], false).is_err());
        assert!(read_line(&b"nu\0l\n"[..], false).is_err());
        assert!(read_line(&b"\r\n"[..], false).is_err());
    }

    #[test]
    fn interrupted_stream_reads_retry_without_skipping_bytes() {
        struct Input {
            bytes: &'static [u8],
            interrupted: bool,
        }
        impl Read for Input {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.interrupted = !self.interrupted;
                if self.interrupted {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    self.bytes.read(out)
                }
            }
        }
        assert_eq!(
            &*read_line(
                Input {
                    bytes: b"abc\n",
                    interrupted: false
                },
                false
            )
            .unwrap(),
            b"abc"
        );
    }
}
