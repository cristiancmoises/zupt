// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::capabilities::{Capabilities, Protection, Recipient};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub struct Command {
    pub args: Vec<OsString>,
    pub password: Option<Zeroizing<String>>,
}

type ActionResult<T> = Result<T, &'static str>;

fn path_arg(path: &Path) -> ActionResult<OsString> {
    if path.as_os_str().is_empty() {
        Err("Select a path.")
    } else if path.as_os_str().as_encoded_bytes().starts_with(b"-") {
        // Older CLIs also accept ./-option as a literal positional path.
        Ok(Path::new(".").join(path).into_os_string())
    } else {
        Ok(path.as_os_str().to_owned())
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut result = path.as_os_str().to_owned();
    result.push(suffix);
    result.into()
}

pub fn public_key_path(private: &Path) -> PathBuf {
    match (private.file_stem(), private.extension()) {
        (Some(stem), Some(_)) => {
            let mut leaf = stem.to_owned();
            leaf.push("_public.key");
            private.with_file_name(leaf)
        }
        _ => suffixed(private, ".pub"),
    }
}

/// Identify a key file from its header so a selected mode cannot contradict
/// the key. Native keys use role 0/1 and zero bytes 6-7; SDK keys use role
/// 1/2 and start their payload at byte 6.
pub fn key_mode(path: &Path) -> Option<Recipient> {
    use std::io::Read;
    let mut header = [0u8; 9];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    let native = header[6..8] == [0, 0];
    match (&header[..4], header[4], header[5]) {
        (b"PQVV", ..) if &header[4..8] == b"BOX1" && matches!(header[8], b'P' | b'S') => {
            Some(Recipient::Box)
        }
        (b"ZPQK", 1 | 2, 0 | 1) if native => Some(Recipient::Full),
        (b"ZKEY", 2, 0 | 1) if native => Some(Recipient::Hybrid),
        (b"ZKEY", 1, 0 | 1) if native => Some(Recipient::Hybrid),
        (b"ZKEY", 1, 1 | 2) => Some(Recipient::Sdk),
        _ => None,
    }
}

/// Native v1 keys (`ZKEY`/`ZPQK` version 1, zero bytes 6-7) use ML-KEM-768
/// and need `--ml-kem-768` when exporting their public key.
pub fn is_legacy_key(path: &Path) -> bool {
    use std::io::Read;
    let mut header = [0u8; 8];
    if std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut header))
        .is_err()
    {
        return false;
    }
    let native = header[6..8] == [0, 0];
    native
        && matches!(
            (&header[..4], header[4], header[5]),
            (b"ZKEY" | b"ZPQK", 1, 0 | 1)
        )
}

fn require_mode(mode: Recipient, caps: &Capabilities) -> ActionResult<()> {
    if caps.supports(mode) {
        Ok(())
    } else {
        Err("The selected CLI does not support this key type.")
    }
}

pub struct Keypair {
    pub public_key: PathBuf,
    /// Run in sequence. Start the public export only after private generation succeeds.
    pub commands: Vec<Command>,
}

pub fn generate(
    mode: Recipient,
    private: &Path,
    public: Option<&Path>,
    caps: &Capabilities,
) -> ActionResult<Keypair> {
    require_mode(mode, caps)?;
    let mut args = vec!["keygen".into()];
    args.extend(mode.keygen_flag().map(OsString::from));
    args.extend(["-o".into(), path_arg(private)?]);
    let mut commands = vec![Command {
        args,
        password: None,
    }];
    let public_key = if mode == Recipient::Sdk {
        suffixed(private, ".pub")
    } else {
        let public_key = public
            .map(Path::to_owned)
            .unwrap_or_else(|| public_key_path(private));
        // Box key generation already publishes the <private>.pub companion.
        if mode != Recipient::Box || public_key != suffixed(private, ".pub") {
            commands.push(export(mode, private, &public_key, caps)?);
        }
        public_key
    };
    Ok(Keypair {
        public_key,
        commands,
    })
}

pub fn export(
    mode: Recipient,
    private: &Path,
    public: &Path,
    caps: &Capabilities,
) -> ActionResult<Command> {
    let mode = key_mode(private).unwrap_or(mode);
    require_mode(mode, caps)?;
    let mut args = vec!["keygen".into(), "--pub".into()];
    args.extend(mode.keygen_flag().map(OsString::from));
    if matches!(mode, Recipient::Hybrid | Recipient::Full) && is_legacy_key(private) {
        args.push("--ml-kem-768".into());
    }
    args.extend([
        "-o".into(),
        path_arg(public)?,
        "-k".into(),
        path_arg(private)?,
    ]);
    Ok(Command {
        args,
        password: None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Auto,
    VaptVupt,
    Lzhp,
    Store,
}

impl Codec {
    pub fn level_enabled(self, caps: &Capabilities) -> bool {
        caps.vv_level || matches!(self, Self::Lzhp | Self::Store)
    }
}

pub struct Compress<'a> {
    pub sources: &'a [PathBuf],
    pub archive: Option<&'a Path>,
    pub codec: Codec,
    pub level: u8,
    pub dedup: bool,
    pub solid: bool,
    pub key: Option<(Recipient, &'a Path)>,
}

impl Compress<'_> {
    pub fn command(
        self,
        caps: &Capabilities,
        password: Option<Zeroizing<String>>,
    ) -> ActionResult<Command> {
        let first = self.sources.first().ok_or("Select files or a directory.")?;
        let mut args = vec!["compress".into()];
        if self.codec.level_enabled(caps) {
            if !(1..=9).contains(&self.level) {
                return Err("Choose a compression level from 1 to 9.");
            }
            args.extend(["-l".into(), self.level.to_string().into()]);
        }
        let codec = match self.codec {
            Codec::Auto => None,
            Codec::VaptVupt => Some("--vv"),
            Codec::Lzhp => Some("--lzhp"),
            Codec::Store => Some("-s"),
        };
        args.extend(codec.map(OsString::from));
        if self.dedup {
            args.push("--dedup".into());
        }
        if self.solid {
            args.push("--solid".into());
        }
        if let Some((mode, key)) = self.key {
            let mode = key_mode(key).unwrap_or(mode);
            require_mode(mode, caps)?;
            if password.is_some() {
                return Err("Choose either a password or a recipient key.");
            }
            args.extend([mode.credential_flag().into(), path_arg(key)?]);
        }
        let archive = self
            .archive
            .map(Path::to_owned)
            .unwrap_or_else(|| suffixed(first, ".zupt"));
        args.push(path_arg(&archive)?);
        for source in self.sources {
            args.push(path_arg(source)?);
        }
        Ok(Command { args, password })
    }
}

#[derive(Default)]
pub struct Credentials<'a> {
    pub password: Option<Zeroizing<String>>,
    pub key: Option<&'a Path>,
    pub mode: Option<Recipient>,
}

#[derive(Clone, Copy)]
pub enum ReadAction<'a> {
    Extract(Option<&'a Path>),
    Verify,
    Vault,
}

impl ReadAction<'_> {
    pub fn command(
        self,
        archive: &Path,
        protection: Protection,
        mut supplied: Credentials<'_>,
        caps: &Capabilities,
    ) -> ActionResult<Command> {
        match protection {
            Protection::Recipient(_) if supplied.key.is_none() => {
                return Err("Select the matching private key for this archive.")
            }
            Protection::Password if supplied.password.is_none() => {
                return Err("Enter the archive password.")
            }
            _ => {}
        }
        let mut args = match self {
            Self::Extract(output) => {
                let mut args = vec!["extract".into()];
                if let Some(output) = output {
                    args.extend(["-o".into(), path_arg(output)?]);
                }
                args
            }
            Self::Vault => {
                if !matches!(protection, Protection::Password | Protection::Recipient(_)) {
                    return Err("Select an encrypted archive for the vault.");
                }
                vec!["vault".into()]
            }
            Self::Verify => {
                if matches!(protection, Protection::Plain | Protection::Password) {
                    supplied.key = None;
                }
                if matches!(protection, Protection::Plain | Protection::Recipient(_)) {
                    supplied.password = None;
                }
                vec!["test".into()]
            }
        };
        if let Some(key) = supplied.key {
            let mode = match protection {
                Protection::Recipient(mode) => mode,
                _ => key_mode(key).or(supplied.mode).unwrap_or(Recipient::Hybrid),
            };
            require_mode(mode, caps)?;
            if supplied.password.is_some() {
                return Err("Choose either a password or a recipient key.");
            }
            args.extend([mode.credential_flag().into(), path_arg(key)?]);
        }
        args.push(path_arg(archive)?);
        Ok(Command {
            args,
            password: supplied.password,
        })
    }
}

pub fn info(archive: &Path) -> ActionResult<Command> {
    Ok(Command {
        args: vec!["info".into(), path_arg(archive)?],
        password: None,
    })
}

pub fn disk_backup(
    source: &Path,
    archive: &Path,
    dedup: bool,
    password: Option<Zeroizing<String>>,
) -> ActionResult<Command> {
    let mut args = vec!["disk".into(), "backup".into()];
    if dedup {
        args.push("--dedup".into());
    }
    args.extend([path_arg(archive)?, path_arg(source)?]);
    Ok(Command { args, password })
}

pub fn disk_restore(
    archive: &Path,
    target: &Path,
    overwrite_confirmed: bool,
    password: Option<Zeroizing<String>>,
) -> ActionResult<Command> {
    if !overwrite_confirmed {
        return Err("Confirm the restore target before starting.");
    }
    Ok(Command {
        args: vec![
            "disk".into(),
            "restore".into(),
            path_arg(archive)?,
            path_arg(target)?,
        ],
        password,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_uses_ml_kem_768_only_for_v1_native_keys() {
        let dir = std::env::temp_dir().join(format!("zupt-ops-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let caps = Capabilities {
            pq_only: true,
            sdk: true,
            pq_box: true,
            vv_level: true,
            default_kdf: "Argon2id",
        };
        let cases = [
            (
                "v1_hyb.key",
                [b'Z', b'K', b'E', b'Y', 1, 1, 0, 0, 0],
                Recipient::Hybrid,
                true,
            ),
            (
                "v2_hyb.key",
                [b'Z', b'K', b'E', b'Y', 2, 1, 0, 0, 0],
                Recipient::Hybrid,
                false,
            ),
            (
                "v1_pq.key",
                [b'Z', b'P', b'Q', b'K', 1, 1, 0, 0, 0],
                Recipient::Full,
                true,
            ),
            (
                "v2_pq.key",
                [b'Z', b'P', b'Q', b'K', 2, 1, 0, 0, 0],
                Recipient::Full,
                false,
            ),
            (
                "sdk.key",
                [b'Z', b'K', b'E', b'Y', 1, 2, 42, 99, 0],
                Recipient::Sdk,
                false,
            ),
            ("box.key", *b"PQVVBOX1S", Recipient::Box, false),
        ];
        for (name, header, expected_mode, expect_legacy) in cases {
            let private = dir.join(name);
            let public = dir.join(format!("{name}.pub"));
            std::fs::write(&private, header).unwrap();
            assert_eq!(key_mode(&private), Some(expected_mode), "{name}");
            assert_eq!(is_legacy_key(&private), expect_legacy, "{name}");
            let cmd = export(expected_mode, &private, &public, &caps).unwrap();
            assert_eq!(
                cmd.args.iter().any(|a| a == "--ml-kem-768"),
                expect_legacy,
                "{name}: {:?}",
                cmd.args
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
