// SPDX-License-Identifier: AGPL-3.0-or-later
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    Hybrid,
    Full,
    Sdk,
    Box,
}

impl Recipient {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "Hybrid — ML-KEM-1024 + X25519 (legacy keys supported)",
            Self::Full => "Full PQ — ML-KEM-1024 (legacy keys supported)",
            Self::Sdk => "SDK v2 compatible",
            Self::Box => "PQ sealed box",
        }
    }

    pub(crate) fn credential_flag(self) -> &'static str {
        match self {
            Self::Hybrid => "--pq",
            Self::Full => "--pq-only",
            Self::Sdk => "--pq-sdk",
            Self::Box => "--pq-box",
        }
    }

    pub(crate) fn keygen_flag(self) -> Option<&'static str> {
        match self {
            Self::Hybrid => None,
            Self::Full => Some("--pq-only"),
            Self::Sdk => Some("--sdk"),
            Self::Box => Some("--box"),
        }
    }
}

pub struct Capabilities {
    pub pq_only: bool,
    pub sdk: bool,
    pub pq_box: bool,
    pub vv_level: bool,
    pub default_kdf: &'static str,
}

impl Capabilities {
    pub fn detect(version: &str, help: impl FnOnce() -> String) -> Self {
        let mut sdk = false;
        let mut pq_box = false;
        let mut default_kdf = "PBKDF2-SHA256";
        let mut explicit_sdk = None;
        let mut explicit_box = None;
        let mut explicit_full = None;
        let mut explicit_level = None;
        for line in version.lines() {
            let line = line.to_ascii_lowercase();
            if let Some(flags) = line.strip_prefix("capabilities:") {
                for flag in flags.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                    let (name, value) = flag.split_once('=').unwrap_or((flag, ""));
                    let slot = match name {
                        "pq-only" => &mut explicit_full,
                        "pq-box" => &mut explicit_box,
                        "pq-sdk" => &mut explicit_sdk,
                        "vv-level" => &mut explicit_level,
                        _ => continue,
                    };
                    *slot = Some(slot.unwrap_or(true) && value == "enabled");
                }
            } else if let Some(legacy) = line.strip_prefix("build integrations:") {
                let enabled = |token| {
                    legacy
                        .split(|c: char| c == ',' || c.is_ascii_whitespace())
                        .any(|field| field == token)
                };
                sdk = enabled("libvuptsdk=enabled");
                pq_box = enabled("libpqvaptvupt=enabled");
            } else if let Some(legacy) = line.strip_prefix("build:") {
                sdk = legacy.contains("full") && legacy.contains("vuptsdk");
            } else if let Some(kdf) = line.strip_prefix("kdf:") {
                default_kdf = if kdf.contains("argon2id (default)") {
                    "Argon2id"
                } else {
                    "PBKDF2-SHA256"
                };
            }
        }
        Self {
            pq_only: explicit_full
                .unwrap_or_else(|| version.contains("--pq-only") || help().contains("--pq-only")),
            sdk: explicit_sdk.unwrap_or(sdk),
            pq_box: explicit_box.unwrap_or(pq_box),
            vv_level: explicit_level.unwrap_or(true),
            default_kdf,
        }
    }

    pub fn supports(&self, recipient: Recipient) -> bool {
        match recipient {
            Recipient::Hybrid => true,
            Recipient::Full => self.pq_only,
            Recipient::Sdk => self.sdk,
            Recipient::Box => self.pq_box,
        }
    }

    pub fn recipients(&self) -> impl Iterator<Item = Recipient> + '_ {
        [
            Recipient::Hybrid,
            Recipient::Full,
            Recipient::Sdk,
            Recipient::Box,
        ]
        .into_iter()
        .filter(|mode| self.supports(*mode))
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Protection {
    Unknown,
    Plain,
    Password,
    Recipient(Recipient),
}

impl Protection {
    pub fn detect(success: bool, report: &str) -> Self {
        if !success {
            return Self::Unknown;
        }
        let mut encrypted = None;
        let mut mode = None;
        for line in report.lines() {
            let Some((name, value)) = line.trim().split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("Encrypted") {
                if encrypted.is_some() {
                    return Self::Unknown;
                }
                encrypted = match value.trim().to_ascii_lowercase().as_str() {
                    "yes" => Some(true),
                    "no" => Some(false),
                    _ => return Self::Unknown,
                };
            } else if encrypted.is_some() && name.eq_ignore_ascii_case("Post-quantum") {
                if mode.is_some() {
                    return Self::Unknown;
                }
                let value = value.to_ascii_lowercase();
                mode = Some(
                    if ["sealed box", "sealed-box", "pq box", "pq-box"]
                        .iter()
                        .any(|s| value.contains(s))
                    {
                        Recipient::Box
                    } else if value.contains("ml-kem-768 only") || value.contains("no classical") {
                        Recipient::Full
                    } else if ["sdk v2", "sdk-v2", "hpke"]
                        .iter()
                        .any(|s| value.contains(s))
                    {
                        Recipient::Sdk
                    } else if ["ml-kem-768", "hybrid", "x25519"]
                        .iter()
                        .any(|s| value.contains(s))
                    {
                        Recipient::Hybrid
                    } else {
                        return Self::Unknown;
                    },
                );
            }
        }
        match (encrypted, mode) {
            (Some(true), Some(mode)) => Self::Recipient(mode),
            (Some(true), None) => Self::Password,
            (Some(false), None) => Self::Plain,
            _ => Self::Unknown,
        }
    }
}
