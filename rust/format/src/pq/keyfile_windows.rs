// SPDX-License-Identifier: AGPL-3.0-or-later
//! Publish recipient key files atomically into a pinned Windows directory.
use super::{Mode, RecipientKey};
use std::{
    io::{self, Write},
    path::Path,
};
use zupt_linux_io::{FileDestination, PublishMode};

pub struct KeyDestination {
    primary: FileDestination,
    companion: Option<FileDestination>,
    public: bool,
}

impl KeyDestination {
    pub fn new(path: &Path, mode: Mode, public: bool) -> io::Result<Self> {
        let primary = FileDestination::for_key_generation(path)?;
        let companion = if !public && matches!(mode, Mode::Sdk | Mode::PqBox) {
            let mut leaf = primary.leaf_name().to_owned();
            leaf.push(".pub");
            Some(primary.sibling(&leaf)?)
        } else {
            None
        };
        for destination in std::iter::once(&primary).chain(companion.iter()) {
            if destination.existing()?.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "key output already exists",
                ));
            }
        }
        Ok(Self {
            primary,
            companion,
            public,
        })
    }

    #[cfg(feature = "full-sdk-fields")]
    pub fn may_alias(&self, other: &Self) -> io::Result<bool> {
        use zupt_linux_io::file_identity;
        Ok(file_identity(self.primary.parent_directory())?
            == file_identity(other.primary.parent_directory())?
            && super::ambiguous_key_names(
                self.primary.leaf_name().as_encoded_bytes(),
                other.primary.leaf_name().as_encoded_bytes(),
            ))
    }

    pub fn save(&self, key: &RecipientKey) -> io::Result<()> {
        if self.public {
            let bytes = key.public_bytes()?;
            return self
                .primary
                .publish(PublishMode::CreateNew, |file| file.write_all(&bytes));
        }
        let save_private = || {
            self.primary
                .publish(PublishMode::CreateNew, |file| key.write_private(file))
        };
        let Some(companion) = &self.companion else {
            return save_private();
        };
        let public = key.public_bytes()?;
        let mut private_created = false;
        // Finish both payloads in private staging before exposing either name.
        // The private key remains recoverable if a late collision blocks the
        // companion's final no-replace rename.
        companion
            .publish(PublishMode::CreateNew, |file| {
                file.write_all(&public)?;
                file.sync_all()?;
                save_private()?;
                private_created = true;
                Ok(())
            })
            .map_err(|err| {
                if private_created {
                    io::Error::new(
                        err.kind(),
                        format!(
                            "private key created; companion public key publication failed: {err}"
                        ),
                    )
                } else {
                    err
                }
            })
    }
}
