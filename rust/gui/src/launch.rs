// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{ffi::OsString, path::PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Launch {
    Help,
    Version,
    SelfTest,
    Window(Selection),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum Selection {
    #[default]
    Keys,
    Compress(Vec<PathBuf>),
    Extract(PathBuf),
}

impl Selection {
    pub fn from_paths(paths: Vec<PathBuf>) -> Self {
        match paths.first() {
            None => Self::Keys,
            Some(path) if path.as_os_str().as_encoded_bytes().ends_with(b".zupt") => {
                Self::Extract(path.clone())
            }
            _ => Self::Compress(paths),
        }
    }
}

impl Launch {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Self {
        let mut args = args.into_iter();
        let Some(first) = args.next() else {
            return Self::Window(Selection::Keys);
        };
        match first.to_str() {
            Some("--version" | "-V" | "version") => Self::Version,
            Some("--help" | "-h" | "help") => Self::Help,
            Some("--selftest") => Self::SelfTest,
            Some("--compress") => {
                Self::Window(Selection::Compress(args.map(PathBuf::from).collect()))
            }
            Some("--extract") => Self::Window(Selection::Extract(
                args.next().map(PathBuf::from).unwrap_or_default(),
            )),
            _ => Self::Window(Selection::from_paths(
                std::iter::once(first)
                    .chain(args)
                    .map(PathBuf::from)
                    .collect(),
            )),
        }
    }
}

pub const USAGE: &str = "usage: zupt-gui [ARCHIVE.zupt | --extract ARCHIVE.zupt | --compress FILE [FILE ...]]\n       zupt-gui --selftest\n       zupt-gui --version";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_and_drop_intents_preserve_complete_paths() {
        let paths = vec![PathBuf::from("ação|name"), PathBuf::from("second.zupt")];
        assert_eq!(
            Selection::from_paths(paths.clone()),
            Selection::Compress(paths.clone())
        );
        let mut argv = vec![OsString::from("--compress")];
        argv.extend(paths.iter().map(|p| p.as_os_str().to_owned()));
        assert_eq!(
            Launch::parse(argv),
            Launch::Window(Selection::Compress(paths))
        );
        assert_eq!(
            Launch::parse(["example.zupt", "other"].map(OsString::from)),
            Launch::Window(Selection::Extract("example.zupt".into()))
        );
        assert_eq!(
            Launch::parse(["--extract", "image"].map(OsString::from)),
            Launch::Window(Selection::Extract("image".into()))
        );
    }
}
