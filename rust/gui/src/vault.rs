// SPDX-License-Identifier: AGPL-3.0-or-later
//! The vault uses a private binary pipe. Never route it through the text job log.
use crate::capabilities::Protection;
use crate::desktop::ReadCredentials;
use crate::discovery::{self, Cli};
use crate::job::{prepare_args, validate_password};
use crate::operations::{self, Credentials, ReadAction};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_FILE: u64 = 512 * 1024 * 1024;
const MAX_THUMBNAIL_INPUT: u64 = 16 * 1024 * 1024;
/// Text is shown whole in one read-only view, so keep it small.
pub const MAX_TEXT: u64 = 4 * 1024 * 1024;

pub struct Member {
    pub name: Zeroizing<String>,
    pub size: u64,
}

impl Member {
    pub fn kind(&self) -> &'static str {
        let ext = self.name.rsplit_once('.').map_or("", |(_, ext)| ext);
        match ext.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => "jpeg",
            "png" => "png",
            "gif" => "gif",
            "webp" => "webp",
            "bmp" => "bmp",
            "mp4" | "mov" | "m4v" | "webm" | "mkv" | "avi" | "ogv" | "mpeg" | "mpg" => "video",
            "mp3" | "m4a" | "aac" | "flac" | "wav" | "ogg" | "oga" | "opus" => "audio",
            "pdf" => "pdf",
            e if crate::office::supported(e) => "office",
            "txt" | "text" | "md" | "log" | "csv" | "tsv" | "json" | "xml" | "yaml" | "yml"
            | "toml" | "ini" | "conf" | "cfg" | "srt" => "text",
            _ => "file",
        }
    }

    pub fn previewable(&self, thumbnail: bool) -> bool {
        let kind = self.kind();
        let limit = match (thumbnail, kind) {
            (true, _) => MAX_THUMBNAIL_INPUT,
            (false, "text") => MAX_TEXT,
            (false, "office") => crate::office::MAX_OFFICE,
            (false, _) => MAX_FILE,
        };
        let image = matches!(kind, "jpeg" | "png" | "gif" | "webp" | "bmp");
        (1..=limit).contains(&self.size) && kind != "file" && (image || !thumbnail)
    }

    /// Any member up to `MAX_FILE` (including empty and non-previewable files)
    /// can be copied out through the private vault pipe.
    pub fn exportable(&self) -> bool {
        self.size <= MAX_FILE
    }
}

/// Keep playlists and text containers away from the video backend. The
/// archive label is never interpreted as a path, URL, or decoder option.
pub fn video_container(bytes: &[u8]) -> bool {
    bytes.get(4..8) == Some(b"ftyp")
        || bytes.starts_with(b"\x1a\x45\xdf\xa3")
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"AVI "))
        || bytes.starts_with(b"OggS")
        || bytes.starts_with(b"\x00\x00\x01\xba")
}

/// Audio reaches the same backend as video; accept only real audio streams.
pub fn audio_container(bytes: &[u8]) -> bool {
    let mpeg_frame = bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] & 0xe0 == 0xe0;
    bytes.starts_with(b"ID3")
        || mpeg_frame
        || bytes.starts_with(b"fLaC")
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE"))
        || bytes.starts_with(b"OggS")
        || bytes.get(4..8) == Some(b"ftyp")
}

pub fn pdf_document(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
}

/// Plain UTF-8 without NUL bytes; anything else is not shown as text.
pub fn text_document(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.contains('\0'))
}

pub enum Event {
    Opened(Arc<Vec<Member>>),
    Media(usize, bool, Zeroizing<Vec<u8>>),
    Export(usize, Zeroizing<Vec<u8>>),
}

enum Request {
    Preview { index: usize, thumbnail: bool },
    Export { index: usize },
}

#[derive(Default)]
struct Control {
    cancelled: AtomicBool,
    child: Mutex<Option<Child>>,
}

impl Control {
    fn stop(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }
}

pub struct Session {
    control: Arc<Control>,
    requests: mpsc::SyncSender<Request>,
    events: mpsc::Receiver<Event>,
}

impl Session {
    pub fn open(cli: Arc<Cli>, path: PathBuf, auth: ReadCredentials) -> io::Result<Self> {
        if auth.key.is_some() == auth.password.is_some() || path.as_os_str().is_empty() {
            return Err(io::Error::other(
                "Select an archive and either a password or a private key.",
            ));
        }
        if let Some(password) = auth.password.as_deref() {
            validate_password(password)?;
        }
        let (requests, input) = mpsc::sync_channel(1);
        let (output, events) = mpsc::sync_channel(1);
        let control = Arc::new(Control::default());
        let worker = control.clone();
        std::thread::Builder::new()
            .name("zupt-vault".into())
            .spawn(move || {
                // Closing the event pipe reports a single generic failure to the UI.
                let _ = serve(&cli, &path, auth, &worker, input, output);
                if let Some(mut child) = worker.child.lock().unwrap().take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            })?;
        Ok(Self {
            control,
            requests,
            events,
        })
    }

    pub fn request(&self, index: usize, thumbnail: bool) -> bool {
        self.requests
            .try_send(Request::Preview { index, thumbnail })
            .is_ok()
    }

    pub fn export(&self, index: usize) -> bool {
        self.requests.try_send(Request::Export { index }).is_ok()
    }

    pub fn poll(&self) -> Result<Event, mpsc::TryRecvError> {
        self.events.try_recv()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.control.stop();
    }
}

fn read_number<const N: usize>(pipe: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    pipe.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn catalog(pipe: &mut impl Read) -> io::Result<Vec<Member>> {
    if &read_number(pipe)? != b"ZUPTVLT1" {
        return Err(io::Error::other("Incompatible vault reader"));
    }
    let count = u32::from_le_bytes(read_number(pipe)?) as usize;
    if count > 50_000 {
        return Err(io::Error::other("Too many vault entries"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_le_bytes(read_number(pipe)?) as usize;
        if !(1..=4095).contains(&len) {
            return Err(io::Error::other("Invalid vault name length"));
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        pipe.read_exact(&mut bytes)?;
        let name = Zeroizing::new(
            std::str::from_utf8(&bytes)
                .map_err(io::Error::other)?
                .to_owned(),
        );
        entries.push(Member {
            name,
            size: u64::from_le_bytes(read_number(pipe)?),
        });
    }
    Ok(entries)
}

fn payload(pipe: &mut impl Read, expected: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let size = u64::from_le_bytes(read_number(pipe)?);
    if size != expected || size > MAX_FILE {
        return Err(io::Error::other("Invalid vault frame"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(size as usize)
        .map_err(io::Error::other)?;
    bytes.resize(size as usize, 0);
    pipe.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn serve(
    cli: &Cli,
    path: &Path,
    auth: ReadCredentials,
    control: &Control,
    requests: mpsc::Receiver<Request>,
    events: mpsc::SyncSender<Event>,
) -> io::Result<()> {
    let info = operations::info(path).map_err(io::Error::other)?;
    let (code, report) = discovery::probe_cancellable(
        &cli.executable,
        info.args,
        Duration::from_secs(15),
        &control.cancelled,
    )?;
    let protection = Protection::detect(code == 0, &report);
    let supplied = Credentials {
        password: auth.password,
        key: auth.key.as_deref(),
        mode: auth.mode,
    };
    let command = ReadAction::Vault
        .command(path, protection, supplied, &cli.capabilities)
        .map_err(io::Error::other)?;
    let args = prepare_args(command.args, command.password.is_some())?;
    let mut process = Command::new(&cli.executable);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        process.creation_flags(0x0800_0000);
    }
    let mut child = process
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().expect("piped stdin");
    let mut output = child.stdout.take().expect("piped stdout");
    *control.child.lock().unwrap() = Some(child);
    if control.cancelled.load(Ordering::Acquire) {
        return Ok(());
    }
    if let Some(password) = command.password {
        input.write_all(password.as_bytes())?;
        input.write_all(b"\n")?;
    }
    let members = Arc::new(catalog(&mut output)?);
    if events.send(Event::Opened(members.clone())).is_err() {
        return Ok(());
    }
    while let Ok(request) = requests.recv() {
        let (index, thumbnail, is_export) = match request {
            Request::Preview { index, thumbnail } => (index, thumbnail, false),
            Request::Export { index } => (index, false, true),
        };
        let entry = members
            .get(index)
            .ok_or_else(|| io::Error::other("Unknown vault entry"))?;
        if is_export {
            if !entry.exportable() {
                return Err(io::Error::other("Vault file exceeds export limit"));
            }
        } else if !entry.previewable(thumbnail) {
            return Err(io::Error::other("Unavailable vault preview"));
        }
        input.write_all(&(index as u32).to_le_bytes())?;
        let data = payload(&mut output, entry.size)?;
        let event = if is_export {
            Event::Export(index, data)
        } else {
            Event::Media(index, thumbnail, data)
        };
        if events.send(event).is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_bounded_frames_are_displayable() {
        let mut data = b"ZUPTVLT1".to_vec();
        data.extend(1_u32.to_le_bytes());
        data.extend(6_u32.to_le_bytes());
        data.extend(b"a.WebP");
        data.extend(3_u64.to_le_bytes());
        for end in 0..data.len() {
            assert!(catalog(&mut &data[..end]).is_err());
        }
        let entry = &catalog(&mut data.as_slice()).unwrap()[0];
        assert_eq!(entry.kind(), "webp");
        assert!(entry.previewable(true));
        let mut frame = 3_u64.to_le_bytes().to_vec();
        frame.extend(b"abc");
        assert_eq!(&**payload(&mut frame.as_slice(), 3).unwrap(), b"abc");
        assert!(payload(&mut frame.as_slice(), 2).is_err());
        assert!(payload(&mut &frame[..10], 3).is_err());
        assert!(payload(&mut &(MAX_FILE + 1).to_le_bytes()[..], MAX_FILE + 1).is_err());
        data[8..12].copy_from_slice(&50_001_u32.to_le_bytes());
        assert!(catalog(&mut data.as_slice()).is_err());
    }

    #[test]
    fn only_known_media_can_be_requested() {
        assert!(!video_container(b"#EXTM3U\nrelative.ts"));
        assert!(video_container(b"\x00\x00\x00\x18ftypisom"));
        assert!(video_container(b"\x1a\x45\xdf\xa3"));
        let mut member = Member {
            name: Zeroizing::new("clip.MKV".to_owned()),
            size: MAX_FILE,
        };
        assert!(member.previewable(false));
        assert!(!member.previewable(true));
        member.size += 1;
        assert!(!member.previewable(false));
        member.name = Zeroizing::new("code.svg".to_owned());
        member.size = 12;
        assert!(!member.previewable(false));
        for (name, kind) in [
            ("song.MP3", "audio"),
            ("book.pdf", "pdf"),
            ("notes.md", "text"),
        ] {
            member.name = Zeroizing::new(name.to_owned());
            assert_eq!(member.kind(), kind);
            assert!(member.previewable(false));
            assert!(!member.previewable(true));
        }
        member.size = MAX_TEXT + 1;
        assert!(!member.previewable(false));
    }

    #[test]
    fn audio_pdf_and_text_need_matching_content() {
        assert!(audio_container(b"ID3\x04\0"));
        assert!(audio_container(b"\xff\xfb\x90\x64"));
        assert!(audio_container(b"fLaC\0\0"));
        assert!(audio_container(b"RIFF\0\0\0\0WAVEfmt "));
        assert!(audio_container(b"OggS\0"));
        assert!(audio_container(b"\0\0\0\x20ftypM4A "));
        assert!(!audio_container(b"#EXTM3U\nstream.mp3"));
        assert!(!audio_container(b"RIFF\0\0\0\0AVI "));
        assert!(pdf_document(b"%PDF-1.7\n"));
        assert!(!pdf_document(b"<html>%PDF-"));
        assert_eq!(text_document("ação\n".as_bytes()), Some("ação\n"));
        assert_eq!(text_document(b"a\0b"), None);
        assert_eq!(text_document(b"\xff\xfe"), None);
    }

    #[test]
    fn non_previewable_and_empty_members_remain_exportable() {
        let cases = [
            ("archive.zip", 1024, false, true),
            ("empty.bin", 0, false, true),
            ("huge.txt", MAX_TEXT + 1, false, true),
            ("max.bin", MAX_FILE, false, true),
            ("too_big.bin", MAX_FILE + 1, false, false),
        ];
        for (name, size, previewable, exportable) in cases {
            let member = Member {
                name: Zeroizing::new(name.to_owned()),
                size,
            };
            assert_eq!(member.previewable(false), previewable, "{name}");
            assert_eq!(member.exportable(), exportable, "{name}");
        }
        let empty = 0_u64.to_le_bytes();
        assert!(payload(&mut empty.as_slice(), 0).unwrap().is_empty());
    }
}
