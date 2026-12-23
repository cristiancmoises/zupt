// SPDX-License-Identifier: AGPL-3.0-or-later
//! Plain-text rendering of Office documents held in memory.
//!
//! The vault never writes decrypted members to disk, so documents are read
//! here instead of being handed to an external converter. Supported:
//! OOXML (docx, xlsx, pptx and their macro/template variants), OpenDocument
//! (odt, ods, odp and templates) and RTF. The result is plain UTF-8 for the
//! read-only text view; layout, images, styles, formulas and cell number
//! formats are not reproduced.
//!
//! Hostile input is expected: ZIP and DEFLATE are parsed with explicit
//! bounds, entry, total and output budgets, no DTD or entity is expanded,
//! and decrypted buffers are zeroized when dropped.

use std::cell::Cell;
use zeroize::Zeroizing;

/// Largest document file accepted for preview.
pub const MAX_OFFICE: u64 = 64 * 1024 * 1024;
/// Largest rendered text (matches the plain-text viewer).
pub const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_ENTRY: usize = 48 * 1024 * 1024;
const MAX_INFLATED: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;
const MAX_SLIDES: usize = 2_000;
const MAX_SHEETS: usize = 512;
const MAX_COLUMNS: usize = 16_384;
const EMPTY: &str = "(no text content)\n";

/// Whether the extension (any case, without the dot) has a renderer.
pub fn supported(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "docx"
            | "docm"
            | "dotx"
            | "dotm"
            | "xlsx"
            | "xlsm"
            | "xltx"
            | "xltm"
            | "pptx"
            | "pptm"
            | "potx"
            | "potm"
            | "ppsx"
            | "ppsm"
            | "odt"
            | "ott"
            | "ods"
            | "ots"
            | "odp"
            | "otp"
            | "rtf"
            | "doc"
            | "dot"
            | "xls"
            | "xlt"
            | "ppt"
            | "pps"
            | "pot"
    )
}

/// Render `data`, whose format is chosen by the extension of `name`.
/// `None` means unsupported, encrypted, corrupt or over a safety limit.
pub fn render(name: &str, data: &[u8]) -> Option<Zeroizing<String>> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "rtf" => rtf(data),
        "doc" | "dot" | "xls" | "xlt" | "ppt" | "pps" | "pot" => binary(data),
        "docx" | "docm" | "dotx" | "dotm" => docx(&Zip::new(data)?),
        "xlsx" | "xlsm" | "xltx" | "xltm" => xlsx(&Zip::new(data)?),
        "pptx" | "pptm" | "potx" | "potm" | "ppsx" | "ppsm" => pptx(&Zip::new(data)?),
        "odt" | "ott" => odf(&Zip::new(data)?, Odf::Text),
        "ods" | "ots" => odf(&Zip::new(data)?, Odf::Sheet),
        "odp" | "otp" => odf(&Zip::new(data)?, Odf::Slides),
        _ => None,
    }
}

#[path = "office_legacy.rs"]
mod legacy;

/// Office 97-2003 files, chosen by content: the extension often lies (RTF or an
/// OOXML package saved as `.doc` is common).
fn binary(data: &[u8]) -> Option<Zeroizing<String>> {
    if legacy::Cfb::is_cfb(data) {
        let cfb = legacy::Cfb::new(data)?;
        return if cfb.has("WordDocument") {
            legacy::doc(&cfb)
        } else if cfb.has("Workbook") {
            legacy::xls(&cfb)
        } else if cfb.has("PowerPoint Document") {
            legacy::ppt(&cfb)
        } else {
            None
        };
    }
    if data.starts_with(b"{\\rtf") {
        return rtf(data);
    }
    let zip = Zip::new(data)?;
    let has = |name: &str| zip.names().any(|n| n == name);
    if has("word/document.xml") {
        docx(&zip)
    } else if has("xl/workbook.xml") {
        xlsx(&zip)
    } else if has("ppt/presentation.xml") {
        pptx(&zip)
    } else {
        None
    }
}

// ---------------------------------------------------------------- output

struct Out {
    text: Zeroizing<String>,
    truncated: bool,
}

impl Out {
    fn new() -> Self {
        // Reserve everything up front so growth never leaves plaintext behind.
        Self {
            text: Zeroizing::new(String::with_capacity(MAX_OUTPUT + 128)),
            truncated: false,
        }
    }

    fn full(&self) -> bool {
        self.truncated
    }

    fn push(&mut self, c: char) {
        let c = match c {
            '\n' | '\t' => c,
            // Controls and bidirectional overrides would spoof or garble the view.
            c if c.is_control()
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c) =>
            {
                return
            }
            c => c,
        };
        if self.text.len() + c.len_utf8() > MAX_OUTPUT {
            self.truncated = true;
        } else {
            self.text.push(c);
        }
    }

    fn str(&mut self, s: &str) {
        for c in s.chars() {
            self.push(c);
            if self.truncated {
                break;
            }
        }
    }

    /// XML character data: standard and numeric entities only.
    fn xml(&mut self, raw: &str) {
        let mut rest = raw;
        while let Some(i) = rest.find('&') {
            self.str(&rest[..i]);
            rest = &rest[i..];
            match rest.find(';') {
                Some(j) if j <= 10 => {
                    match entity(&rest[1..j]) {
                        Some(c) => self.push(c),
                        None => self.str(&rest[..=j]),
                    }
                    rest = &rest[j + 1..];
                }
                _ => {
                    self.push('&');
                    rest = &rest[1..];
                }
            }
        }
        self.str(rest);
    }

    fn trim_tabs(&mut self, floor: usize) {
        while self.text.len() > floor && self.text.ends_with('\t') {
            self.text.pop();
        }
    }

    fn finish(mut self) -> Zeroizing<String> {
        if self.text.is_empty() {
            self.text.push_str(EMPTY);
        }
        if self.truncated {
            self.text.push_str("\n[Preview truncated at 4 MiB]\n");
        }
        self.text
    }
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = name.strip_prefix('#')?;
            let value = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(value)
        }
    }
}

// ----------------------------------------------------------------- inflate

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl Bits<'_> {
    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut value = self.buf;
        while self.cnt < n {
            value |= u32::from(*self.data.get(self.pos)?) << self.cnt;
            self.pos += 1;
            self.cnt += 8;
        }
        self.buf = value >> n;
        self.cnt -= n;
        Some(value & ((1u32 << n) - 1))
    }

    fn decode(&mut self, h: &Huff) -> Option<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= self.bits(1)? as i32;
            let count = i32::from(h.count[len]);
            if code - count < first {
                return h
                    .symbol
                    .get((index + (code - first)) as usize)
                    .map(|&s| usize::from(s));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        None
    }
}

struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

fn huff(lengths: &[u8]) -> Option<Huff> {
    let mut count = [0u16; 16];
    for &l in lengths {
        *count.get_mut(usize::from(l))? += 1;
    }
    let mut left = 1i32;
    for c in &count[1..] {
        left = (left << 1) - i32::from(*c);
        if left < 0 {
            return None;
        }
    }
    let mut offsets = [0u16; 16];
    for len in 1..15 {
        offsets[len + 1] = offsets[len] + count[len];
    }
    let mut symbol = vec![0u16; lengths.len()];
    for (sym, &l) in lengths.iter().enumerate() {
        if l != 0 {
            symbol[usize::from(offsets[usize::from(l)])] = sym as u16;
            offsets[usize::from(l)] += 1;
        }
    }
    Some(Huff { count, symbol })
}

const LBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEXT: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn codes(b: &mut Bits, out: &mut Vec<u8>, lit: &Huff, dist: &Huff, limit: usize) -> Option<()> {
    loop {
        let sym = b.decode(lit)?;
        if sym < 256 {
            if out.len() >= limit {
                return None;
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Some(());
        } else {
            let s = sym - 257;
            if s >= 29 {
                return None;
            }
            let len = usize::from(LBASE[s]) + b.bits(u32::from(LEXT[s]))? as usize;
            let d = b.decode(dist)?;
            if d >= 30 {
                return None;
            }
            let back = usize::from(DBASE[d]) + b.bits(u32::from(DEXT[d]))? as usize;
            if back > out.len() || out.len() + len > limit {
                return None;
            }
            let start = out.len() - back;
            for i in 0..len {
                let byte = out[start + i];
                out.push(byte);
            }
        }
    }
}

/// Raw DEFLATE (RFC 1951) into a buffer of exactly `size` bytes. A stream that
/// ends short or would grow past `size` is rejected.
fn inflate(data: &[u8], size: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut b = Bits {
        data,
        pos: 0,
        buf: 0,
        cnt: 0,
    };
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    loop {
        let last = b.bits(1)?;
        match b.bits(2)? {
            0 => {
                b.buf = 0;
                b.cnt = 0;
                let p = b.pos;
                let header = data.get(p..p + 4)?;
                let len = usize::from(u16::from_le_bytes([header[0], header[1]]));
                let inverse = u16::from_le_bytes([header[2], header[3]]);
                if len as u16 != !inverse || out.len() + len > size {
                    return None;
                }
                out.extend_from_slice(data.get(p + 4..p + 4 + len)?);
                b.pos = p + 4 + len;
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                codes(&mut b, &mut out, &huff(&lengths)?, &huff(&[5u8; 30])?, size)?;
            }
            2 => {
                let nlen = b.bits(5)? as usize + 257;
                let ndist = b.bits(5)? as usize + 1;
                let ncode = b.bits(4)? as usize + 4;
                if nlen > 286 || ndist > 30 {
                    return None;
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl = [0u8; 19];
                for &slot in &ORDER[..ncode] {
                    cl[slot] = b.bits(3)? as u8;
                }
                let cl = huff(&cl)?;
                let mut lens = [0u8; 320];
                let mut idx = 0;
                while idx < nlen + ndist {
                    let sym = b.decode(&cl)?;
                    if sym < 16 {
                        lens[idx] = sym as u8;
                        idx += 1;
                    } else {
                        let (value, repeat) = match sym {
                            16 if idx > 0 => (lens[idx - 1], 3 + b.bits(2)? as usize),
                            16 => return None,
                            17 => (0, 3 + b.bits(3)? as usize),
                            _ => (0, 11 + b.bits(7)? as usize),
                        };
                        if idx + repeat > nlen + ndist {
                            return None;
                        }
                        lens[idx..idx + repeat].fill(value);
                        idx += repeat;
                    }
                }
                if lens[256] == 0 {
                    return None;
                }
                let lit = huff(&lens[..nlen])?;
                let dist = huff(&lens[nlen..nlen + ndist])?;
                codes(&mut b, &mut out, &lit, &dist, size)?;
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
    }
    (out.len() == size).then_some(out)
}

// --------------------------------------------------------------------- zip

struct Entry {
    name: String,
    method: u16,
    flags: u16,
    compressed: usize,
    size: usize,
    offset: usize,
}

struct Zip<'a> {
    data: &'a [u8],
    entries: Vec<Entry>,
    inflated: Cell<usize>,
    exhausted: Cell<bool>,
}

fn le16(data: &[u8], at: usize) -> Option<usize> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn le32(data: &[u8], at: usize) -> Option<usize> {
    let b = data.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok()
}

impl<'a> Zip<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        if !data.starts_with(b"PK") {
            return None;
        }
        let floor = data.len().saturating_sub(22 + 65_535);
        let eocd = (floor..=data.len().checked_sub(22)?)
            .rev()
            .find(|&i| data[i..].starts_with(b"PK\x05\x06"))?;
        let count = le16(data, eocd + 10)?;
        let mut at = le32(data, eocd + 16)?;
        // ZIP64 would need 64-bit fields; refuse rather than misread them.
        if count == 0xffff || at == 0xffff_ffff || count > MAX_ENTRIES {
            return None;
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            if data.get(at..at.checked_add(4)?)? != b"PK\x01\x02" {
                return None;
            }
            let (name_len, extra, comment) = (
                le16(data, at + 28)?,
                le16(data, at + 30)?,
                le16(data, at + 32)?,
            );
            let name = data.get(at + 46..at + 46 + name_len)?;
            entries.push(Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                method: le16(data, at + 10)? as u16,
                flags: le16(data, at + 8)? as u16,
                compressed: le32(data, at + 20)?,
                size: le32(data, at + 24)?,
                offset: le32(data, at + 42)?,
            });
            at = at.checked_add(46 + name_len + extra + comment)?;
        }
        Some(Self {
            data,
            entries,
            inflated: Cell::new(0),
            exhausted: Cell::new(false),
        })
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }

    fn read(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let e = self.entries.iter().find(|e| e.name == name)?;
        // Bit 0 is traditional encryption; bit 6 is strong encryption.
        if e.flags & 0x41 != 0 || e.size > MAX_ENTRY {
            return None;
        }
        let total = self.inflated.get().checked_add(e.size)?;
        if total > MAX_INFLATED {
            self.exhausted.set(true);
            return None;
        }
        self.inflated.set(total);
        if self.data.get(e.offset..e.offset.checked_add(4)?)? != b"PK\x03\x04" {
            return None;
        }
        let start = e
            .offset
            .checked_add(30 + le16(self.data, e.offset + 26)? + le16(self.data, e.offset + 28)?)?;
        let packed = self.data.get(start..start.checked_add(e.compressed)?)?;
        match e.method {
            0 if e.compressed == e.size => Some(Zeroizing::new(packed.to_vec())),
            8 => inflate(packed, e.size),
            _ => None,
        }
    }

    fn xml(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        self.read(name)
    }
}

fn utf8(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.strip_prefix('\u{feff}').unwrap_or(s))
}

// --------------------------------------------------------------------- xml

enum Tok<'a> {
    Open(&'a str, &'a str),
    Close(&'a str),
    Text(&'a str),
    Cdata(&'a str),
}

/// Minimal non-validating tokenizer. DOCTYPE declarations are skipped and no
/// entity beyond the five predefined and numeric ones is ever expanded.
struct Xml<'a> {
    rest: &'a str,
    pending: Option<&'a str>,
}

impl<'a> Xml<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            rest: text,
            pending: None,
        }
    }
}

impl<'a> Iterator for Xml<'a> {
    type Item = Tok<'a>;

    fn next(&mut self) -> Option<Tok<'a>> {
        if let Some(name) = self.pending.take() {
            return Some(Tok::Close(name));
        }
        loop {
            let s = self.rest;
            if s.is_empty() {
                return None;
            }
            if !s.starts_with('<') {
                let end = s.find('<').unwrap_or(s.len());
                self.rest = &s[end..];
                return Some(Tok::Text(&s[..end]));
            }
            if let Some(r) = s.strip_prefix("<!--") {
                self.rest = r.find("-->").map_or("", |i| &r[i + 3..]);
            } else if let Some(r) = s.strip_prefix("<![CDATA[") {
                let end = r.find("]]>")?;
                self.rest = &r[end + 3..];
                return Some(Tok::Cdata(&r[..end]));
            } else if let Some(r) = s.strip_prefix("<?") {
                self.rest = r.find("?>").map_or("", |i| &r[i + 2..]);
            } else if let Some(r) = s.strip_prefix("<!") {
                let mut depth = 0i32;
                let mut end = None;
                for (i, byte) in r.bytes().enumerate() {
                    match byte {
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        b'>' if depth <= 0 => {
                            end = Some(i);
                            break;
                        }
                        _ => {}
                    }
                }
                self.rest = end.map_or("", |i| &r[i + 1..]);
            } else {
                let r = &s[1..];
                let mut quote = 0u8;
                let mut end = None;
                for (i, byte) in r.bytes().enumerate() {
                    if quote != 0 {
                        if byte == quote {
                            quote = 0;
                        }
                    } else if byte == b'"' || byte == b'\'' {
                        quote = byte;
                    } else if byte == b'>' {
                        end = Some(i);
                        break;
                    }
                }
                let inner = &r[..end?];
                self.rest = &r[end? + 1..];
                if let Some(name) = inner.strip_prefix('/') {
                    return Some(Tok::Close(name.trim()));
                }
                let empty = inner.ends_with('/');
                let inner = if empty {
                    &inner[..inner.len() - 1]
                } else {
                    inner
                };
                let (name, attrs) = match inner.find(|c: char| c.is_ascii_whitespace()) {
                    Some(i) => (&inner[..i], &inner[i..]),
                    None => (inner, ""),
                };
                if empty {
                    self.pending = Some(name);
                }
                return Some(Tok::Open(name, attrs));
            }
        }
    }
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Raw (still escaped) value of the first attribute whose local name is `key`.
fn attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    find_attr(attrs, key, false)
}

/// Like `attr`, but only namespace-qualified names such as `r:id`, so that a
/// plain `id` on the same element is not mistaken for a relationship id.
fn qualified_attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    find_attr(attrs, key, true)
}

fn find_attr<'a>(attrs: &'a str, key: &str, qualified: bool) -> Option<&'a str> {
    let mut s = attrs;
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return None;
        }
        let eq = s.find('=')?;
        let name = s[..eq].trim();
        let rest = s[eq + 1..].trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let rest = &rest[1..];
        let close = rest.find(quote)?;
        s = &rest[close + 1..];
        if local(name) == key && (!qualified || name.contains(':')) {
            return Some(&rest[..close]);
        }
    }
}

/// Containers whose text must not be shown: formatting properties (which hold
/// tab-stop definitions) and the duplicate fallback copy of drawing text.
fn skipped(name: &str) -> bool {
    matches!(
        name,
        "pPr"
            | "rPr"
            | "sectPr"
            | "tblPr"
            | "tblGrid"
            | "trPr"
            | "tcPr"
            | "Fallback"
            | "annotation"
            | "notes"
    )
}

fn resolve(base: &str, target: &str) -> String {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        base.split('/').filter(|p| !p.is_empty()).collect()
    };
    for piece in target.split('/') {
        match piece {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// `(Id, Target)` pairs of a relationships part.
fn relationships(zip: &Zip, path: &str) -> Vec<(String, String)> {
    let Some(buf) = zip.xml(path) else {
        return Vec::new();
    };
    let Some(xml) = utf8(&buf) else {
        return Vec::new();
    };
    Xml::new(xml)
        .filter_map(|tok| match tok {
            Tok::Open(name, attrs) if local(name) == "Relationship" => Some((
                attr(attrs, "Id")?.to_owned(),
                attr(attrs, "Target")?.to_owned(),
            )),
            _ => None,
        })
        .take(MAX_ENTRIES)
        .collect()
}

// -------------------------------------------------------------------- docx

fn docx(zip: &Zip) -> Option<Zeroizing<String>> {
    let buf = zip.xml("word/document.xml")?;
    let mut out = Out::new();
    let (mut in_text, mut skip, mut cells) = (false, 0usize, 0usize);
    for tok in Xml::new(utf8(&buf)?) {
        if out.full() {
            break;
        }
        match tok {
            Tok::Open(name, _) => {
                let name = local(name);
                if skipped(name) {
                    skip += 1;
                } else if skip == 0 {
                    match name {
                        "t" => in_text = true,
                        "tab" => out.push('\t'),
                        "br" | "cr" => out.push('\n'),
                        "tc" => cells += 1,
                        _ => {}
                    }
                }
            }
            Tok::Close(name) => {
                let name = local(name);
                if skipped(name) {
                    skip = skip.saturating_sub(1);
                } else if skip == 0 {
                    match name {
                        "t" => in_text = false,
                        "p" => out.push(if cells > 0 { ' ' } else { '\n' }),
                        "tc" => {
                            cells = cells.saturating_sub(1);
                            out.push('\t');
                        }
                        "tr" => {
                            out.trim_tabs(0);
                            out.push('\n');
                        }
                        _ => {}
                    }
                }
            }
            Tok::Text(text) if in_text && skip == 0 => out.xml(text),
            Tok::Cdata(text) if in_text && skip == 0 => out.str(text),
            _ => {}
        }
    }
    Some(out.finish())
}

// -------------------------------------------------------------------- xlsx

/// Shared strings kept in one zeroized buffer.
struct Shared {
    text: Zeroizing<String>,
    spans: Vec<(usize, usize)>,
}

impl Shared {
    fn get(&self, index: usize) -> &str {
        self.spans
            .get(index)
            .map_or("", |&(from, to)| &self.text[from..to])
    }
}

fn shared_strings(zip: &Zip) -> Shared {
    let mut shared = Shared {
        text: Zeroizing::new(String::new()),
        spans: Vec::new(),
    };
    let Some(buf) = zip.xml("xl/sharedStrings.xml") else {
        return shared;
    };
    let Some(xml) = utf8(&buf) else {
        return shared;
    };
    // Unescaping never grows the text, so one allocation holds everything.
    shared.text = Zeroizing::new(String::with_capacity(xml.len()));
    let (mut start, mut in_text, mut phonetic) = (0, false, 0usize);
    for tok in Xml::new(xml) {
        match tok {
            Tok::Open(name, _) => match local(name) {
                "si" => start = shared.text.len(),
                "t" => in_text = true,
                "rPh" => phonetic += 1,
                _ => {}
            },
            Tok::Close(name) => match local(name) {
                "si" if shared.spans.len() < MAX_ENTRIES * 64 => {
                    shared.spans.push((start, shared.text.len()));
                }
                "t" => in_text = false,
                "rPh" => phonetic = phonetic.saturating_sub(1),
                _ => {}
            },
            Tok::Text(text) if in_text && phonetic == 0 => push_unescaped(&mut shared.text, text),
            Tok::Cdata(text) if in_text && phonetic == 0 => shared.text.push_str(text),
            _ => {}
        }
    }
    shared
}

fn push_unescaped(target: &mut String, raw: &str) {
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        target.push_str(&rest[..i]);
        rest = &rest[i..];
        match rest.find(';') {
            Some(j) if j <= 10 => {
                match entity(&rest[1..j]) {
                    Some(c) => target.push(c),
                    None => target.push_str(&rest[..=j]),
                }
                rest = &rest[j + 1..];
            }
            _ => {
                target.push('&');
                rest = &rest[1..];
            }
        }
    }
    target.push_str(rest);
}

/// Zero-based column of a reference such as `AB12`.
fn column(reference: &str) -> Option<usize> {
    let letters = reference.bytes().take_while(u8::is_ascii_alphabetic);
    let mut index = 0usize;
    let mut seen = 0;
    for byte in letters {
        index = index * 26 + usize::from(byte.to_ascii_uppercase() - b'A' + 1);
        seen += 1;
        if seen > 3 {
            return None;
        }
    }
    (seen > 0 && index <= MAX_COLUMNS).then(|| index - 1)
}

fn sheet_paths(zip: &Zip) -> Vec<(String, String)> {
    let mut sheets = Vec::new();
    if let Some(buf) = zip.xml("xl/workbook.xml") {
        if let Some(xml) = utf8(&buf) {
            let rels = relationships(zip, "xl/_rels/workbook.xml.rels");
            for tok in Xml::new(xml) {
                if let Tok::Open(name, attrs) = tok {
                    if local(name) != "sheet" || sheets.len() >= MAX_SHEETS {
                        continue;
                    }
                    let target = qualified_attr(attrs, "id")
                        .and_then(|id| rels.iter().find(|(rid, _)| rid == id))
                        .map(|(_, target)| resolve("xl", target));
                    if let Some(path) = target {
                        sheets.push((attr(attrs, "name").unwrap_or("").to_owned(), path));
                    }
                }
            }
        }
    }
    if sheets.is_empty() {
        let mut found: Vec<&str> = zip
            .names()
            .filter(|n| n.starts_with("xl/worksheets/sheet") && n.ends_with(".xml"))
            .collect();
        found.sort_by_key(|n| (n.len(), *n));
        sheets = found
            .into_iter()
            .take(MAX_SHEETS)
            .map(|n| (String::new(), n.to_owned()))
            .collect();
    }
    sheets
}

fn xlsx(zip: &Zip) -> Option<Zeroizing<String>> {
    let shared = shared_strings(zip);
    let mut out = Out::new();
    let sheets = sheet_paths(zip);
    if sheets.is_empty() {
        return None;
    }
    for (number, (name, path)) in sheets.iter().enumerate() {
        if out.full() {
            break;
        }
        let Some(buf) = zip.xml(path) else { continue };
        let Some(xml) = utf8(&buf) else { continue };
        if number > 0 {
            out.push('\n');
        }
        out.str("=== ");
        if name.is_empty() {
            out.str(&format!("Sheet {}", number + 1));
        } else {
            out.xml(name);
        }
        out.str(" ===\n");
        sheet(xml, &shared, &mut out);
    }
    (!zip.exhausted.get()).then(|| out.finish())
}

fn sheet(xml: &str, shared: &Shared, out: &mut Out) {
    // `at` is the field the output cursor is in; cells arrive in column order.
    let (mut at, mut next, mut cell_col) = (0usize, 0usize, 0usize);
    let (mut kind, mut in_value, mut in_inline, mut in_text, mut phonetic) =
        ("n", false, false, false, 0usize);
    let mut row_start = out.text.len();
    for tok in Xml::new(xml) {
        if out.full() {
            return;
        }
        match tok {
            Tok::Open(name, attrs) => match local(name) {
                "row" => {
                    at = 0;
                    next = 0;
                    row_start = out.text.len();
                }
                "c" => {
                    cell_col = attr(attrs, "r").and_then(column).unwrap_or(next);
                    next = cell_col + 1;
                    kind = attr(attrs, "t").unwrap_or("n");
                }
                "v" => in_value = true,
                "is" => in_inline = true,
                "t" => in_text = true,
                "rPh" => phonetic += 1,
                _ => {}
            },
            Tok::Close(name) => match local(name) {
                "row" => {
                    out.trim_tabs(row_start);
                    if out.text.len() > row_start {
                        out.push('\n');
                    }
                }
                "v" => in_value = false,
                "is" => in_inline = false,
                "t" => in_text = false,
                "rPh" => phonetic = phonetic.saturating_sub(1),
                _ => {}
            },
            Tok::Text(text) | Tok::Cdata(text)
                if in_value || (in_inline && in_text && phonetic == 0) =>
            {
                while at < cell_col {
                    out.push('\t');
                    at += 1;
                }
                if in_value && kind == "s" {
                    let index = text.trim().parse().unwrap_or(usize::MAX);
                    out.str(shared.get(index));
                } else if in_value && kind == "b" {
                    out.str(if text.trim() == "0" { "FALSE" } else { "TRUE" });
                } else {
                    out.xml(text);
                }
            }
            _ => {}
        }
    }
}

// -------------------------------------------------------------------- pptx

fn slide_paths(zip: &Zip) -> Vec<String> {
    let mut slides = Vec::new();
    if let Some(buf) = zip.xml("ppt/presentation.xml") {
        if let Some(xml) = utf8(&buf) {
            let rels = relationships(zip, "ppt/_rels/presentation.xml.rels");
            for tok in Xml::new(xml) {
                if let Tok::Open(name, attrs) = tok {
                    if local(name) == "sldId" && slides.len() < MAX_SLIDES {
                        let target = qualified_attr(attrs, "id")
                            .and_then(|id| rels.iter().find(|(rid, _)| rid == id));
                        if let Some((_, target)) = target {
                            slides.push(resolve("ppt", target));
                        }
                    }
                }
            }
        }
    }
    if slides.is_empty() {
        let mut found: Vec<&str> = zip
            .names()
            .filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
            .collect();
        found.sort_by_key(|n| (n.len(), *n));
        slides = found
            .into_iter()
            .take(MAX_SLIDES)
            .map(str::to_owned)
            .collect();
    }
    slides
}

fn pptx(zip: &Zip) -> Option<Zeroizing<String>> {
    let slides = slide_paths(zip);
    if slides.is_empty() {
        return None;
    }
    let mut out = Out::new();
    for (number, path) in slides.iter().enumerate() {
        if out.full() {
            break;
        }
        let Some(buf) = zip.xml(path) else { continue };
        let Some(xml) = utf8(&buf) else { continue };
        if number > 0 {
            out.push('\n');
        }
        out.str(&format!("=== Slide {} ===\n", number + 1));
        let (mut in_text, mut skip, mut cells) = (false, 0usize, 0usize);
        for tok in Xml::new(xml) {
            if out.full() {
                break;
            }
            match tok {
                Tok::Open(name, _) => {
                    let name = local(name);
                    if skipped(name) {
                        skip += 1;
                    } else if skip == 0 {
                        match name {
                            "t" => in_text = true,
                            "br" => out.push('\n'),
                            "tc" => cells += 1,
                            _ => {}
                        }
                    }
                }
                Tok::Close(name) => {
                    let name = local(name);
                    if skipped(name) {
                        skip = skip.saturating_sub(1);
                    } else if skip == 0 {
                        match name {
                            "t" => in_text = false,
                            "p" => out.push(if cells > 0 { ' ' } else { '\n' }),
                            "tc" => {
                                cells = cells.saturating_sub(1);
                                out.push('\t');
                            }
                            "tr" => {
                                out.trim_tabs(0);
                                out.push('\n');
                            }
                            _ => {}
                        }
                    }
                }
                Tok::Text(text) if in_text && skip == 0 => out.xml(text),
                Tok::Cdata(text) if in_text && skip == 0 => out.str(text),
                _ => {}
            }
        }
    }
    (!zip.exhausted.get()).then(|| out.finish())
}

// --------------------------------------------------------------------- odf

#[derive(Clone, Copy, PartialEq)]
enum Odf {
    Text,
    Sheet,
    Slides,
}

fn odf(zip: &Zip, flavor: Odf) -> Option<Zeroizing<String>> {
    let buf = zip.xml("content.xml")?;
    let mut out = Out::new();
    let (mut paragraphs, mut cells, mut skip, mut slide) = (0usize, 0usize, 0usize, 0usize);
    let mut row_start = 0;
    for tok in Xml::new(utf8(&buf)?) {
        if out.full() {
            break;
        }
        match tok {
            Tok::Open(name, attrs) => {
                let name = local(name);
                if skipped(name) {
                    skip += 1;
                } else if skip == 0 {
                    match name {
                        "p" | "h" => paragraphs += 1,
                        "tab" if paragraphs > 0 => out.push('\t'),
                        "line-break" if paragraphs > 0 => out.push('\n'),
                        "s" if paragraphs > 0 => {
                            let count = attr(attrs, "c").and_then(|c| c.parse().ok()).unwrap_or(1);
                            for _ in 0..usize::min(count, 1000) {
                                out.push(' ');
                            }
                        }
                        "table" if flavor == Odf::Sheet => {
                            out.str("=== ");
                            out.xml(attr(attrs, "name").unwrap_or("Sheet"));
                            out.str(" ===\n");
                        }
                        "table-row" => row_start = out.text.len(),
                        "table-cell" | "covered-table-cell" => cells += 1,
                        "page" if flavor == Odf::Slides && slide < MAX_SLIDES => {
                            slide += 1;
                            if slide > 1 {
                                out.push('\n');
                            }
                            out.str(&format!("=== Slide {slide} ===\n"));
                        }
                        _ => {}
                    }
                }
            }
            Tok::Close(name) => {
                let name = local(name);
                if skipped(name) {
                    skip = skip.saturating_sub(1);
                } else if skip == 0 {
                    match name {
                        "p" | "h" => {
                            paragraphs = paragraphs.saturating_sub(1);
                            out.push(if cells > 0 || paragraphs > 0 {
                                ' '
                            } else {
                                '\n'
                            });
                        }
                        "table-cell" | "covered-table-cell" => {
                            cells = cells.saturating_sub(1);
                            out.push('\t');
                        }
                        // Spreadsheets repeat empty rows and cells by the million.
                        "table-row" => {
                            out.trim_tabs(row_start);
                            while out.text.len() > row_start && out.text.ends_with(' ') {
                                out.text.pop();
                            }
                            if out.text.len() > row_start {
                                out.push('\n');
                            }
                        }
                        _ => {}
                    }
                }
            }
            Tok::Text(text) if paragraphs > 0 && skip == 0 => out.xml(text),
            Tok::Cdata(text) if paragraphs > 0 && skip == 0 => out.str(text),
            _ => {}
        }
    }
    Some(out.finish())
}

// --------------------------------------------------------------------- rtf

/// Destinations that carry no body text.
fn rtf_hidden(word: &str) -> bool {
    matches!(
        word,
        "fonttbl"
            | "colortbl"
            | "stylesheet"
            | "info"
            | "pict"
            | "object"
            | "header"
            | "headerl"
            | "headerr"
            | "headerf"
            | "footer"
            | "footerl"
            | "footerr"
            | "footerf"
            | "themedata"
            | "colorschememapping"
            | "latentstyles"
            | "datastore"
            | "listtable"
            | "listoverridetable"
            | "rsidtbl"
            | "generator"
            | "xmlnstbl"
            | "fldinst"
            | "bkmkstart"
            | "bkmkend"
    )
}

fn cp1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9f => HIGH[usize::from(byte - 0x80)],
        b => char::from(b),
    }
}

fn rtf(data: &[u8]) -> Option<Zeroizing<String>> {
    if !data.starts_with(b"{\\rtf") {
        return None;
    }
    let mut out = Out::new();
    // One entry per open group: whether its text is hidden.
    let mut groups: Vec<bool> = Vec::new();
    let mut hidden = false;
    let (mut unicode_skip, mut pending_skip) = (1usize, 0usize);
    let mut i = 0;
    while i < data.len() && !out.full() {
        let byte = data[i];
        i += 1;
        match byte {
            b'{' => {
                if groups.len() >= 1024 {
                    return None;
                }
                groups.push(hidden);
                if data.get(i) == Some(&b'\\') && data.get(i + 1) == Some(&b'*') {
                    hidden = true;
                }
            }
            b'}' => hidden = groups.pop()?,
            b'\r' | b'\n' => {}
            b'\\' => {
                let Some(&next) = data.get(i) else { break };
                i += 1;
                match next {
                    b'\\' | b'{' | b'}' => {
                        if pending_skip > 0 {
                            pending_skip -= 1;
                        } else if !hidden {
                            out.push(char::from(next));
                        }
                    }
                    b'\'' => {
                        let hex = data.get(i..i + 2)?;
                        i += 2;
                        let value = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                        if pending_skip > 0 {
                            pending_skip -= 1;
                        } else if !hidden {
                            out.push(cp1252(value));
                        }
                    }
                    b'~' => out.push(' '),
                    b'*' | b'-' | b'_' | b'|' | b':' => {}
                    b'\n' | b'\r' => {
                        if !hidden {
                            out.push('\n');
                        }
                    }
                    b if b.is_ascii_alphabetic() => {
                        let start = i - 1;
                        while data.get(i).is_some_and(u8::is_ascii_alphabetic) {
                            i += 1;
                        }
                        let word = std::str::from_utf8(&data[start..i]).ok()?;
                        let negative = data.get(i) == Some(&b'-');
                        if negative {
                            i += 1;
                        }
                        let digits = i;
                        while data.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                        let number: Option<i64> = std::str::from_utf8(&data[digits..i])
                            .ok()
                            .and_then(|d| d.parse().ok())
                            .map(|n: i64| if negative { -n } else { n });
                        if data.get(i) == Some(&b' ') {
                            i += 1;
                        }
                        if rtf_hidden(word) {
                            hidden = true;
                        } else if !hidden {
                            match word {
                                "par" | "line" | "sect" | "page" => out.push('\n'),
                                "row" => out.push('\n'),
                                "tab" | "cell" => out.push('\t'),
                                "emdash" => out.push('—'),
                                "endash" => out.push('–'),
                                "bullet" => out.push('•'),
                                "lquote" => out.push('‘'),
                                "rquote" => out.push('’'),
                                "ldblquote" => out.push('“'),
                                "rdblquote" => out.push('”'),
                                "uc" => {
                                    unicode_skip =
                                        usize::try_from(number.unwrap_or(1)).unwrap_or(1).min(8);
                                }
                                "u" => {
                                    let value = number.unwrap_or(0);
                                    let code = if value < 0 { value + 65_536 } else { value };
                                    out.push(
                                        u32::try_from(code)
                                            .ok()
                                            .and_then(char::from_u32)
                                            .unwrap_or('\u{fffd}'),
                                    );
                                    pending_skip = unicode_skip;
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {
                if pending_skip > 0 {
                    pending_skip -= 1;
                } else if !hidden {
                    out.push(cp1252(byte));
                }
            }
        }
    }
    Some(out.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut central = Vec::new();
        for (name, body) in files {
            let offset = data.len() as u32;
            data.extend_from_slice(b"PK\x03\x04");
            data.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            data.extend_from_slice(&(body.len() as u32).to_le_bytes());
            data.extend_from_slice(&(body.len() as u32).to_le_bytes());
            data.extend_from_slice(&(name.len() as u16).to_le_bytes());
            data.extend_from_slice(&[0, 0]);
            data.extend_from_slice(name.as_bytes());
            data.extend_from_slice(body);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let start = data.len() as u32;
        data.extend_from_slice(&central);
        data.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        data.extend_from_slice(&(files.len() as u16).to_le_bytes());
        data.extend_from_slice(&(files.len() as u16).to_le_bytes());
        data.extend_from_slice(&(central.len() as u32).to_le_bytes());
        data.extend_from_slice(&start.to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        data
    }

    #[test]
    fn xml_entities_are_limited_to_the_predefined_and_numeric_ones() {
        let mut out = Out::new();
        out.xml("a &amp; b &lt;c&gt; &#65;&#x42; &bomb; & done");
        assert_eq!(&*out.finish(), "a & b <c> AB &bomb; & done");
    }

    #[test]
    fn doctype_entities_are_never_expanded() {
        let xml = "<!DOCTYPE x [<!ENTITY a \"AAAA\">]><r><t>&a;</t></r>";
        let texts: Vec<_> = Xml::new(xml)
            .filter_map(|t| match t {
                Tok::Text(s) => Some(s),
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["&a;"]);
    }

    #[test]
    fn controls_and_bidi_overrides_are_removed() {
        let mut out = Out::new();
        out.str("a\u{0}b\u{202e}c\u{7}\td\n");
        assert_eq!(&*out.finish(), "abc\td\n");
    }

    #[test]
    fn output_is_capped_and_marked() {
        let mut out = Out::new();
        while !out.full() {
            out.str("0123456789");
        }
        let text = out.finish();
        assert!(text.len() < MAX_OUTPUT + 128);
        assert!(text.ends_with("[Preview truncated at 4 MiB]\n"));
    }

    #[test]
    fn columns_follow_spreadsheet_letters() {
        assert_eq!(column("A1"), Some(0));
        assert_eq!(column("Z9"), Some(25));
        assert_eq!(column("AA1"), Some(26));
        assert_eq!(column("XFD1"), Some(16_383));
        assert_eq!(column("XFE1"), None);
        assert_eq!(column("1"), None);
    }

    #[test]
    fn stored_docx_text_and_tables() {
        let xml = br#"<w:document xmlns:w="x"><w:body>
            <w:p><w:pPr><w:tabs><w:tab w:val="left"/></w:tabs></w:pPr><w:r><w:t>Hello</w:t><w:tab/><w:t>world</w:t></w:r></w:p>
            <w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Second &amp; last</w:t></w:r></w:p>
            <w:tbl><w:tr><w:tc><w:p><w:r><w:t>A1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
            <w:p><w:r><w:delText>deleted</w:delText></w:r></w:p>
            </w:body></w:document>"#;
        let zip = stored_zip(&[("word/document.xml", xml)]);
        let text = render("memo.DOCX", &zip).unwrap();
        assert_eq!(&*text, "Hello\tworld\nSecond & last\nA1 \tB1 \n\n");
    }

    #[test]
    fn rejects_garbage_encryption_and_unsupported_names() {
        assert!(render("a.docx", b"not a zip").is_none());
        assert!(render("a.docx", &stored_zip(&[("other.xml", b"<x/>")])).is_none());
        assert!(render("a.bin", b"PK").is_none());
        let mut zip = stored_zip(&[("word/document.xml", b"<w:document/>")]);
        // Set the traditional-encryption flag in the central directory.
        let central = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[central + 8] = 1;
        assert!(render("a.docx", &zip).is_none());
    }

    #[test]
    fn declared_size_must_match_the_data() {
        let mut zip = stored_zip(&[("word/document.xml", b"<w:document/>")]);
        let central = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[central + 24..central + 28].copy_from_slice(&(MAX_ENTRY as u32 + 1).to_le_bytes());
        assert!(render("a.docx", &zip).is_none());
    }

    #[test]
    fn exhausting_the_inflate_budget_invalidates_the_preview() {
        let zip = stored_zip(&[("word/document.xml", b"<w:document/>")]);
        let reader = Zip::new(&zip).unwrap();
        reader.inflated.set(MAX_INFLATED - 1);
        assert!(reader.read("word/document.xml").is_none());
        assert!(reader.exhausted.get());
    }

    #[test]
    fn fixed_huffman_block_inflates() {
        // "hello" in a final fixed-Huffman block.
        let packed = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        assert_eq!(&**inflate(&packed, 5).as_ref().unwrap(), b"hello");
        assert!(inflate(&packed, 4).is_none());
        assert!(inflate(&packed, 6).is_none());
        assert!(inflate(&packed[..4], 5).is_none());
    }

    #[test]
    fn rtf_text_escapes_and_hidden_groups() {
        let rtf_text = br"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Word;}\uc1 Ol\'e1 \u8364?\tab x\par {\b bold}\line end}";
        let text = render("a.rtf", rtf_text).unwrap();
        assert_eq!(&*text, "Ol\u{e1} \u{20ac}\tx\nbold\nend");
        assert!(render("a.rtf", b"plain").is_none());
    }

    #[test]
    fn odf_paragraphs_cells_and_repeated_rows() {
        let xml = br#"<office:document-content xmlns:office="o" xmlns:text="t" xmlns:table="b">
            <table:table table:name="Data">
              <table:table-row><table:table-cell><text:p>a</text:p></table:table-cell><table:table-cell><text:p>b</text:p></table:table-cell></table:table-row>
              <table:table-row table:number-rows-repeated="1048576"><table:table-cell table:number-columns-repeated="1024"/></table:table-row>
            </table:table></office:document-content>"#;
        let zip = stored_zip(&[("content.xml", xml)]);
        assert_eq!(&*render("a.ods", &zip).unwrap(), "=== Data ===\na \tb\n");
    }
}
