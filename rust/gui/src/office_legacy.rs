// SPDX-License-Identifier: AGPL-3.0-or-later
//! Text from the binary Office 97-2003 formats (DOC, XLS, PPT), read from the
//! OLE2 compound file that holds them. Child of `office`, so it shares its
//! output writer and limits. Encrypted files, and files that do not follow the
//! layout described by MS-CFB, MS-DOC, MS-XLS and MS-PPT, are refused.

use super::*;

const ENDOFCHAIN: u32 = 0xffff_fffe;
const FREESECT: u32 = 0xffff_ffff;
const MAX_STREAM: u64 = 48 * 1024 * 1024;
const MAX_DIR_ENTRIES: usize = 100_000;
const MAX_RECORDS: usize = 4_000_000;
const MAX_DEPTH: usize = 24;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    le16(data, at).map(|v| v as u16)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    le32(data, at).map(|v| v as u32)
}

// --------------------------------------------------------------- container

struct Entry {
    name: String,
    kind: u8,
    start: u32,
    size: u64,
}

/// An OLE2 compound file, read in memory.
pub(super) struct Cfb<'a> {
    data: &'a [u8],
    shift: u32,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    entries: Vec<Entry>,
    ministream: Zeroizing<Vec<u8>>,
    cutoff: u64,
}

fn follow(table: &[u32], start: u32) -> Option<Vec<u32>> {
    let mut chain = Vec::new();
    let mut id = start;
    while id != ENDOFCHAIN {
        if id == FREESECT || (id as usize) >= table.len() || chain.len() > table.len() {
            return None;
        }
        chain.push(id);
        id = table[id as usize];
    }
    Some(chain)
}

impl<'a> Cfb<'a> {
    pub(super) fn is_cfb(data: &[u8]) -> bool {
        data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
    }

    pub(super) fn new(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 || !Self::is_cfb(data) || u16_at(data, 28)? != 0xfffe {
            return None;
        }
        let shift = u32::from(u16_at(data, 30)?);
        if !(shift == 9 || shift == 12) || u16_at(data, 32)? != 6 {
            return None;
        }
        let sector = 1usize << shift;
        let sectors = (data.len() / sector).saturating_sub(1);
        let sector_at = |id: u32| -> Option<&'a [u8]> {
            let start = (id as usize).checked_add(1)?.checked_mul(sector)?;
            data.get(start..start.checked_add(sector)?)
        };
        let (fat_count, first_dir) = (u32_at(data, 44)? as usize, u32_at(data, 48)?);
        let (first_mini, mini_count) = (u32_at(data, 60)?, u32_at(data, 64)? as usize);
        let (mut difat, difat_count) = (u32_at(data, 68)?, u32_at(data, 72)? as usize);
        if fat_count == 0 || fat_count > sectors || mini_count > sectors || difat_count > sectors {
            return None;
        }
        // Sector numbers of the FAT: 109 in the header, the rest in DIFAT sectors.
        let mut fat_sectors: Vec<u32> = (0..109)
            .filter_map(|i| u32_at(data, 76 + 4 * i))
            .filter(|&id| id != FREESECT)
            .collect();
        for _ in 0..difat_count {
            let block = sector_at(difat)?;
            let entries = sector / 4 - 1;
            fat_sectors.extend(
                (0..entries)
                    .filter_map(|i| u32_at(block, 4 * i))
                    .filter(|&id| id != FREESECT),
            );
            difat = u32_at(block, 4 * entries)?;
        }
        fat_sectors.truncate(fat_count);
        let mut fat = Vec::with_capacity(fat_sectors.len() * sector / 4);
        for id in &fat_sectors {
            let block = sector_at(*id)?;
            fat.extend((0..sector / 4).filter_map(|i| u32_at(block, 4 * i)));
        }
        let read = |table: &[u32], start: u32| -> Option<Vec<u8>> {
            let mut bytes = Vec::new();
            for id in follow(table, start)? {
                bytes.extend_from_slice(sector_at(id)?);
            }
            Some(bytes)
        };
        let directory = read(&fat, first_dir)?;
        let mut entries = Vec::new();
        for raw in directory.chunks_exact(128).take(MAX_DIR_ENTRIES) {
            let length = usize::from(u16_at(raw, 64)?).min(64);
            let units: Vec<u16> = (0..length / 2)
                .filter_map(|i| u16_at(raw, 2 * i))
                .take_while(|&u| u != 0)
                .collect();
            let size = u64::from(u32_at(raw, 120)?)
                | if shift == 12 {
                    u64::from(u32_at(raw, 124)?) << 32
                } else {
                    0
                };
            entries.push(Entry {
                name: String::from_utf16_lossy(&units),
                kind: raw[66],
                start: u32_at(raw, 116)?,
                size,
            });
        }
        let root = entries.first().filter(|e| e.kind == 5)?;
        if root.size > MAX_STREAM * 2 {
            return None;
        }
        let mut ministream = Zeroizing::new(read(&fat, root.start).unwrap_or_default());
        ministream.truncate(root.size as usize);
        let minifat: Vec<u32> = read(&fat, first_mini)
            .unwrap_or_default()
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Some(Self {
            data,
            shift,
            fat,
            minifat,
            entries,
            ministream,
            cutoff: u64::from(u32_at(data, 56)?),
        })
    }

    pub(super) fn has(&self, name: &str) -> bool {
        self.entries.iter().any(|e| e.kind == 2 && e.name == name)
    }

    pub(super) fn stream(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.kind == 2 && e.name == name)?;
        if entry.size > MAX_STREAM {
            return None;
        }
        let size = entry.size as usize;
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        if entry.size < self.cutoff {
            for id in follow(&self.minifat, entry.start)? {
                let from = (id as usize).checked_mul(64)?;
                out.extend_from_slice(self.ministream.get(from..from.checked_add(64)?)?);
            }
        } else {
            let sector = 1usize << self.shift;
            for id in follow(&self.fat, entry.start)? {
                let from = (id as usize).checked_add(1)?.checked_mul(sector)?;
                out.extend_from_slice(self.data.get(from..from.checked_add(sector)?)?);
            }
        }
        if out.len() < size {
            return None;
        }
        out.truncate(size);
        Some(out)
    }
}

// -------------------------------------------------------------------- doc

/// MS-DOC: the text is described by the piece table in the Clx of the table
/// stream; each piece is Windows-1252 bytes or UTF-16 units.
pub(super) fn doc(cfb: &Cfb) -> Option<Zeroizing<String>> {
    let word = cfb.stream("WordDocument")?;
    if u16_at(&word, 0)? != 0xa5ec {
        return None;
    }
    let flags = u16_at(&word, 0x0a)?;
    if flags & 0x0100 != 0 {
        return None; // encrypted
    }
    let table = cfb.stream(if flags & 0x0200 != 0 {
        "1Table"
    } else {
        "0Table"
    })?;
    let mut at = 34 + usize::from(u16_at(&word, 32)?) * 2;
    let longs = usize::from(u16_at(&word, at)?);
    let lw = at + 2;
    if longs < 4 {
        return None;
    }
    let text_chars = u32_at(&word, lw + 12)? as usize;
    at = lw + longs * 4;
    let pairs = usize::from(u16_at(&word, at)?);
    let blob = at + 2;
    if pairs < 34 {
        return None;
    }
    let (clx_at, clx_len) = (
        u32_at(&word, blob + 264)? as usize,
        u32_at(&word, blob + 268)? as usize,
    );
    let clx = table.get(clx_at..clx_at.checked_add(clx_len)?)?;
    let mut i = 0;
    while *clx.get(i)? == 1 {
        i += 3 + usize::from(u16_at(clx, i + 1)?);
    }
    if *clx.get(i)? != 2 {
        return None;
    }
    let plc = clx.get(i + 5..i + 5 + u32_at(clx, i + 1)? as usize)?;
    let pieces = plc.len().checked_sub(4)? / 12;
    if pieces == 0 || pieces > 1_000_000 {
        return None;
    }
    let mut out = Out::new();
    let mut fields: Vec<bool> = Vec::new(); // true while in a field's instruction
    let mut cell = false;
    for piece in 0..pieces {
        if out.full() {
            break;
        }
        let from = u32_at(plc, 4 * piece)? as usize;
        let to = (u32_at(plc, 4 * piece + 4)? as usize).min(text_chars);
        if from >= to {
            break;
        }
        let descriptor = (pieces + 1) * 4 + piece * 8;
        let raw = u32_at(plc, descriptor + 2)?;
        let compressed = raw & 0x4000_0000 != 0;
        let position = (raw & 0x3fff_ffff) as usize;
        let count = to - from;
        let chars: Vec<char> = if compressed {
            let bytes = word.get(position / 2..(position / 2).checked_add(count)?)?;
            bytes.iter().map(|&b| cp1252(b)).collect()
        } else {
            let bytes = word.get(position..position.checked_add(count * 2)?)?;
            let units = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]));
            char::decode_utf16(units)
                .map(|r| r.unwrap_or('\u{fffd}'))
                .collect()
        };
        for c in chars {
            match c {
                '\u{13}' if fields.len() < 64 => fields.push(true),
                '\u{14}' => {
                    if let Some(top) = fields.last_mut() {
                        *top = false;
                    }
                }
                '\u{15}' => {
                    fields.pop();
                }
                _ if fields.contains(&true) => {}
                '\r' => out.push('\n'),
                '\u{7}' => {
                    // The end-of-row mark follows the last cell mark.
                    if cell && out.text.ends_with('\t') {
                        out.text.pop();
                        out.push('\n');
                        cell = false;
                    } else {
                        out.push('\t');
                        cell = true;
                    }
                    continue;
                }
                '\u{b}' | '\u{c}' => out.push('\n'),
                '\u{1e}' => out.push('-'),
                '\u{1}' | '\u{8}' | '\u{1f}' => {}
                other => out.push(other),
            }
            cell = false;
        }
    }
    Some(out.finish())
}

// -------------------------------------------------------------------- xls

struct Record<'a> {
    id: u16,
    at: usize,
    data: &'a [u8],
}

fn records(book: &[u8]) -> Option<Vec<Record<'_>>> {
    let mut list = Vec::new();
    let mut at = 0;
    while at + 4 <= book.len() {
        let id = u16_at(book, at)?;
        let len = usize::from(u16_at(book, at + 2)?);
        let data = book.get(at + 4..at + 4 + len)?;
        if list.len() >= MAX_RECORDS {
            return None;
        }
        list.push(Record { id, at, data });
        at += 4 + len;
    }
    Some(list)
}

/// Bytes of one string spread over a record and its CONTINUE records.
struct Segments<'a> {
    parts: Vec<&'a [u8]>,
    part: usize,
    pos: usize,
}

impl Segments<'_> {
    fn available(&self) -> usize {
        self.parts.get(self.part).map_or(0, |p| p.len() - self.pos)
    }

    fn advance(&mut self) -> Option<()> {
        self.part += 1;
        self.pos = 0;
        (self.part < self.parts.len()).then_some(())
    }

    fn byte(&mut self) -> Option<u8> {
        while self.available() == 0 {
            self.advance()?;
        }
        let value = self.parts[self.part][self.pos];
        self.pos += 1;
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from(self.byte()?) | u16::from(self.byte()?) << 8)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from(self.u16()?) | u32::from(self.u16()?) << 16)
    }

    fn skip(&mut self, mut count: usize) -> Option<()> {
        while count > 0 {
            if self.available() == 0 {
                self.advance()?;
                continue;
            }
            let step = count.min(self.available());
            self.pos += step;
            count -= step;
        }
        Some(())
    }

    /// `count` characters; a record boundary inside the text restarts with a
    /// flag byte that gives the width of the rest.
    fn chars(&mut self, count: usize, mut wide: bool, into: &mut String) -> Option<()> {
        let mut left = count;
        while left > 0 {
            if self.available() == 0 {
                self.advance()?;
                wide = self.byte()? & 1 == 1;
                continue;
            }
            let width = if wide { 2 } else { 1 };
            let take = left.min(self.available() / width);
            if take == 0 {
                return None;
            }
            let bytes = &self.parts[self.part][self.pos..self.pos + take * width];
            if wide {
                let units = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]));
                into.extend(char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')));
            } else {
                into.extend(bytes.iter().map(|&b| cp1252(b)));
            }
            self.pos += take * width;
            left -= take;
        }
        Some(())
    }
}

/// A BIFF8 string with a 1- or 2-byte length, starting at `at`.
fn biff_string(data: &[u8], at: usize, long: bool, into: &mut String) -> Option<()> {
    let (count, mut at) = if long {
        (usize::from(u16_at(data, at)?), at + 2)
    } else {
        (usize::from(*data.get(at)?), at + 1)
    };
    let flags = *data.get(at)?;
    at += 1;
    if flags & 0x08 != 0 {
        at += 2;
    }
    if flags & 0x04 != 0 {
        at += 4;
    }
    let width = if flags & 1 != 0 { 2 } else { 1 };
    let bytes = data.get(at..at.checked_add(count * width)?)?;
    if width == 2 {
        let units = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        into.extend(char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')));
    } else {
        into.extend(bytes.iter().map(|&b| cp1252(b)));
    }
    Some(())
}

fn number(value: f64) -> String {
    if !value.is_finite() {
        "#NUM!".to_owned()
    } else if value == value.trunc() && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

fn rk(raw: u32) -> f64 {
    let value = if raw & 2 != 0 {
        f64::from((raw as i32) >> 2)
    } else {
        f64::from_bits(u64::from(raw & 0xffff_fffc) << 32)
    };
    if raw & 1 != 0 {
        value / 100.0
    } else {
        value
    }
}

fn error_text(code: u8) -> &'static str {
    match code {
        0x00 => "#NULL!",
        0x07 => "#DIV/0!",
        0x0f => "#VALUE!",
        0x17 => "#REF!",
        0x1d => "#NAME?",
        0x24 => "#NUM!",
        0x2a => "#N/A",
        _ => "#ERROR!",
    }
}

/// MS-XLS (BIFF8): shared strings plus the cell records of each worksheet.
pub(super) fn xls(cfb: &Cfb) -> Option<Zeroizing<String>> {
    let book = cfb.stream("Workbook")?;
    let list = records(&book)?;
    let first = list.first()?;
    if first.id != 0x0809 || u16_at(first.data, 0)? != 0x0600 {
        return None;
    }
    let mut shared = Shared {
        text: Zeroizing::new(String::with_capacity(
            book.len().saturating_mul(3).min(1 << 28),
        )),
        spans: Vec::new(),
    };
    let mut sheets: Vec<(usize, String)> = Vec::new();
    let mut index = 0;
    let mut depth = 0usize;
    while index < list.len() {
        let record = &list[index];
        match record.id {
            0x0809 => depth += 1,
            0x000a => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            0x002f => return None, // FILEPASS: encrypted
            0x0085 if depth == 1 => {
                let mut name = String::new();
                biff_string(record.data, 6, false, &mut name)?;
                // Only worksheets (type 0); charts and macro sheets hold no cells.
                if *record.data.get(5)? == 0 && sheets.len() < MAX_SHEETS {
                    sheets.push((u32_at(record.data, 0)? as usize, name));
                }
            }
            0x00fc if depth == 1 => {
                let mut parts = vec![record.data];
                while list.get(index + 1).is_some_and(|r| r.id == 0x003c) {
                    index += 1;
                    parts.push(list[index].data);
                }
                let mut reader = Segments {
                    parts,
                    part: 0,
                    pos: 0,
                };
                reader.skip(4)?;
                let unique = reader.u32()? as usize;
                for _ in 0..unique.min(MAX_ENTRIES * 64) {
                    let count = usize::from(reader.u16()?);
                    let flags = reader.byte()?;
                    let runs = if flags & 0x08 != 0 {
                        usize::from(reader.u16()?)
                    } else {
                        0
                    };
                    let extra = if flags & 0x04 != 0 {
                        reader.u32()? as usize
                    } else {
                        0
                    };
                    let start = shared.text.len();
                    reader.chars(count, flags & 1 != 0, &mut shared.text)?;
                    reader.skip(runs * 4 + extra)?;
                    shared.spans.push((start, shared.text.len()));
                }
            }
            _ => {}
        }
        index += 1;
    }
    let mut out = Out::new();
    for (number_of, (offset, name)) in sheets.iter().enumerate() {
        if out.full() {
            break;
        }
        let Some(begin) = list.iter().position(|r| r.at == *offset && r.id == 0x0809) else {
            continue;
        };
        if number_of > 0 {
            out.push('\n');
        }
        out.str("=== ");
        out.str(if name.is_empty() { "Sheet" } else { name });
        out.str(" ===\n");
        sheet_cells(&list[begin..], &shared, &mut out);
    }
    Some(out.finish())
}

fn sheet_cells(list: &[Record], shared: &Shared, out: &mut Out) {
    let (mut row, mut at) = (0usize, 0usize);
    let mut row_start = out.text.len();
    let mut depth = 0usize;
    let mut pending_formula: Option<(usize, usize)> = None;
    let mut place = |out: &mut Out, r: usize, c: usize, row: &mut usize, at: &mut usize| {
        if r != *row {
            out.trim_tabs(row_start);
            if out.text.len() > row_start {
                out.push('\n');
            }
            *row = r;
            *at = 0;
            row_start = out.text.len();
        }
        while *at < c.min(256) {
            out.push('\t');
            *at += 1;
        }
    };
    for record in list {
        if out.full() {
            return;
        }
        let d = record.data;
        match record.id {
            0x0809 => depth += 1,
            0x000a => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ if depth != 1 => {}
            0x00fd | 0x0203 | 0x027e | 0x0204 | 0x0205 | 0x0006 => {
                let (Some(r), Some(c)) = (u16_at(d, 0), u16_at(d, 2)) else {
                    continue;
                };
                let (r, c) = (usize::from(r), usize::from(c));
                match record.id {
                    0x00fd => {
                        if let Some(i) = u32_at(d, 6) {
                            place(out, r, c, &mut row, &mut at);
                            out.str(shared.get(i as usize));
                        }
                    }
                    0x0203 => {
                        if let Some(bytes) = d.get(6..14) {
                            let v = f64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]));
                            place(out, r, c, &mut row, &mut at);
                            out.str(&number(v));
                        }
                    }
                    0x027e => {
                        if let Some(raw) = u32_at(d, 6) {
                            place(out, r, c, &mut row, &mut at);
                            out.str(&number(rk(raw)));
                        }
                    }
                    0x0204 => {
                        let mut text = String::new();
                        if biff_string(d, 6, true, &mut text).is_some() {
                            place(out, r, c, &mut row, &mut at);
                            out.str(&text);
                        }
                    }
                    0x0205 => {
                        if let (Some(&value), Some(&is_error)) = (d.get(6), d.get(7)) {
                            place(out, r, c, &mut row, &mut at);
                            if is_error != 0 {
                                out.str(error_text(value));
                            } else {
                                out.str(if value == 0 { "FALSE" } else { "TRUE" });
                            }
                        }
                    }
                    _ => {
                        // FORMULA: a cached number, boolean, error, or a string
                        // that follows in a STRING record.
                        let Some(result) = d.get(6..14) else { continue };
                        if result[6] == 0xff && result[7] == 0xff {
                            match result[0] {
                                0 => pending_formula = Some((r, c)),
                                1 => {
                                    place(out, r, c, &mut row, &mut at);
                                    out.str(if result[2] == 0 { "FALSE" } else { "TRUE" });
                                }
                                2 => {
                                    place(out, r, c, &mut row, &mut at);
                                    out.str(error_text(result[2]));
                                }
                                _ => {}
                            }
                        } else {
                            let v = f64::from_le_bytes(result.try_into().unwrap_or([0; 8]));
                            place(out, r, c, &mut row, &mut at);
                            out.str(&number(v));
                        }
                    }
                }
            }
            0x0207 => {
                if let Some((r, c)) = pending_formula.take() {
                    let mut text = String::new();
                    if biff_string(d, 0, true, &mut text).is_some() {
                        place(out, r, c, &mut row, &mut at);
                        out.str(&text);
                    }
                }
            }
            0x00bd => {
                // MULRK: row, first column, (xf, rk) pairs, last column.
                let (Some(r), Some(first)) = (u16_at(d, 0), u16_at(d, 2)) else {
                    continue;
                };
                let cells = d.len().saturating_sub(6) / 6;
                for k in 0..cells {
                    if let Some(raw) = u32_at(d, 4 + k * 6 + 2) {
                        place(
                            out,
                            usize::from(r),
                            usize::from(first) + k,
                            &mut row,
                            &mut at,
                        );
                        out.str(&number(rk(raw)));
                    }
                }
            }
            _ => {}
        }
    }
    out.trim_tabs(row_start);
    if out.text.len() > row_start {
        out.push('\n');
    }
}

// -------------------------------------------------------------------- ppt

#[derive(Clone, Copy)]
struct Span {
    from: usize,
    to: usize,
    wide: bool,
}

#[derive(Default)]
struct Deck {
    /// Text of each slide placeholder, from SlideListWithText.
    lists: Vec<Vec<Span>>,
    /// Text boxes drawn on each slide container.
    slides: Vec<Vec<Span>>,
    nodes: usize,
}

fn walk(
    buf: &[u8],
    from: usize,
    to: usize,
    depth: usize,
    deck: &mut Deck,
    mode: Mode,
) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut at = from;
    while at + 8 <= to {
        deck.nodes += 1;
        if deck.nodes > MAX_RECORDS {
            return None;
        }
        let ver_inst = u16_at(buf, at)?;
        let (version, instance) = (ver_inst & 0xf, ver_inst >> 4);
        let kind = u16_at(buf, at + 2)?;
        let len = u32_at(buf, at + 4)? as usize;
        let body = at + 8;
        let end = body.checked_add(len)?;
        if end > to {
            return None;
        }
        if version == 0xf {
            match kind {
                // Slide containers: their text boxes belong to the slide.
                0x03ee => {
                    deck.slides.push(Vec::new());
                    walk(buf, body, end, depth + 1, deck, Mode::Slide)?;
                }
                // Masters, notes and handouts hold boilerplate, not slide text.
                0x03f0 | 0x03f8 | 0x0fc9 => {}
                0x0ff0 if instance == 0 => walk(buf, body, end, depth + 1, deck, Mode::List)?,
                0x0ff0 => {}
                _ => walk(buf, body, end, depth + 1, deck, mode)?,
            }
        } else {
            match (kind, mode) {
                (0x03f3, Mode::List) => deck.lists.push(Vec::new()),
                (0x0fa0 | 0x0fa8, Mode::List) => {
                    if let Some(list) = deck.lists.last_mut() {
                        list.push(Span {
                            from: body,
                            to: end,
                            wide: kind == 0x0fa0,
                        });
                    }
                }
                (0x0fa0 | 0x0fa8, Mode::Slide) => {
                    if let Some(slide) = deck.slides.last_mut() {
                        slide.push(Span {
                            from: body,
                            to: end,
                            wide: kind == 0x0fa0,
                        });
                    }
                }
                _ => {}
            }
        }
        at = end;
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    None,
    List,
    Slide,
}

fn span_text(buf: &[u8], span: Span, out: &mut Out) {
    let bytes = &buf[span.from..span.to];
    let mut chars: Vec<char> = if span.wide {
        let units = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{fffd}'))
            .collect()
    } else {
        bytes.iter().map(|&b| cp1252(b)).collect()
    };
    for c in chars.drain(..) {
        out.push(match c {
            '\r' | '\u{b}' => '\n',
            other => other,
        });
    }
    out.push('\n');
}

/// Newest stream offset of every persist object, following the chain of user
/// edits from the current one. Files saved incrementally keep older copies of
/// slides in the stream; only the objects this map names are current.
fn persist_map(
    stream: &[u8],
    current: usize,
) -> Option<(std::collections::HashMap<u32, usize>, u32)> {
    let mut map = std::collections::HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut document = None;
    let mut edit = current;
    while seen.insert(edit) && seen.len() <= 4096 {
        if u16_at(stream, edit + 2)? != 0x0ff5 {
            return None;
        }
        let body = edit + 8;
        let previous = u32_at(stream, body + 8)? as usize;
        let directory = u32_at(stream, body + 12)? as usize;
        document.get_or_insert(u32_at(stream, body + 16)?);
        if u16_at(stream, directory + 2)? != 0x1772 {
            return None;
        }
        let end = (directory + 8).checked_add(u32_at(stream, directory + 4)? as usize)?;
        if end > stream.len() {
            return None;
        }
        let mut at = directory + 8;
        while at + 4 <= end {
            let head = u32_at(stream, at)?;
            let (first, count) = (head & 0x000f_ffff, (head >> 20) as usize);
            at += 4;
            for k in 0..count {
                let offset = u32_at(stream, at + 4 * k)? as usize;
                // Entries of newer edits win over those of older ones.
                map.entry(first + k as u32).or_insert(offset);
            }
            at += 4 * count;
            if map.len() > MAX_RECORDS {
                return None;
            }
        }
        if previous == 0 {
            break;
        }
        edit = previous;
    }
    Some((map, document?))
}

/// Body range of the container of `kind` that starts at `offset`.
fn container_at(stream: &[u8], offset: usize, kind: u16) -> Option<(usize, usize)> {
    if u16_at(stream, offset)? & 0xf != 0xf || u16_at(stream, offset + 2)? != kind {
        return None;
    }
    let body = offset + 8;
    let end = body.checked_add(u32_at(stream, offset + 4)? as usize)?;
    (end <= stream.len()).then_some((body, end))
}

/// Slides through the persist directory: placeholder text from the current
/// document's slide list, plus each current slide's own text boxes.
fn current_slides(cfb: &Cfb, stream: &[u8]) -> Option<Vec<Vec<Span>>> {
    let user = cfb.stream("Current User")?;
    let (map, document) = persist_map(stream, u32_at(&user, 16)? as usize)?;
    let (mut at, end) = container_at(stream, *map.get(&document)?, 0x03e8)?;
    let mut slides: Vec<Vec<Span>> = Vec::new();
    while at + 8 <= end {
        let ver_inst = u16_at(stream, at)?;
        let kind = u16_at(stream, at + 2)?;
        let next = (at + 8).checked_add(u32_at(stream, at + 4)? as usize)?;
        if next > end {
            return None;
        }
        if kind == 0x0ff0 && ver_inst & 0xf == 0xf && ver_inst >> 4 == 0 {
            let mut child = at + 8;
            while child + 8 <= next {
                let kind = u16_at(stream, child + 2)?;
                let body = child + 8;
                let stop = body.checked_add(u32_at(stream, child + 4)? as usize)?;
                if stop > next {
                    return None;
                }
                match kind {
                    0x03f3 => {
                        if slides.len() >= MAX_SLIDES {
                            break;
                        }
                        let mut spans = Vec::new();
                        // Text boxes of the slide itself, when it is current.
                        let reference = u32_at(stream, body)?;
                        let boxes = map
                            .get(&reference)
                            .and_then(|&offset| container_at(stream, offset, 0x03ee));
                        slides.push(Vec::new());
                        if let Some((from, to)) = boxes {
                            let mut deck = Deck::default();
                            deck.slides.push(Vec::new());
                            walk(stream, from, to, 1, &mut deck, Mode::Slide)?;
                            spans = deck.slides.pop().unwrap_or_default();
                        }
                        // Placeholder text follows its persist atom; boxes last.
                        slides.last_mut()?.push(Span {
                            from: usize::MAX,
                            to: spans.len(),
                            wide: false,
                        });
                        slides.last_mut()?.extend(spans);
                    }
                    0x0fa0 | 0x0fa8 => {
                        if let Some(slide) = slides.last_mut() {
                            // Keep list text ahead of the slide's text boxes.
                            let marker = slide.iter().position(|s| s.from == usize::MAX)?;
                            slide.insert(
                                marker,
                                Span {
                                    from: body,
                                    to: stop,
                                    wide: kind == 0x0fa0,
                                },
                            );
                        }
                    }
                    _ => {}
                }
                child = stop;
            }
        }
        at = next;
    }
    for slide in &mut slides {
        slide.retain(|s| s.from != usize::MAX);
    }
    (!slides.is_empty()).then_some(slides)
}

/// MS-PPT: text atoms of the slides, in slide order.
pub(super) fn ppt(cfb: &Cfb) -> Option<Zeroizing<String>> {
    if let Some(current) = cfb.stream("Current User") {
        // The header token of an encrypted presentation is 0xF3D1C4DF.
        if u32_at(&current, 12) == Some(0xf3d1_c4df) {
            return None;
        }
    }
    let stream = cfb.stream("PowerPoint Document")?;
    let slides = match current_slides(cfb, &stream) {
        Some(slides) => slides,
        None => {
            // No usable persist directory: read every slide record in order.
            let mut deck = Deck::default();
            walk(&stream, 0, stream.len(), 0, &mut deck, Mode::None)?;
            let count = deck.lists.len().max(deck.slides.len());
            (0..count)
                .map(|i| {
                    deck.lists
                        .get(i)
                        .into_iter()
                        .chain(deck.slides.get(i))
                        .flatten()
                        .copied()
                        .collect()
                })
                .collect()
        }
    };
    if slides.is_empty() {
        return None;
    }
    let mut out = Out::new();
    for (number, spans) in slides.iter().take(MAX_SLIDES).enumerate() {
        if out.full() {
            break;
        }
        if number > 0 {
            out.push('\n');
        }
        out.str(&format!("=== Slide {} ===\n", number + 1));
        for span in spans {
            span_text(&stream, *span, &mut out);
        }
    }
    Some(out.finish())
}
