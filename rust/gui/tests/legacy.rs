// SPDX-License-Identifier: AGPL-3.0-or-later
//! Office 97-2003 rendering against synthetic OLE2 files and hostile variations.

mod legacy_fixtures;
mod office_fixtures;

use legacy_fixtures::*;
use zupt_gui::office::render;

fn text(name: &str, data: &[u8]) -> String {
    render(name, data)
        .unwrap_or_else(|| panic!("{name} was not rendered"))
        .to_string()
}

#[test]
fn word_pieces_fields_tables_and_hidden_text() {
    // Mixed 8-bit and UTF-16 pieces, a field's instruction dropped and its
    // result kept, table marks turned into tabs and a newline, and text past
    // the body length (headers) left out.
    assert_eq!(
        text("memo.doc", DOC),
        "Hello world\nOlá € —\nA\tB\nsee link text end\ntail\nmore"
    );
    assert!(!text("memo.doc", DOC).contains("HEADER"));
}

#[test]
fn excel_strings_across_continue_records_and_every_cell_kind() {
    assert_eq!(
        text("book.xls", XLS),
        "=== Data ===\nItem\t\t3.5\t42\t12.34\n1\t2\t3\n7.25\tcalc\tTRUE\tTRUE\t#DIV/0!\n\
         plain label\tCafé ünï\n\n=== Données ===\nBoundary\t漢字漢\tRich\tPh\n"
    );
}

#[test]
fn powerpoint_text_by_slide_without_masters_or_notes() {
    assert_eq!(
        text("deck.ppt", PPT),
        "=== Slide 1 ===\nTitle one\nBody line\nbytes text\nBox on slide 1\n\n\
         === Slide 2 ===\nSecond slide\nBox on slide 2\n"
    );
    for hidden in ["MASTER", "NOTES"] {
        assert!(!text("deck.ppt", PPT).contains(hidden));
    }
}

#[test]
fn powerpoint_incremental_save_hides_replaced_slides() {
    // Edit 2 replaces the document and slide 1 while keeping slide 2 from edit 1.
    let rendered = text("fastsave.ppt", PPT_INCREMENTAL);
    assert_eq!(
        rendered,
        "=== Slide 1 ===\nCurrent slide 1\nUpdated box on slide 1\n\n\
         === Slide 2 ===\nCurrent slide 2\nKept box on slide 2\n"
    );
    for hidden in ["STALE", "Old slide 2", "MASTER", "NOTES"] {
        assert!(!rendered.contains(hidden), "unexpected text: {hidden}");
    }
}

#[test]
fn encrypted_files_are_refused() {
    assert!(render("a.doc", DOC_ENCRYPTED).is_none());
    assert!(render("a.xls", XLS_ENCRYPTED).is_none());
    assert!(render("a.ppt", PPT_ENCRYPTED).is_none());
}

#[test]
fn content_decides_the_format_not_the_extension() {
    assert_eq!(text("renamed.xls", DOC), text("memo.doc", DOC));
    assert_eq!(text("renamed.doc", PPT), text("deck.ppt", PPT));
    // RTF and OOXML saved under an old extension are common.
    let rtf = br"{\rtf1\ansi Plain \b bold\b0  text\par}";
    assert_eq!(text("letter.doc", rtf), "Plain bold text\n");
    assert!(text("sheet.xls", office_fixtures::XLSX).contains("=== Data ==="));
    assert!(text("letter.doc", office_fixtures::DOCX).starts_with("Title\t A & B"));
    assert!(text("deck.ppt", office_fixtures::PPTX).contains("=== Slide 1 ==="));
    assert!(render("a.doc", b"plain text, not a document").is_none());
    assert!(render("a.doc", &[]).is_none());
}

#[test]
fn old_extensions_are_listed_as_documents() {
    for ext in ["doc", "DOT", "xls", "xlt", "ppt", "pps", "POT"] {
        assert!(zupt_gui::office::supported(ext), "{ext}");
    }
}

#[test]
fn truncated_and_corrupted_files_never_panic() {
    for (name, data) in [
        ("a.doc", DOC),
        ("a.xls", XLS),
        ("a.ppt", PPT),
        ("b.ppt", PPT_INCREMENTAL),
    ] {
        for end in (0..data.len()).step_by(331) {
            let _ = render(name, &data[..end]);
        }
        let mut copy = data.to_vec();
        for at in (0..copy.len()).step_by(251) {
            for pattern in [0xa5u8, 0xff] {
                let before = copy[at];
                copy[at] = pattern;
                let _ = render(name, &copy);
                copy[at] = before;
            }
        }
    }
}
