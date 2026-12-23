// SPDX-License-Identifier: AGPL-3.0-or-later
//! Office rendering against real DEFLATE archives and hostile variations.

mod office_fixtures;

use office_fixtures::*;
use zupt_gui::office::render;
use zupt_gui::vault::Member;
use zeroize::Zeroizing;

fn text(name: &str, data: &[u8]) -> String {
    render(name, data)
        .unwrap_or_else(|| panic!("{name} was not rendered"))
        .to_string()
}

#[test]
fn docx_keeps_paragraphs_tabs_and_tables_and_drops_hidden_text() {
    let out = text("report.docx", DOCX);
    assert!(out.starts_with("Title\t A & B\nName \tQty \nBolt \t12 \n\nBox\nParagraph 1:"));
    assert!(out.ends_with("Paragraph 120: the quick brown fox jumps over the lazy dog.\n"));
    assert_eq!(out.matches("Box").count(), 1, "fallback copy was shown");
    assert!(!out.contains("removed"));
}

#[test]
fn xlsx_follows_workbook_order_shared_strings_and_columns() {
    assert_eq!(
        text("book.XLSX", XLSX),
        "=== Totals & more ===\n\tCafé <1>\n\n=== Data ===\n\
         Item\t\tRich text\t42.5\n\tTRUE\tinline\t\t#DIV/0!\n"
    );
}

#[test]
fn pptx_uses_presentation_order_not_file_numbers() {
    assert_eq!(
        text("deck.pptx", PPTX),
        "=== Slide 1 ===\nFirst\nline two\nx \ty \n\n=== Slide 2 ===\nSecond in order\n"
    );
}

#[test]
fn opendocument_text_sheet_and_slides() {
    assert_eq!(
        text("a.odt", ODT),
        "Heading\nOne\ttwo   x\ny\nafter\n"
    );
    assert_eq!(
        text("a.ods", ODS),
        "=== Budget ===\nItem \tCost\nPen \t1.50\n"
    );
    assert_eq!(
        text("a.odp", ODP),
        "=== Slide 1 ===\nSlide A\n\n=== Slide 2 ===\nSlide B\n"
    );
}

#[test]
fn format_is_chosen_by_extension_and_content_must_match() {
    assert!(render("book.docx", XLSX).is_none());
    assert!(render("book.xlsx", DOCX).is_none());
    assert!(render("book.zip", DOCX).is_none());
    assert!(render("book.odt", DOCX).is_none());
}

#[test]
fn hostile_sizes_are_rejected_without_inflating() {
    assert!(render("a.docx", BOMB_SMALL_DECLARED).is_none());
    assert!(render("a.docx", BOMB_HUGE_DECLARED).is_none());
}

#[test]
fn truncated_and_corrupted_files_never_panic() {
    for data in [DOCX, XLSX, PPTX, ODT, ODS, ODP] {
        for end in (0..data.len()).step_by(41) {
            let _ = render("a.docx", &data[..end]);
            let _ = render("a.xlsx", &data[..end]);
            let _ = render("a.pptx", &data[..end]);
            let _ = render("a.ods", &data[..end]);
        }
        let mut copy = data.to_vec();
        for at in (0..copy.len()).step_by(29) {
            copy[at] ^= 0xa5;
            let _ = render("a.docx", &copy);
            let _ = render("a.xlsx", &copy);
            let _ = render("a.pptx", &copy);
            let _ = render("a.odp", &copy);
            copy[at] ^= 0xa5;
        }
    }
}

#[test]
fn office_members_are_listed_as_documents_within_the_preview_limit() {
    for (name, expected) in [
        ("a.docx", true),
        ("A.XLSX", true),
        ("a.pptx", true),
        ("a.odt", true),
        ("a.rtf", true),
        ("a.csv", true),
        ("a.exe", false),
    ] {
        let member = Member {
            name: Zeroizing::new(name.to_owned()),
            size: 1024,
        };
        assert_eq!(member.previewable(false), expected, "{name}");
        assert!(!member.previewable(true), "{name} must not be thumbnailed");
    }
    let big = Member {
        name: Zeroizing::new("a.docx".to_owned()),
        size: 64 * 1024 * 1024 + 1,
    };
    assert!(!big.previewable(false));
}

/// Manual timing: ZUPT_OFFICE_FILE=/path/to/large.docx cargo test --release -- --ignored
#[test]
#[ignore = "needs ZUPT_OFFICE_FILE"]
fn large_document_timing() {
    let path = std::env::var("ZUPT_OFFICE_FILE").expect("ZUPT_OFFICE_FILE");
    let data = std::fs::read(&path).unwrap();
    let start = std::time::Instant::now();
    let rendered = render(&path, &data);
    eprintln!(
        "{} bytes -> {:?} bytes in {:?}",
        data.len(),
        rendered.as_ref().map(|t| t.len()),
        start.elapsed()
    );
}
