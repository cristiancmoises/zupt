# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write synthetic documents for the vault documentation captures.

usage: document-samples.py DIRECTORY

Every file is generated here (or by the fixture generators beside this file);
none comes from a user. The names sort into the order the README shows.
"""

import math
import runpy
import struct
import sys
import wave
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
office = runpy.run_path(str(HERE / "office-fixtures.py"))
legacy = runpy.run_path(str(HERE / "legacy-fixtures.py"))
STAMP = (2026, 1, 1, 0, 0, 0)


def package(path, members):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in members.items():
            archive.writestr(zipfile.ZipInfo(name, STAMP), body)


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def pdf(lines_per_page):
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", None]
    font = 3
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    kids = []
    for lines in lines_per_page:
        stream = b"BT /F1 22 Tf 60 520 Td (" + lines[0].encode() + b") Tj ET\n"
        y = 480
        for line in lines[1:]:
            stream += b"BT /F1 13 Tf 60 %d Td (" % y + line.encode() + b") Tj ET\n"
            y -= 24
        stream += b"0.0 0.6 0.65 rg 60 140 300 8 re f\n"
        content = len(objects) + 1
        objects.append(
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream"
        )
        page = len(objects) + 1
        kids.append(page)
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 600] "
            b"/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
            % (font, content)
        )
    objects[1] = (
        b"<< /Type /Pages /Kids ["
        + b" ".join(b"%d 0 R" % k for k in kids)
        + b"] /Count %d >>" % len(kids)
    )
    data = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    start = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        data += b"%010d 00000 n \n" % offset
    data += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        start,
    )
    return bytes(data)


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
REL = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
P = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="p"'
O = 'xmlns:office="o" xmlns:text="t" xmlns:table="b" xmlns:draw="d"'


def docx(paragraphs, table):
    body = "".join(f"<w:p><w:r><w:t>{esc(p)}</w:t></w:r></w:p>" for p in paragraphs)
    rows = "".join(
        "<w:tr>"
        + "".join(
            f"<w:tc><w:p><w:r><w:t>{esc(c)}</w:t></w:r></w:p></w:tc>" for c in row
        )
        + "</w:tr>"
        for row in table
    )
    return {
        "word/document.xml": f"<w:document {W}><w:body>{body}<w:tbl>{rows}</w:tbl>"
        "<w:p><w:r><w:t>Kind regards, the synthetic team</w:t></w:r></w:p></w:body></w:document>"
    }


def xlsx(rows):
    strings = []

    def ref(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    cells = ""
    for r, row in enumerate(rows, 1):
        cells += f'<row r="{r}">'
        for c, value in enumerate(row):
            col = "ABCDEFGH"[c]
            if isinstance(value, str):
                cells += f'<c r="{col}{r}" t="s"><v>{ref(value)}</v></c>'
            else:
                cells += f'<c r="{col}{r}"><v>{value}</v></c>'
        cells += "</row>"
    shared = "".join(f"<si><t>{esc(s)}</t></si>" for s in strings)
    return {
        "xl/workbook.xml": f'<workbook {S} {R}><sheets><sheet name="Budget 2026" '
        'sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships {REL}><Relationship Id="rId1" '
        'Type="t" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/sharedStrings.xml": f"<sst {S}>{shared}</sst>",
        "xl/worksheets/sheet1.xml": f"<worksheet {S}><sheetData>{cells}</sheetData></worksheet>",
    }


def pptx(slides):
    members = {}
    ids = ""
    rels = ""
    for n, lines in enumerate(slides, 1):
        paragraphs = "".join(
            f"<a:p><a:r><a:t>{esc(t)}</a:t></a:r></a:p>" for t in lines
        )
        members[f"ppt/slides/slide{n}.xml"] = (
            f"<p:sld {P}><p:txBody>{paragraphs}</p:txBody></p:sld>"
        )
        ids += f'<p:sldId id="{255 + n}" r:id="rId{n}"/>'
        rels += f'<Relationship Id="rId{n}" Type="t" Target="slides/slide{n}.xml"/>'
    members["ppt/presentation.xml"] = (
        f"<p:presentation {P} {R}><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"
    )
    members["ppt/_rels/presentation.xml.rels"] = (
        f"<Relationships {REL}>{rels}</Relationships>"
    )
    return members


def odt(paragraphs):
    body = "".join(f"<text:p>{esc(p)}</text:p>" for p in paragraphs)
    return {
        "mimetype": "application/vnd.oasis.opendocument.text",
        "content.xml": f"<office:document-content {O}><office:body><office:text>"
        f"<text:h>Project proposal</text:h>{body}</office:text></office:body></office:document-content>",
    }


def ods(rows):
    table = "".join(
        "<table:table-row>"
        + "".join(
            f"<table:table-cell><text:p>{esc(str(c))}</text:p></table:table-cell>"
            for c in row
        )
        + "</table:table-row>"
        for row in rows
    )
    return {
        "mimetype": "application/vnd.oasis.opendocument.spreadsheet",
        "content.xml": f'<office:document-content {O}><table:table table:name="Inventory">'
        f"{table}</table:table></office:document-content>",
    }


def tone(path):
    with wave.open(str(path), "wb") as stream:
        stream.setparams((1, 2, 16000, 0, "NONE", "not compressed"))
        stream.writeframes(
            b"".join(
                struct.pack("<h", int(2500 * math.sin(2 * math.pi * 330 * i / 16000)))
                for i in range(16000 * 6)
            )
        )


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "Report.pdf").write_bytes(
        pdf(
            [
                [
                    "Quarterly report",
                    "Encrypted archives opened in the ZUPT vault",
                    "Revenue grew 12% across all synthetic regions.",
                    "Pages render in memory; nothing is extracted.",
                ],
                ["Appendix", "Second page of the synthetic report."],
            ]
        )
    )
    (out / "Notes.txt").write_text(
        "Meeting notes (synthetic)\n\n- Review the encrypted archive\n"
        "- Text is shown literally: <b>markup</b> stays as typed\n- UTF-8: ação, café, 東京\n",
        encoding="utf-8",
    )
    tone(out / "Theme.wav")
    package(
        out / "Letter.docx",
        docx(
            [
                "Dear team,",
                "This Word document is read in memory from an encrypted ZUPT archive.",
                "Tables keep their rows and columns:",
            ],
            [
                ["Item", "Owner", "Due"],
                ["Backup policy", "Ops", "March"],
                ["Key rotation", "Security", "April"],
            ],
        ),
    )
    package(
        out / "Budget.xlsx",
        xlsx(
            [
                ["Category", "Q1", "Q2", "Q3", "Q4"],
                ["Hardware", 12000, 8500, 9900, 14200],
                ["Licenses", 4300, 4300, 4300, 4300],
                ["Training", 1500, 2750, 900, 3100],
                ["Total", 17800, 15550, 15100, 21600],
            ]
        ),
    )
    package(
        out / "Pitch.pptx",
        pptx(
            [
                ["Post-quantum backups", "ML-KEM-1024 + X25519 by default"],
                ["Read-only vault", "Images, video, audio, PDF and Office documents"],
                ["Next steps", "Test, sign and release"],
            ]
        ),
    )
    package(
        out / "Proposal.odt",
        odt(
            [
                "OpenDocument text is read from content.xml.",
                "Headings, paragraphs and tabs are kept as plain text.",
            ]
        ),
    )
    package(
        out / "Stock.ods",
        ods(
            [
                ["Part", "Count", "Location"],
                ["Drive", 12, "Rack A"],
                ["Cable", 48, "Shelf 2"],
            ]
        ),
    )
    (out / "Memo.rtf").write_bytes(
        rb"{\rtf1\ansi{\fonttbl{\f0 Arial;}}\b Memo\b0\par "
        rb"Rich Text Format files show their text.\par "
        rb"Caf\'e9 and \u8364? are decoded.\par}"
    )
    (out / "Legacy.doc").write_bytes(
        legacy["cfb"](
            legacy["word"](
                [
                    ("Word 97-2003 document\r", False),
                    ("Read from the binary piece table of a .doc file.\r", False),
                    ("Olá, € and — in a Unicode piece.\r", True),
                ]
            )
        )
    )
    (out / "Sales.xls").write_bytes(legacy["XLS"])
    (out / "Slides.ppt").write_bytes(legacy["PPT"])


main()
