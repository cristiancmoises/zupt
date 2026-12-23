# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regenerate tests/office_fixtures.rs: small synthetic Office files.

Archives are written by hand with real DEFLATE so that dynamic Huffman blocks,
member ordering and hostile size fields are exercised. Nothing here is real
user data.

    python3 rust/gui/tests/office-fixtures.py rust/gui/tests/office_fixtures.rs
"""

import struct
import sys
import zlib
from pathlib import Path


def zip_file(members, lie_size=None):
    """members: [(name, bytes)]. lie_size overrides the declared size of all."""
    data = bytearray()
    central = bytearray()
    for name, body in members:
        raw = name.encode()
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = packer.compress(body) + packer.flush()
        declared = len(body) if lie_size is None else lie_size
        crc = zlib.crc32(body)
        offset = len(data)
        data += b"PK\x03\x04" + struct.pack(
            "<HHHHHIIIHH", 20, 0, 8, 0, 0x21, crc, len(packed), declared, len(raw), 0
        )
        data += raw + packed
        central += b"PK\x01\x02" + struct.pack(
            "<HHHHHHIIIHHHHHII",
            20,
            20,
            0,
            8,
            0,
            0x21,
            crc,
            len(packed),
            declared,
            len(raw),
            0,
            0,
            0,
            0,
            0,
            offset,
        )
        central += raw
    start = len(data)
    data += central
    data += b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, len(members), len(members), len(central), start, 0
    )
    return bytes(data)


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
paragraphs = "".join(
    f"<w:p><w:r><w:t>Paragraph {n}: the quick brown fox jumps over the lazy dog.</w:t></w:r></w:p>"
    for n in range(1, 121)
)
DOCX = zip_file(
    [
        ("[Content_Types].xml", b"<Types/>"),
        (
            "word/document.xml",
            (
                f'<?xml version="1.0" encoding="UTF-8"?><w:document {W}><w:body>'
                '<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr>'
                '<w:r><w:t>Title</w:t><w:tab/><w:t xml:space="preserve"> A &amp; B</w:t></w:r></w:p>'
                "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Name</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Qty</w:t></w:r></w:p></w:tc></w:tr>"
                "<w:tr><w:tc><w:p><w:r><w:t>Bolt</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>12</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
                "<w:p><w:r><w:delText>removed</w:delText></w:r></w:p>"
                '<mc:AlternateContent xmlns:mc="m"><mc:Choice><w:p><w:r><w:t>Box</w:t></w:r></w:p></mc:Choice>'
                "<mc:Fallback><w:p><w:r><w:t>Box</w:t></w:r></w:p></mc:Fallback></mc:AlternateContent>"
                f"{paragraphs}</w:body></w:document>"
            ).encode(),
        ),
    ]
)

S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
REL = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
XLSX = zip_file(
    [
        (
            "xl/workbook.xml",
            f'<workbook {S} {R}><sheets><sheet name="Totals &amp; more" sheetId="1" r:id="rId9"/>'
            '<sheet name="Data" sheetId="2" r:id="rId2"/></sheets></workbook>'.encode(),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            f'<Relationships {REL}><Relationship Id="rId2" Type="t" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId9" Type="t" Target="/xl/worksheets/sheet2.xml"/></Relationships>'.encode(),
        ),
        (
            "xl/sharedStrings.xml",
            f"<sst {S}><si><t>Item</t></si><si><r><t>Rich </t></r><r><t>text</t></r>"
            "<rPh><t>PHONETIC</t></rPh></si><si><t>Café &lt;1&gt;</t></si></sst>".encode(),
        ),
        (
            "xl/worksheets/sheet1.xml",
            f'<worksheet {S}><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c>'
            '<c r="C1" t="s"><v>1</v></c><c r="D1"><f>SUM(A2:A3)</f><v>42.5</v></c></row>'
            '<row r="2"/><row r="3"><c r="B3" t="b"><v>1</v></c><c r="C3" t="inlineStr"><is><t>inline</t></is></c>'
            '<c r="E3" t="e"><v>#DIV/0!</v></c></row></sheetData></worksheet>'.encode(),
        ),
        (
            "xl/worksheets/sheet2.xml",
            f'<worksheet {S}><sheetData><row r="1"><c r="B1" t="s"><v>2</v></c></row></sheetData></worksheet>'.encode(),
        ),
    ]
)

P = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="p"'
PPTX = zip_file(
    [
        (
            "ppt/presentation.xml",
            f'<p:presentation {P} {R}><p:sldIdLst><p:sldId id="256" r:id="rId3"/>'
            '<p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>'.encode(),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            f'<Relationships {REL}><Relationship Id="rId2" Type="t" Target="slides/slide1.xml"/>'
            '<Relationship Id="rId3" Type="t" Target="slides/slide2.xml"/></Relationships>'.encode(),
        ),
        (
            "ppt/slides/slide1.xml",
            f"<p:sld {P}><p:txBody><a:p><a:r><a:t>Second in order</a:t></a:r></a:p></p:txBody></p:sld>".encode(),
        ),
        (
            "ppt/slides/slide2.xml",
            f"<p:sld {P}><p:txBody><a:p><a:r><a:t>First</a:t></a:r><a:br/><a:r><a:t>line two</a:t></a:r></a:p>"
            "<a:tbl><a:tr><a:tc><a:p><a:r><a:t>x</a:t></a:r></a:p></a:tc>"
            "<a:tc><a:p><a:r><a:t>y</a:t></a:r></a:p></a:tc></a:tr></a:tbl></p:txBody></p:sld>".encode(),
        ),
    ]
)

O = (
    'xmlns:office="o" xmlns:text="t" xmlns:table="b" xmlns:draw="d" '
    'xmlns:presentation="p"'
)
ODT = zip_file(
    [
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        (
            "content.xml",
            f"<office:document-content {O}><office:body><office:text>"
            '<text:h>Heading</text:h><text:p>One<text:tab/>two<text:s text:c="3"/>x'
            "<text:line-break/>y</text:p>"
            "<text:p><office:annotation><text:p>hidden note</text:p></office:annotation>after</text:p>"
            "</office:text></office:body></office:document-content>".encode(),
        ),
    ]
)
ODS = zip_file(
    [
        ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet"),
        (
            "content.xml",
            f'<office:document-content {O}><table:table table:name="Budget">'
            "<table:table-row><table:table-cell><text:p>Item</text:p></table:table-cell>"
            "<table:table-cell><text:p>Cost</text:p></table:table-cell></table:table-row>"
            '<table:table-row table:number-rows-repeated="900000"><table:table-cell '
            'table:number-columns-repeated="1024"/></table:table-row>'
            "<table:table-row><table:table-cell><text:p>Pen</text:p></table:table-cell>"
            "<table:table-cell><text:p>1.50</text:p></table:table-cell></table:table-row>"
            "</table:table></office:document-content>".encode(),
        ),
    ]
)
ODP = zip_file(
    [
        ("mimetype", b"application/vnd.oasis.opendocument.presentation"),
        (
            "content.xml",
            f"<office:document-content {O}><draw:page><text:p>Slide A</text:p>"
            "<presentation:notes><text:p>speaker notes</text:p></presentation:notes></draw:page>"
            "<draw:page><text:p>Slide B</text:p></draw:page></office:document-content>".encode(),
        ),
    ]
)

# Hostile archives: a few kilobytes that would inflate to megabytes.
BOMB_BODY = b"0" * (8 * 1024 * 1024)
BOMB_SMALL_DECLARED = zip_file([("word/document.xml", BOMB_BODY)], lie_size=64)
BOMB_HUGE_DECLARED = zip_file(
    [("word/document.xml", b"<w:document/>")], lie_size=1 << 30
)


def rust(name, blob):
    rows = [blob[i : i + 16] for i in range(0, len(blob), 16)]
    body = "\n".join(
        "    " + ", ".join(f"0x{b:02x}" for b in row) + "," for row in rows
    )
    return f"pub const {name}: &[u8] = &[\n{body}\n];\n"


def main():
    target = Path(sys.argv[1])
    out = [
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n",
        "// Generated by tests/office-fixtures.py. Synthetic data only.\n",
        "#![allow(dead_code)]\n\n",
    ]
    for name, blob in [
        ("DOCX", DOCX),
        ("XLSX", XLSX),
        ("PPTX", PPTX),
        ("ODT", ODT),
        ("ODS", ODS),
        ("ODP", ODP),
        ("BOMB_SMALL_DECLARED", BOMB_SMALL_DECLARED),
        ("BOMB_HUGE_DECLARED", BOMB_HUGE_DECLARED),
    ]:
        out.append(rust(name, blob) + "\n")
    target.write_text("".join(out))


if __name__ == "__main__":
    main()
