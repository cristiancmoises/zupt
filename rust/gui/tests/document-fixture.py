# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create and verify synthetic recipient-encrypted document fixtures."""

import argparse
import math
import struct
import subprocess
import wave
import zipfile
from pathlib import Path


def pdf():
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 5 0 R >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 6 0 R >>",
    ]
    for color in [b"1 0 0", b"0 0 1"]:
        content = color + b" rg 10 10 280 380 re f\n"
        objects.append(
            b"<< /Length "
            + str(len(content)).encode()
            + b" >>\nstream\n"
            + content
            + b"endstream"
        )
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode() + body + b"\nendobj\n")
    position = len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010} 00000 n \n".encode())
    data.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{position}\n%%EOF\n".encode()
    )
    return data


def office(path, members):
    """Write a small OOXML package with real DEFLATE."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package:
        for name, body in members.items():
            package.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    root.mkdir(mode=0o700)
    inputs = root / "inputs"
    inputs.mkdir()
    (inputs / "notes.txt").write_text(
        "<b>ação</b>\nSynthetic document\n", encoding="utf-8"
    )
    (inputs / "invalid.txt").write_bytes(b"not\0plain text")
    (inputs / "oversized.txt").write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    (inputs / "sample.pdf").write_bytes(pdf())
    word = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    office(
        inputs / "report.docx",
        {
            "word/document.xml": f"<w:document {word}><w:body>"
            "<w:p><w:r><w:t>Quarterly &lt;report&gt;</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>Linha ação</w:t></w:r></w:p></w:body></w:document>",
        },
    )
    sheet = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    link = (
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    )
    office(
        inputs / "budget.xlsx",
        {
            "xl/workbook.xml": f"<workbook {sheet} {link}><sheets>"
            '<sheet name="Budget" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/_rels/workbook.xml.rels": '<Relationships xmlns="http://schemas.'
            'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" '
            'Type="t" Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/sharedStrings.xml": f"<sst {sheet}><si><t>Item</t></si>"
            "<si><t>Cost</t></si><si><t>Pen</t></si></sst>",
            "xl/worksheets/sheet1.xml": f"<worksheet {sheet}><sheetData>"
            '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
            '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>1.5</v></c></row>'
            "</sheetData></worksheet>",
        },
    )
    (inputs / "broken.docx").write_bytes(b"PK\x03\x04 truncated package")
    (inputs / "broken.pdf").write_bytes(b"%PDF-invalid\n")
    with wave.open(str(inputs / "sample.wav"), "wb") as stream:
        stream.setparams((1, 2, 16000, 0, "NONE", "not compressed"))
        stream.writeframes(
            b"".join(
                struct.pack("<h", int(1000 * math.sin(2 * math.pi * 440 * i / 16000)))
                for i in range(16000 * 6)
            )
        )
    cli = str(args.cli.resolve(strict=True))

    def run(*command):
        subprocess.run([cli, *map(str, command)], cwd=inputs, check=True, timeout=60)

    run("keygen", "-o", root / "private.key")
    run("keygen", "--pub", "-k", root / "private.key", "-o", root / "public.key")
    run("keygen", "-o", root / "wrong.key")
    run(
        "compress",
        "--pq",
        root / "public.key",
        root / "sample.zupt",
        *sorted(path.name for path in inputs.iterdir()),
    )
    run("test", "--pq", root / "private.key", root / "sample.zupt")
    run(
        "extract",
        "--pq",
        root / "private.key",
        "-o",
        root / "verified",
        root / "sample.zupt",
    )
    restored = root / "verified"
    assert sorted(path.name for path in inputs.iterdir()) == sorted(
        path.name for path in restored.iterdir()
    )
    for path in inputs.iterdir():
        assert path.read_bytes() == (restored / path.name).read_bytes(), path.name
    print("synthetic hybrid-recipient archive: tested, extracted and compared")


if __name__ == "__main__":
    main()
