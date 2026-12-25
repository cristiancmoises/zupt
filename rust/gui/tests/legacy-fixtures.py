# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regenerate tests/legacy_fixtures.rs: synthetic Office 97-2003 files.

A small OLE2 writer builds the compound files; the DOC, XLS and PPT payloads
are written from the public MS-DOC, MS-XLS and MS-PPT layouts. Nothing here is
real user data, and the files only prove the reader against this description:
real documents from Word, Excel and PowerPoint remain the final check.

    python3 rust/gui/tests/legacy-fixtures.py rust/gui/tests/legacy_fixtures.rs
"""

import struct
import sys
from pathlib import Path

END = 0xFFFFFFFE
FREE = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD


def pad(data, size):
    return data + b"\0" * (-len(data) % size)


def cfb(streams):
    """OLE2 version 3 file; streams of 4096 bytes or more use regular sectors."""
    sector = 512
    big = {n: d for n, d in streams.items() if len(d) >= 4096}
    small = {n: d for n, d in streams.items() if len(d) < 4096}
    ministream = b""
    mini_start = {}
    minifat = []
    for name, data in small.items():
        mini_start[name] = len(ministream) // 64
        count = max(1, -(-len(data) // 64))
        for k in range(count):
            minifat.append(len(minifat) + 1 if k < count - 1 else END)
        ministream += pad(data, 64)
    names = list(streams)
    entries = 1 + len(names)
    directory = pad(b"", sector)
    dir_sectors = -(-entries * 128 // sector)
    minifat_bytes = b"".join(struct.pack("<I", v) for v in minifat)
    minifat_bytes += b"\xff" * (-len(minifat_bytes) % sector)
    chunks = []  # (kind, name, bytes)
    chunks.append(("dir", None, b"\0" * (dir_sectors * sector)))
    if minifat_bytes:
        chunks.append(("minifat", None, minifat_bytes))
    if ministream:
        chunks.append(("ministream", None, pad(ministream, sector)))
    for name, data in big.items():
        chunks.append(("big", name, pad(data, sector)))
    data_sectors = sum(len(c[2]) // sector for c in chunks)
    fat_sectors = 1
    while fat_sectors * (sector // 4) < data_sectors + fat_sectors:
        fat_sectors += 1
    starts = {}
    fat = []
    cursor = 0
    for kind, name, blob in chunks:
        count = len(blob) // sector
        key = name if kind == "big" else kind
        starts[key] = cursor
        for k in range(count):
            fat.append(cursor + k + 1 if k < count - 1 else END)
        cursor += count
    fat_first = cursor
    fat += [FATSECT] * fat_sectors
    fat += [FREE] * (fat_sectors * (sector // 4) - len(fat))

    def entry(name, kind, start, size, left=FREE, right=FREE, child=FREE):
        raw = name.encode("utf-16-le")
        body = pad(raw, 64)[:64]
        body += struct.pack("<H", len(raw) + 2 if name else 0)
        body += bytes([kind, 1])
        body += struct.pack("<III", left, right, child)
        body += b"\0" * 16 + struct.pack("<I", 0) + b"\0" * 16
        body += struct.pack("<I", start) + struct.pack("<Q", size)
        return body

    rows = [
        entry(
            "Root Entry",
            5,
            starts.get("ministream", END),
            len(ministream),
            child=1 if names else FREE,
        )
    ]
    for i, name in enumerate(names, 1):
        data = streams[name]
        start = starts[name] if name in big else mini_start[name]
        rows.append(
            entry(name, 2, start, len(data), right=i + 1 if i < len(names) else FREE)
        )
    directory = pad(b"".join(rows), dir_sectors * sector)
    chunks[0] = ("dir", None, directory)
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16
    header += struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    header += struct.pack(
        "<IIIIIIIII",
        0,
        fat_sectors,
        starts["dir"],
        0,
        4096,
        starts.get("minifat", END),
        len(minifat_bytes) // sector,
        END,
        0,
    )
    difat = [fat_first + k for k in range(fat_sectors)]
    header += b"".join(
        struct.pack("<I", v) for v in difat + [FREE] * (109 - len(difat))
    )
    out = header + b"".join(c[2] for c in chunks)
    out += b"".join(struct.pack("<I", v) for v in fat)
    return out


# ---------------------------------------------------------------- Word


def word(pieces, encrypted=False, limit=None):
    """pieces: [(text, is_unicode)]. Text beyond `limit` characters is not body."""
    base = 0x400
    text_region = b""
    layout = []
    for text, unicode in pieces:
        if unicode:
            raw = text.encode("utf-16-le")
            layout.append((len(text), base + len(text_region), True))
        else:
            raw = text.encode("cp1252")
            layout.append((len(text), base + len(text_region), False))
        text_region += raw
    total = sum(p[0] for p in layout)
    fib = bytearray(base)
    struct.pack_into("<HH", fib, 0, 0xA5EC, 0xC1)
    struct.pack_into("<H", fib, 0x0A, 0x0200 | (0x0100 if encrypted else 0))
    struct.pack_into("<H", fib, 32, 14)
    struct.pack_into("<H", fib, 62, 22)
    struct.pack_into("<I", fib, 64 + 12, total if limit is None else limit)
    struct.pack_into("<H", fib, 152, 93)
    cps = [0]
    for count, _, _ in layout:
        cps.append(cps[-1] + count)
    pcds = b""
    for count, offset, unicode in layout:
        raw = offset if unicode else (offset * 2) | 0x40000000
        pcds += struct.pack("<HIH", 0, raw, 0)
    plc = b"".join(struct.pack("<I", c) for c in cps) + pcds
    clx = b"\x02" + struct.pack("<I", len(plc)) + plc
    struct.pack_into("<II", fib, 154 + 264, 0, len(clx))
    stream = bytes(fib) + text_region
    stream = pad(stream, 4096) if len(stream) < 4096 else stream
    return {"WordDocument": stream, "1Table": clx}


DOC_PIECES = [
    ("Hello world\r", False),
    ("Olá € —\r", True),
    (
        'A\x07B\x07\x07see \x13 HYPERLINK "x" \x14link text\x15 end\rtail\x0bmore',
        False,
    ),
    ("HEADER TEXT", False),
]
BODY = sum(len(t) for t, _ in DOC_PIECES[:3])
DOC = cfb(word(DOC_PIECES, limit=BODY))
DOC_ENCRYPTED = cfb(word(DOC_PIECES, encrypted=True, limit=BODY))

# --------------------------------------------------------------- Excel


def rec(rid, data=b""):
    return struct.pack("<HH", rid, len(data)) + data


def bof(kind):
    return rec(0x0809, struct.pack("<HHIII", 0x0600, kind, 0x0DBB, 0x07CD, 0x06))


EOF = rec(0x000A)


def sst_string(text, wide=False, rich_runs=0, phonetic=b""):
    flags = (1 if wide else 0) | (8 if rich_runs else 0) | (4 if phonetic else 0)
    body = struct.pack("<HB", len(text), flags)
    if rich_runs:
        body += struct.pack("<H", rich_runs)
    if phonetic:
        body += struct.pack("<I", len(phonetic))
    body += text.encode("utf-16-le" if wide else "cp1252")
    body += b"\0" * (4 * rich_runs) + phonetic
    return body


def boundsheet(offset, name, kind=0, wide=False):
    flags = 1 if wide else 0
    chars = name.encode("utf-16-le" if wide else "cp1252")
    return rec(0x0085, struct.pack("<IBBBB", offset, 0, kind, len(name), flags) + chars)


def cell(rid, row, col, body):
    return rec(rid, struct.pack("<HHH", row, col, 0) + body)


def rk_int(value):
    return struct.pack("<I", (value << 2) | 2)


def rk_cents(value):
    return struct.pack("<I", (value << 2) | 3)


def formula(row, col, result):
    return cell(0x0006, row, col, result + struct.pack("<HIH", 0, 0, 0))


def workbook(encrypted=False):
    strings_head = struct.pack("<II", 6, 6)
    strings_head += sst_string("Item") + sst_string("Café ünï")
    # "Boundary" is cut between "Boun" and "dary"; the continuation starts with
    # the flag byte that gives the width of the rest.
    strings_head += struct.pack("<HB", 8, 0) + b"Boun"
    first = rec(0x00FC, strings_head)
    wide_text = "漢字漢"
    second_body = bytes([0]) + b"dary"
    second_body += struct.pack("<HB", 3, 1) + wide_text[0].encode("utf-16-le")
    second = rec(0x003C, second_body)
    third_body = bytes([1]) + wide_text[1:].encode("utf-16-le")
    third_body += sst_string("Rich", rich_runs=1) + sst_string(
        "Ph", phonetic=b"\x01" * 6
    )
    third = rec(0x003C, third_body)

    def globals_(sheet_offsets):
        parts = [bof(0x0005)]
        if encrypted:
            parts.append(rec(0x002F, b"\0" * 6))
        parts += [
            boundsheet(sheet_offsets[0], "Data"),
            boundsheet(sheet_offsets[1], "Données", wide=True),
            boundsheet(sheet_offsets[2], "Chart", kind=2),
            first,
            second,
            third,
            EOF,
        ]
        return b"".join(parts)

    size = len(globals_([0, 0, 0]))
    sheet1 = b"".join(
        [
            bof(0x0010),
            cell(0x00FD, 0, 0, struct.pack("<I", 0)),
            cell(0x0203, 0, 2, struct.pack("<d", 3.5)),
            cell(0x027E, 0, 3, rk_int(42)),
            cell(0x027E, 0, 4, rk_cents(1234)),
            rec(
                0x00BD,
                struct.pack("<HH", 1, 0)
                + b"".join(struct.pack("<H", 0) + rk_int(v) for v in (1, 2, 3))
                + struct.pack("<H", 2),
            ),
            formula(2, 0, struct.pack("<d", 7.25)),
            formula(2, 1, bytes([0, 0, 0, 0, 0, 0, 0xFF, 0xFF])),
            rec(0x0207, struct.pack("<HB", 4, 0) + b"calc"),
            formula(2, 2, bytes([1, 0, 1, 0, 0, 0, 0xFF, 0xFF])),
            cell(0x0205, 2, 3, bytes([1, 0])),
            cell(0x0205, 2, 4, bytes([7, 1])),
            # A chart substream nested in the sheet: its cells are not the sheet's.
            bof(0x0020),
            cell(0x00FD, 9, 9, struct.pack("<I", 0)),
            EOF,
            cell(0x0204, 3, 0, struct.pack("<HB", 11, 0) + b"plain label"),
            cell(0x00FD, 3, 1, struct.pack("<I", 1)),
            EOF,
        ]
    )
    sheet2 = b"".join(
        [
            bof(0x0010),
            cell(0x00FD, 0, 0, struct.pack("<I", 2)),
            cell(0x00FD, 0, 1, struct.pack("<I", 3)),
            cell(0x00FD, 0, 2, struct.pack("<I", 4)),
            cell(0x00FD, 0, 3, struct.pack("<I", 5)),
            EOF,
        ]
    )
    offsets = [size, size + len(sheet1), 0]
    data = globals_(offsets) + sheet1 + sheet2
    assert len(globals_(offsets)) == size
    return {"Workbook": data}


XLS = cfb(workbook())
XLS_ENCRYPTED = cfb(workbook(encrypted=True))

# ---------------------------------------------------------- PowerPoint


def atom(kind, data, instance=0):
    return struct.pack("<HHI", instance << 4, kind, len(data)) + data


def container(kind, children, instance=0):
    body = b"".join(children)
    return struct.pack("<HHI", 0xF | (instance << 4), kind, len(body)) + body


def chars(text):
    return atom(0x0FA0, text.encode("utf-16-le"))


def text_bytes(text):
    return atom(0x0FA8, text.encode("cp1252"))


def persist(pid=0):
    return atom(0x03F3, struct.pack("<I", pid) + b"\0" * 16)


def slide(text):
    return container(
        0x03EE,
        [container(0x040C, [container(0xF000, [container(0xF00D, [chars(text)])])])],
    )


def persist_dir(entries):
    """PersistDirectoryAtom mapping [(first_id, [offsets...]), ...]."""
    body = b""
    for first, offsets in entries:
        body += struct.pack("<I", (len(offsets) << 20) | first)
        body += b"".join(struct.pack("<I", o) for o in offsets)
    return atom(0x1772, body)


def user_edit(previous, directory, doc_id):
    return atom(0x0FF5, struct.pack("<IIIII", 0, 0, previous, directory, doc_id))


def incremental_deck():
    """Fast-saved deck: edit 1 holds a stale doc and slide; edit 2 replaces them
    while still referencing slide 2 (persist id 3) from edit 1."""
    stream = bytearray()

    def append(blob):
        offset = len(stream)
        stream.extend(blob)
        return offset

    def doc(slides):
        children = []
        for pid, text in slides:
            children.append(persist(pid))
            children.append(chars(text))
        return container(
            0x03E8,
            [
                container(0x0FF0, children, instance=0),
                container(0x0FF0, [persist(), chars("MASTER LIST TEXT")], instance=1),
            ],
        )

    append(container(0x03F8, [chars("MASTER SLIDE TEXT")]))
    old_doc = append(doc([(2, "STALE DOC SLIDE"), (3, "Old slide 2")]))
    old_slide1 = append(slide("STALE BOX TEXT"))
    kept_slide2 = append(slide("Kept box on slide 2"))
    append(container(0x03F0, [chars("NOTES TEXT")]))
    dir1 = append(persist_dir([(1, [old_doc, old_slide1, kept_slide2])]))
    edit1 = append(user_edit(0, dir1, 1))

    new_doc = append(doc([(2, "Current slide 1"), (3, "Current slide 2")]))
    new_slide1 = append(slide("Updated box on slide 1"))
    dir2 = append(persist_dir([(1, [new_doc, new_slide1])]))
    edit2 = append(user_edit(edit1, dir2, 1))

    current = atom(0x0FF6, struct.pack("<III", 0, 0xE391C05F, edit2) + b"\0" * 4)
    return {"PowerPoint Document": bytes(stream), "Current User": current}


def deck(token=0xE391C05F):
    document = container(
        0x03E8,
        [
            container(
                0x0FF0,
                [
                    persist(),
                    atom(0x0F9F, b"\0\0\0\0"),
                    chars("Title one\rBody line"),
                    text_bytes("bytes text"),
                    persist(),
                    chars("Second slide"),
                ],
                instance=0,
            ),
            container(0x0FF0, [persist(), chars("MASTER LIST TEXT")], instance=1),
        ],
    )
    stream = b"".join(
        [
            container(0x03F8, [chars("MASTER SLIDE TEXT")]),
            document,
            slide("Box on slide 1"),
            slide("Box on slide 2"),
            container(0x03F0, [chars("NOTES TEXT")]),
        ]
    )
    current = atom(0x0FF6, struct.pack("<II", 0, token) + b"\0" * 8)
    return {"PowerPoint Document": stream, "Current User": current}


PPT = cfb(deck())
PPT_ENCRYPTED = cfb(deck(token=0xF3D1C4DF))
PPT_INCREMENTAL = cfb(incremental_deck())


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
        "// Generated by tests/legacy-fixtures.py. Synthetic data only.\n",
        "#![allow(dead_code)]\n\n",
    ]
    for name, blob in [
        ("DOC", DOC),
        ("DOC_ENCRYPTED", DOC_ENCRYPTED),
        ("XLS", XLS),
        ("XLS_ENCRYPTED", XLS_ENCRYPTED),
        ("PPT", PPT),
        ("PPT_ENCRYPTED", PPT_ENCRYPTED),
        ("PPT_INCREMENTAL", PPT_INCREMENTAL),
    ]:
        out.append(rust(name, blob) + "\n")
    target.write_text("".join(out))


if __name__ == "__main__":
    main()
