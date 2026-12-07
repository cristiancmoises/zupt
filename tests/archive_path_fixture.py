# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés
"""Build a minimal, structurally valid plaintext archive with any index path.

This is test infrastructure for extraction-path policy: unlike byte mutation,
the resulting index checksum and archive-integrity trailer are valid, so a
rejection necessarily reaches the path validation code.

usage: archive_path_fixture.py ARCHIVE --entry=ENTRY_PATH|--entry-hex=HEX_BYTES
"""

import os
import re
import struct
import sys

MASK = (1 << 64) - 1
P1, P2, P3 = 11400714785074694791, 14029467366897019727, 1609587929392839161
P4, P5 = 9650029242287828579, 2870177450012600261

MAGIC = b"ZUPT\x1a\x00"
FORMAT_MAJOR, FORMAT_MINOR = 1, 6
HEADER_SIZE = 64
BLOCK_MAGIC = b"\xbb\x01"
BLOCK_DATA, BLOCK_INDEX = 0x00, 0x02
CODEC_STORE = 0x0000
MAX_PATH = 4096


def _rotate(value, bits):
    return ((value << bits) | (value >> (64 - bits))) & MASK


def _lane(value, word):
    return (_rotate((value + word * P2) & MASK, 31) * P1) & MASK


def xxh64(data, seed=0):
    """Scalar XXH64 as specified by the xxHash reference."""
    position = 0
    length = len(data)
    if length >= 32:
        lanes = [(seed + P1 + P2) & MASK, (seed + P2) & MASK, seed & MASK,
                 (seed - P1) & MASK]
        while position + 32 <= length:
            for i in range(4):
                word = int.from_bytes(data[position:position + 8], "little")
                lanes[i] = _lane(lanes[i], word)
                position += 8
        value = sum(_rotate(v, s) for v, s in zip(lanes, (1, 7, 12, 18))) & MASK
        for lane in lanes:
            value = ((value ^ _lane(0, lane)) * P1 + P4) & MASK
    else:
        value = (seed + P5) & MASK
    value = (value + length) & MASK
    while position + 8 <= length:
        word = int.from_bytes(data[position:position + 8], "little")
        value = (_rotate(value ^ _lane(0, word), 27) * P1 + P4) & MASK
        position += 8
    if position + 4 <= length:
        word = int.from_bytes(data[position:position + 4], "little")
        value = (_rotate(value ^ (word * P1 & MASK), 23) * P2 + P3) & MASK
        position += 4
    while position < length:
        value = (_rotate(value ^ (data[position] * P5 & MASK), 11) * P1) & MASK
        position += 1
    value ^= value >> 33
    value = (value * P2) & MASK
    value ^= value >> 29
    value = (value * P3) & MASK
    return value ^ (value >> 32)


# Published reference values guard the helper itself.
assert xxh64(b"") == 0xEF46DB3751D8E999
assert xxh64(b"abc") == 0x44BC2CF5AD770999


def varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def block(kind, payload, checksum):
    return (BLOCK_MAGIC + bytes([kind]) + struct.pack("<HH", CODEC_STORE, 0)
            + varint(len(payload)) + varint(len(payload))
            + struct.pack("<Q", checksum) + payload)


def build(entry):
    content = b"fixture content\n"
    header = MAGIC + bytes([FORMAT_MAJOR, FORMAT_MINOR])
    header = header.ljust(HEADER_SIZE, b"\0")
    archive = bytearray(header)

    content_hash = xxh64(content)
    data_offset = len(archive)
    archive += block(BLOCK_DATA, content, content_hash)

    index = (varint(1) + varint(len(entry)) + entry
             + struct.pack("<QQQQQ", len(content), len(content), 0, content_hash,
                           data_offset)
             + varint(1) + struct.pack("<I", 0o600))
    index_offset = len(archive)
    archive += block(BLOCK_INDEX, index, xxh64(index))

    # index offset, block count, archive checksum (= footer offset), magic, version
    footer = struct.pack("<QQQ", index_offset, 1, len(archive)) + b"ZEND" + struct.pack("<I", 1)
    archive += footer
    trailer = struct.pack("<Q", xxh64(bytes(header) + footer[:24])).ljust(32, b"\0")
    return bytes(archive + trailer)


def main(argv):
    entry = None
    if len(argv) == 3 and argv[2].startswith("--entry="):
        entry = os.fsencode(argv[2][len("--entry="):])
    elif len(argv) == 3 and argv[2].startswith("--entry-hex="):
        text = argv[2][len("--entry-hex="):]
        if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", text):
            entry = bytes.fromhex(text)
    if entry is None or not argv[1] or not entry or len(entry) >= MAX_PATH:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    with open(argv[1], "wb") as stream:
        stream.write(build(entry))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
