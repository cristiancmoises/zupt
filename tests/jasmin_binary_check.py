# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
"""Compare the Jasmin functions linked into an executable with checked objects.

usage: jasmin_binary_check.py EXECUTABLE OBJECT...

Each OBJECT is assembled from regenerated Jasmin output and contains only
relocation-free leaf functions in one .text section. A function ends after
its last instruction that is not alignment padding, as listed by objdump. The
executable must define every function exactly once, with identical bytes.
"""

import os
import re
import struct
import subprocess
import sys
from pathlib import Path


def sections(data):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit("expected a little-endian ELF64 file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    headers = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names = headers[shstrndx]
    def name(offset, table):
        end = data.index(b"\0", table[4] + offset)
        return data[table[4] + offset:end].decode()
    return [(name(h[0], names), h) for h in headers]


def symbols(data):
    found = {}
    table = sections(data)
    for _, header in table:
        if header[1] not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        strings = table[header[6]][1]
        for index in range(header[5] // 24):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, header[4] + index * 24)
            if st_name == 0 or st_shndx == 0 or st_info & 0xF != 2:  # STT_FUNC
                continue
            end = data.index(b"\0", strings[4] + st_name)
            symbol = data[strings[4] + st_name:end].decode()
            found.setdefault(symbol, set()).add((st_shndx, st_value))
    return found, table


def instruction_ends(path):
    """Map each function to the end offset of its last non-padding instruction."""
    objdump = os.environ.get("OBJDUMP", "objdump")
    listing = subprocess.run([objdump, "-d", "-w", "--no-show-raw-insn", str(path)],
                             capture_output=True, text=True, check=True).stdout
    ends, current, last = {}, None, None
    for line in listing.splitlines():
        label = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if label:
            current = label.group(1)
            continue
        row = re.match(r"^\s*([0-9a-f]+):\s*(.*)$", line)
        if not row or current is None:
            continue
        address, text = int(row.group(1), 16), row.group(2).strip()
        if last is not None and last[0] == current:
            ends[current] = address
        padding = "nop" in text or text in ("xchg   %ax,%ax", "int3")
        last = (current, address) if not padding else None
    return ends


def object_functions(path):
    data = path.read_bytes()
    found, table = symbols(data)
    text = [h for n, h in table if n == ".text"]
    if len(text) != 1:
        raise SystemExit(f"{path.name}: expected one .text section")
    text = text[0]
    starts = sorted((value, name) for name, places in found.items() for _, value in places)
    body = data[text[4]:text[4] + text[5]]
    ends = instruction_ends(path)
    functions = {}
    for index, (start, name) in enumerate(starts):
        limit = starts[index + 1][0] if index + 1 < len(starts) else len(body)
        end = ends.get(name, limit)
        if not start < end <= limit:
            raise SystemExit(f"{name}: could not determine its instruction range")
        functions[name] = body[start:end]
    return functions


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip().splitlines()[-3], file=sys.stderr)
        return 2
    executable = Path(argv[1]).read_bytes()
    linked, table = symbols(executable)
    checked = 0
    for path in map(Path, argv[2:]):
        for name, expected in object_functions(path).items():
            places = linked.get(name, set())
            if len(places) != 1:
                raise SystemExit(f"{name}: defined {len(places)} times in the executable")
            (index, address), = places
            section = table[index][1]
            offset = section[4] + address - section[3]
            actual = executable[offset:offset + len(expected)]
            if actual != expected:
                raise SystemExit(f"{name}: linked instructions differ from the checked Jasmin output")
            print(f"PASS: {name} ({len(expected)} bytes) matches the checked Jasmin output")
            checked += 1
    if checked == 0:
        raise SystemExit("no Jasmin function was compared")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
