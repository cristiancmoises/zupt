#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Regression: dedup-encrypted archives must NOT reuse the AES-256-CTR nonce
# across blocks.
#
# v4.2.0 fix: the old per-block nonce was base_nonce XOR block_seq, but dedup
# mode hard-codes block_seq==0 for every data block (the sentinel needed so
# cross-file dedup references authenticate consistently). That collapsed every
# dedup block's nonce to a single value, reusing the CTR keystream across
# distinct plaintexts — a many-time-pad. The nonce is now a fresh random 128-bit
# value per block. This test asserts every encrypted DATA block in a
# dedup-encrypted archive carries a distinct stored nonce.
set -Eeuo pipefail
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
ZUPT=${1:-${ZUPT_BIN:-./zupt}}
echo "Dedup nonce uniqueness (keystream-reuse regression)"

if ! command -v python3 >/dev/null 2>&1; then
    echo "  FAIL: python3 is required for the dedup nonce gate" >&2
    exit 1
fi

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# 1 MiB of random data => many distinct 128 KiB blocks (random never dedups).
head -c 1048576 /dev/urandom > "$T/f.bin"
"$ZUPT" compress --dedup -p testpw "$T/a.zupt" "$T/f.bin" >/dev/null 2>&1

python3 -B - "$T/a.zupt" "$repo_root/tests" <<'PYCODE'
import pathlib
import sys

sys.path.insert(0, sys.argv[2])
from archive_surgery import ArchiveError, _parse_current_archive

try:
    data = pathlib.Path(sys.argv[1]).read_bytes()
    layout = _parse_current_archive(data)
    if int.from_bytes(data[8:12], "little") & 129 != 129:
        raise ArchiveError("fixture must select encryption and deduplication")
    frames = [frame for frame in layout["frames"] if frame["type"] == 0]
    if len(frames) < 2 or any(frame["flags"] != 1 for frame in frames):
        raise ArchiveError("at least two encrypted DATA frames are required")
    if any(frame["compressed_size"] < 48 for frame in frames):
        raise ArchiveError("truncated encrypted DATA package")
    nonces = [data[frame["payload_start"]:frame["payload_start"] + 16]
              for frame in frames]
    if any(len(nonce) != 16 for nonce in nonces):
        raise ArchiveError("truncated encrypted nonce")
    if len(set(nonces)) != len(nonces):
        raise ArchiveError("CTR keystream reuse: repeated DATA nonce")
except (ArchiveError, OSError) as error:
    print(f"  FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)
print(f"  {len(nonces)} encrypted dedup blocks, all nonces distinct")
PYCODE
echo "  Dedup nonce: 1 passed, 0 failed"
