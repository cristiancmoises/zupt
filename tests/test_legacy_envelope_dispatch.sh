#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
test_tmp=$(mktemp -d)
trap 'rm -rf "$test_tmp"' EXIT HUP INT TERM
case $(uname -s) in
    Darwin) section_flags='-Wl,-dead_strip' ;;
    *) section_flags='-Wl,--gc-sections' ;;
esac
# Keep the actual parser, frame reader and checksum; unused archive operations
# are discarded so this focused test needs no codec or crypto implementation.
# Flag lists intentionally undergo shell word splitting, like the other C tests.
${CC:-cc} ${CPPFLAGS:-} -D_DEFAULT_SOURCE -I"$ROOT/include" -I"$ROOT/src" \
    ${CFLAGS:-} -std=c11 -ffunction-sections -fdata-sections \
    "$ROOT/tests/test_legacy_envelope_dispatch.c" "$ROOT/src/zupt_format.c" \
    "$ROOT/src/zupt_xxh.c" ${LDFLAGS:-} $section_flags ${LDLIBS:-} \
    -o "$test_tmp/legacy-envelope-dispatch"
"$test_tmp/legacy-envelope-dispatch"
