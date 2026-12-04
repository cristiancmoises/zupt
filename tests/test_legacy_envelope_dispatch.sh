#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
target=$(${CC:-cc} -dumpmachine 2>/dev/null || :)
exe_suffix=
case "$target" in
    *mingw*|*windows*)
        exe_suffix=.exe
        # Direct shell invocations need the same target-specific support objects
        # and native libraries as the Make entry point.
        if [ "$#" -eq 0 ]; then
            exec "${MAKE:-make}" -C "$ROOT" test-legacy-envelope-dispatch
        fi
        ;;
esac
test_tmp=$(mktemp -d)
trap 'rm -rf "$test_tmp"' EXIT HUP INT TERM
if [ "$#" -gt 0 ]; then
    # Rename only the six instrumented calls in the fixture and parser sources.
    # The linked production support objects keep their original definitions.
    set -- -Dzupt_derive_keys=fixture_derive_keys \
        -Dzupt_hybrid_decrypt_init=fixture_hybrid_decrypt_init \
        -Dzupt_pq_decrypt_init=fixture_pq_decrypt_init \
        -Dzupt_sdk_hybrid_decrypt_init=fixture_sdk_hybrid_decrypt_init \
        -Dzupt_pqbox_decrypt_init=fixture_pqbox_decrypt_init \
        -Dzupt_sdk_password_decrypt_init=fixture_sdk_password_decrypt_init "$@"
    section_flags=
else
    case $(uname -s) in
        Darwin) section_flags='-Wl,-dead_strip' ;;
        *) section_flags='-Wl,--gc-sections' ;;
    esac
fi
# Flag lists intentionally undergo shell word splitting, like the other C tests.
${CC:-cc} ${CPPFLAGS:-} -D_DEFAULT_SOURCE -I"$ROOT/include" -I"$ROOT/src" \
    ${CFLAGS:-} -std=c11 -ffunction-sections -fdata-sections \
    "$ROOT/tests/test_legacy_envelope_dispatch.c" "$ROOT/src/zupt_format.c" \
    "$ROOT/src/zupt_xxh.c" "$@" ${LDFLAGS:-} $section_flags ${LDLIBS:-} \
    -o "$test_tmp/legacy-envelope-dispatch$exe_suffix"
"$test_tmp/legacy-envelope-dispatch$exe_suffix"
