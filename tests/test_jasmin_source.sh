#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
# Jasmin gate: regenerate the checked-in assembly, run the Jasmin safety and
# constant-time checkers, and compare the instructions linked into ZUPT.
# usage: test_jasmin_source.sh [ZUPT_EXECUTABLE]
set -eu
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
jasminc=${JASMINC:-jasminc}
jasmin_ct=${JASMIN_CT:-jasmin-ct}
jasmin_safety=${JASMIN_SAFETY:-jasmin-checksafety}
test_tmp=$(mktemp -d "${TMPDIR:-/tmp}/zupt-jasmin-source.XXXXXXXX")
trap 'rm -rf -- "$test_tmp"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

run_check() {
    label=$1
    shift
    printf 'Running: %s\n' "$label"
    if "$@" >"$test_tmp/$label.log" 2>&1; then
        cat "$test_tmp/$label.log"
    else
        status=$?
        cat "$test_tmp/$label.log"
        printf 'FAIL: %s exited %s\n' "$label" "$status" >&2
        exit "$status"
    fi
    warning_status=0
    grep -Eiq '(^|[[:space:]])warning(:|[[:space:]])' "$test_tmp/$label.log" || warning_status=$?
    case "$warning_status" in
        0)
            printf 'FAIL: %s emitted a warning\n' "$label" >&2
            exit 1 ;;
        1) ;;
        *)
            printf 'FAIL: %s warning scan exited %s\n' "$label" "$warning_status" >&2
            exit "$warning_status" ;;
    esac
}

check_version() {
    version=$("$1" "$2")
    if [ "$version" != 'Jasmin Compiler 2026.09.0' ]; then
        printf 'FAIL: this source gate requires Jasmin 2026.09.0, got %s\n' "$version" >&2
        exit 1
    fi
    printf '%s\n' "$version"
}
check_version "$jasminc" -version
check_version "$jasmin_ct" --version
check_version "$jasmin_safety" --version

check_export() {
    unit=$1
    artifact=$2
    symbols=$3
    run_check "$unit-$artifact-symbols" env LC_ALL=C "${READELF:-readelf}" \
        --wide --symbols "$test_tmp/$unit-$artifact.o"
    # Exactly the expected global functions, each with default visibility.
    awk -v wanted="$symbols" '
        BEGIN { split(wanted, list, " "); for (i in list) expect[list[i]] = 1 }
        $4 == "FUNC" && $5 == "GLOBAL" {
            if (!($8 in expect) || $6 != "DEFAULT") invalid = 1
            seen[$8]++
        }
        END {
            for (name in expect) if (seen[name] != 1) invalid = 1
            if (invalid) {
                print "FAIL: object does not define exactly the expected functions: " wanted
                exit 1
            }
        }
    ' "$test_tmp/$unit-$artifact-symbols.log"
}
for unit in zupt_aes_ctr zupt_aes_ctr4 zupt_mac_verify zupt_mlkem_select zupt_x25519_fe; do
    source_file="$repo_root/jasmin/$unit.jazz"
    case "$unit" in
        zupt_aes_ctr) symbol=zupt_aes256_blk ;;
        zupt_aes_ctr4) symbol=zupt_aes256_ctr4 ;;
        zupt_mac_verify) symbol=zupt_mac_verify_ct ;;
        zupt_mlkem_select) symbol=zupt_ct_select_32 ;;
        zupt_x25519_fe) symbol='zupt_fe_cswap zupt_fe51_cswap' ;;
    esac
    run_check "$unit-compile" "$jasminc" -wall -o "$test_tmp/$unit.s" "$source_file"
    test -s "$test_tmp/$unit.s"
    # shellcheck disable=SC2086
    run_check "$unit-generated-object" "${CC:-cc}" ${ASFLAGS:-} \
        -c "$test_tmp/$unit.s" -o "$test_tmp/$unit-generated.o"
    check_export "$unit" generated "$symbol"
    if [ "$unit" = zupt_aes_ctr4 ]; then
        # Declare the actual pointer/count roles for the variable-length ABI.
        # Allocation ranges remain conditional caller obligations.
        run_check "$unit-safety" "$jasmin_safety" --arch=x86-64 \
            --param 'zupt_aes256_ctr4>out_ptr,in_ptr,key_ptr,ctr_ptr;nblocks' "$source_file"
    else
        run_check "$unit-safety" "$jasmin_safety" --arch=x86-64 "$source_file"
    fi
    grep -Fq '*** No Safety Violation' "$test_tmp/$unit-safety.log"
    run_check "$unit-ct" "$jasmin_ct" --arch=x86-64 --print "$source_file"
    run_check "$unit-doit" "$jasmin_ct" --arch=x86-64 --doit --warn --print "$source_file"
    run_check "$unit-lowering-doit" "$jasmin_ct" --arch=x86-64 \
        --compile=lowering --doit --warn --print "$source_file"
    # These leaves have no relocations. Instruction bytes alone would not
    # compare external-symbol references, so reject that unsupported case.
    # shellcheck disable=SC2086
    run_check "$unit-runtime-object" "${CC:-cc}" ${ASFLAGS:-} \
        -c "$repo_root/jasmin/$unit.s" -o "$test_tmp/$unit-runtime.o"
    check_export "$unit" runtime "$symbol"
    for artifact in generated runtime; do
        run_check "$unit-$artifact-relocations" env LC_ALL=C \
            "${READELF:-readelf}" --relocs "$test_tmp/$unit-$artifact.o"
        if ! grep -Fxq 'There are no relocations in this file.' \
                "$test_tmp/$unit-$artifact-relocations.log"; then
            printf 'FAIL: %s %s object has relocations; instruction-only comparison is insufficient\n' \
                "$unit" "$artifact" >&2
            exit 1
        fi
    done
    # Comments and provenance headers need not be identical. Compare the
    # actual instructions assembled by the selected driver for both sources.
    "${OBJCOPY:-objcopy}" --only-section=.text -O binary \
        "$test_tmp/$unit-generated.o" "$test_tmp/$unit-generated.text"
    "${OBJCOPY:-objcopy}" --only-section=.text -O binary \
        "$test_tmp/$unit-runtime.o" "$test_tmp/$unit-runtime.text"
    test -s "$test_tmp/$unit-generated.text"
    comparison_status=0
    cmp -s "$test_tmp/$unit-generated.text" "$test_tmp/$unit-runtime.text" || comparison_status=$?
    case "$comparison_status" in
        0) ;;
        1)
            printf 'FAIL: %s runtime instructions differ from regenerated source\n' "$unit" >&2
            exit 1 ;;
        *)
            printf 'FAIL: %s instruction comparison could not run (status %s)\n' \
                "$unit" "$comparison_status" >&2
            exit "$comparison_status" ;;
    esac
    printf 'PASS: %s generated/runtime instruction bytes match\n' "$unit"
done

# Pin the observed compiler's wipe pattern, including every round-key slot.
# This checks emitted stores, not register erasure or compiler correctness.
for unit in zupt_aes_ctr zupt_aes_ctr4; do
    slots=15
    if [ "$unit" = zupt_aes_ctr4 ]; then slots=16; fi
    awk -v slots="$slots" -f "$repo_root/tests/check_jasmin_wipe.awk" \
        "$test_tmp/$unit.s"
done

# Known-answer and differential AES tests run the same routines from Rust:
# the FIPS 197 vector in zupt-jasmin and RustCrypto comparisons in zupt-format.
if [ "${JASMIN_SKIP_CARGO:-0}" != 1 ]; then
    run_check jasmin-crate-tests "${CARGO:-cargo}" test --locked --offline \
        --manifest-path "$repo_root/rust/jasmin/Cargo.toml" --features std
    run_check aes-ctr-differential "${CARGO:-cargo}" test --locked --offline \
        --manifest-path "$repo_root/rust/format/Cargo.toml" --lib aes_ctr::
fi
if [ $# -ge 1 ]; then
    run_check linked-instructions "${PYTHON:-python3}" -I \
        "$repo_root/tests/jasmin_binary_check.py" "$1" \
        "$test_tmp"/zupt_*-generated.o
fi
printf 'PASS: five Jasmin sources, their safety and constant-time checks, and the linked instructions\n'
printf 'LIMIT: caller preconditions apply; functional correctness is tested, not proved\n'
