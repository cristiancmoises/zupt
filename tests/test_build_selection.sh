#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise selection and publication without compiling either implementation.
set -euo pipefail
make_bin=${MAKE:-make}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-build-selection.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p sdk/build/c-reference sdk/include build/c-reference rust/format/target/release
cp "$root/Makefile" .
cp "$root/sdk/Makefile.sdk" sdk/
cp "$root/sdk/include/zuptsdk.h" sdk/include/
common=(--no-print-directory -s TARGET_MACHINE=x86_64-linux-gnu WITH_JASMIN=0
    WITH_SDK=0 WITH_PQBOX=0 CARGO=false CC=false RUST_TARGET=
    RUST_TARGET_DIR=rust/format/target SDK_BUILD_DIR=sdk/build)
for name in zupt libzuptsdk.a libzuptsdk.so.1.0.0; do
    printf 'rust %s\n' "$name" > "rust/format/target/release/$name"
    if [[ $name == zupt ]]; then
        c_dir=build/c-reference
    else
        c_dir=sdk/build/c-reference
    fi
    printf 'c %s\n' "$name" > "$c_dir/$name"
    common+=(-o "$c_dir/$name")
done
common+=(-o rust -o rust-sdk -o rust-sdk-shared)

# Start with outputs newer than the two backing builds, as in a reused tree.
for out in zupt sdk/build/libzuptsdk.a sdk/build/libzuptsdk.so.1.0.0; do
    printf 'stale\n' > "$out"
done
for impl in rust c rust; do
    args=()
    if [[ $impl == c ]]; then args+=(IMPLEMENTATION=c); fi
    env -u IMPLEMENTATION MAKEFLAGS= "$make_bin" "${common[@]}" "${args[@]}" all sdk
    for name in zupt libzuptsdk.a libzuptsdk.so.1.0.0; do
        out=sdk/build/$name
        if [[ $name == zupt ]]; then out=zupt; fi
        [[ $(cat "$out") == "$impl $name" ]]
    done
    [[ -x zupt && -L sdk/build/libzuptsdk.so && -L sdk/build/libzuptsdk.so.1 ]]
    cmp sdk/build/libzuptsdk.so sdk/build/libzuptsdk.so.1.0.0
done
env -u IMPLEMENTATION MAKEFLAGS= "$make_bin" "${common[@]}" c-reference
[[ $(cat zupt) == 'rust zupt' ]]
if "$make_bin" -s IMPLEMENTATION=unknown all > invalid.log 2>&1; then exit 1; fi
grep -q 'IMPLEMENTATION must be rust or c' invalid.log
if "$make_bin" -s RUST_TARGET=x86_64-pc-windows-gnu rust-platform > target.log 2>&1; then exit 1; fi
grep -q 'Rust requires a supported Linux target' target.log
if "$make_bin" -s RUST_TARGET=aarch64-unknown-linux-gnu \
    TARGET_MACHINE=x86_64-linux-gnu rust-platform > target.log 2>&1; then exit 1; fi
grep -q 'CC target .* and Rust target .* differ' target.log
printf 'PASS: default Rust, explicit C, stale CLI/SDK switching and isolated C reference\n'
