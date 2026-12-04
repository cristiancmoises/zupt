#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise selection and publication without compiling either implementation.
set -euo pipefail
trap 'printf "Build-selection fixture failed at line %s\n" "$LINENO" >&2' ERR
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        # Keep the Linux/Darwin .so and .dylib link checks meaningful on MSYS2.
        # Its default mode copies each link target into a new regular file.
        export MSYS=winsymlinks:nativestrict CYGWIN=winsymlinks:nativestrict
        ;;
esac
make_bin=${MAKE:-make}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-build-selection.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p sdk/build/c-reference sdk/include build/c-reference rust/format/target/release
cp "$root/Makefile" .
cp "$root/sdk/Makefile.sdk" "$root/sdk/zuptsdk.map" sdk/
cp "$root/sdk/include/zuptsdk.h" sdk/include/
common=(--no-print-directory -s TARGET_MACHINE=x86_64-linux-gnu WITH_JASMIN=0
    WITH_SDK=0 WITH_PQBOX=0 CARGO=false CC=false RUST_TARGET=
    RUST_TARGET_DIR=rust/format/target SDK_BUILD_DIR=sdk/build)
for name in zupt libzuptsdk.a libzuptsdk.so.1.0.0; do
    rust_dir=rust/format/target/release
    if [[ $name == zupt ]]; then
        c_dir=build/c-reference
        # MSYS2 uses a shebang when detecting executable text files.
        printf '#!/bin/sh\n# rust CLI fixture\n' > "$rust_dir/$name"
        printf '#!/bin/sh\n# C CLI fixture\n' > "$c_dir/$name"
    else
        c_dir=sdk/build/c-reference
        printf 'rust %s\n' "$name" > "$rust_dir/$name"
        printf 'c %s\n' "$name" > "$c_dir/$name"
    fi
    common+=(-o "$c_dir/$name")
done
common+=(-o rust -o rust-sdk -o rust-sdk-shared)

# Start with outputs newer than the two backing builds, as in a reused tree.
for out in zupt sdk/build/libzuptsdk.a sdk/build/libzuptsdk.so.1.0.0; do
    printf 'stale\n' > "$out"
done
for impl in rust c rust; do
    # Bash 3.2 treats an empty array as unset under nounset.
    args=("${common[@]}")
    if [[ $impl == c ]]; then args+=(IMPLEMENTATION=c); fi
    env -u IMPLEMENTATION MAKEFLAGS= "$make_bin" "${args[@]}" all sdk
    for name in zupt libzuptsdk.a libzuptsdk.so.1.0.0; do
        if [[ $name == zupt ]]; then
            out=zupt
            c_dir=build/c-reference
        else
            out=sdk/build/$name
            c_dir=sdk/build/c-reference
        fi
        expected=$rust_dir/$name
        if [[ $impl == c ]]; then expected=$c_dir/$name; fi
        cmp "$expected" "$out"
    done
    [[ -x zupt ]]
    [[ -L sdk/build/libzuptsdk.so ]]
    [[ -L sdk/build/libzuptsdk.so.1 ]]
    cmp sdk/build/libzuptsdk.so sdk/build/libzuptsdk.so.1.0.0
done
env -u IMPLEMENTATION MAKEFLAGS= "$make_bin" "${common[@]}" c-reference
cmp "$rust_dir/zupt" zupt
if "$make_bin" -s IMPLEMENTATION=unknown all > invalid.log 2>&1; then exit 1; fi
grep -q 'IMPLEMENTATION must be rust or c' invalid.log
for target in gui install-gui check-gui; do
    if IMPLEMENTATION=c MAKEFLAGS='-- IMPLEMENTATION=c' "$make_bin" -n "${common[@]}" \
        "$target" > gui-selection.log 2>&1; then exit 1; fi
    grep -q 'GUI requires IMPLEMENTATION=rust' gui-selection.log
done
if "$make_bin" -s RUST_TARGET=x86_64-pc-windows-gnu rust-platform > target.log 2>&1; then exit 1; fi
grep -q 'Rust requires a supported Linux' target.log
if "$make_bin" -s RUST_TARGET=aarch64-unknown-linux-gnu \
    TARGET_MACHINE=x86_64-linux-gnu rust-platform > target.log 2>&1; then exit 1; fi
grep -q 'CC target .* and Rust target .* differ' target.log
# Fedora and openSUSE GCC abbreviate their native GNU/Linux targets.
# Apple names ARM64 differently.
for pair in 'x86_64-redhat-linux x86_64-unknown-linux-gnu' \
    'x86_64-redhat-linux-gnu x86_64-unknown-linux-gnu' \
    'x86_64-suse-linux x86_64-unknown-linux-gnu' \
    'x86_64-alpine-linux-musl x86_64-unknown-linux-musl' \
    'arm64-apple-darwin25.1 aarch64-apple-darwin' \
    'aarch64-apple-darwin aarch64-apple-darwin' \
    'x86_64-apple-darwin24.6 x86_64-apple-darwin'; do
    read -r cc_target rust_target <<< "$pair"
    "$make_bin" -s CC=false TARGET_MACHINE="$cc_target" RUST_TARGET="$rust_target" \
        WITH_SDK=0 WITH_PQBOX=0 WITH_JASMIN=0 rust-platform
done
for pair in 'x86_64-redhat-linux x86_64-unknown-linux-musl' \
    'x86_64-redhat-linux aarch64-unknown-linux-gnu' \
    'x86_64-redhat-linux x86_64-unknown-linux-gnux32' \
    'x86_64-suse-linux x86_64-unknown-linux-musl' \
    'x86_64-suse-linux aarch64-unknown-linux-gnu' \
    'x86_64-suse-linux x86_64-unknown-linux-gnux32' \
    'x86_64-suse-linux-musl x86_64-unknown-linux-gnu' \
    'x86_64-alpine-linux-musl x86_64-unknown-linux-gnu' \
    'x86_64-unknown-linux x86_64-unknown-linux-gnu' \
    'x86_64-apple-darwin25.1 aarch64-apple-darwin' \
    'aarch64-linux-gnu aarch64-apple-darwin'; do
    read -r cc_target rust_target <<< "$pair"
    if "$make_bin" -s CC=false TARGET_MACHINE="$cc_target" RUST_TARGET="$rust_target" \
        rust-platform > target.log 2>&1; then exit 1; fi
    grep -q 'CC target .* and Rust target .* differ' target.log
done
printf 'rust libzuptsdk.1.0.0.dylib\n' > rust/format/target/release/libzuptsdk.1.0.0.dylib
printf 'c libzuptsdk.1.0.0.dylib\n' > sdk/build/c-reference/libzuptsdk.1.0.0.dylib
for impl in rust c rust; do
    env -u IMPLEMENTATION MAKEFLAGS= "$make_bin" "${common[@]}" \
        TARGET_MACHINE=arm64-apple-darwin25.1 IMPLEMENTATION="$impl" \
        -o sdk/build/c-reference/libzuptsdk.1.0.0.dylib all sdk
    [[ $(cat sdk/build/libzuptsdk.1.0.0.dylib) == "$impl libzuptsdk.1.0.0.dylib" ]]
    [[ $(readlink sdk/build/libzuptsdk.dylib) == libzuptsdk.1.dylib ]]
    [[ $(readlink sdk/build/libzuptsdk.1.dylib) == libzuptsdk.1.0.0.dylib ]]
    cmp sdk/build/libzuptsdk.dylib sdk/build/libzuptsdk.1.0.0.dylib
done
# Darwin exports and link flags derive from the same public symbol map.
"$make_bin" -s CC=false TARGET_MACHINE=arm64-apple-darwin25.1 sdk/build/zuptsdk.exports
awk '/^        zuptsdk_/ { sub(/;/, "", $1); print "_" $1 }' sdk/zuptsdk.map > expected.exports
cmp expected.exports sdk/build/zuptsdk.exports
[[ $(wc -l < sdk/build/zuptsdk.exports) -eq 56 ]]
grep -Fxq '_zuptsdk_implementation' sdk/build/zuptsdk.exports
"$make_bin" -n CC=false TARGET_MACHINE=arm64-apple-darwin25.1 \
    RUST_TARGET= RUST_TARGET_DIR=rust/format/target -o rust-sdk rust-sdk-shared > darwin-link.log
grep -q -- '-dynamiclib' darwin-link.log
grep -q -- '-install_name,@rpath/libzuptsdk.1.dylib' darwin-link.log
grep -q -- '-force_load' darwin-link.log
grep -q -- '-exported_symbols_list' darwin-link.log
grep -q -- '-lSystem -lc -lm -liconv' darwin-link.log
if grep -Eq -- '--version-script|--whole-archive|-soname' darwin-link.log; then exit 1; fi
printf 'PASS: Linux/macOS targets, Rust/C CLI and SDK selection, Darwin exports and linker flags\n'
