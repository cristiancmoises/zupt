#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

# Build a dependency-light, architecture-native AppImage. The Rust GUI and CLI
# are bundled; Qt 6 runtime libraries and QML modules remain host requirements.

set -Eeuo pipefail
umask 022
export LC_ALL=C

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

[[ $(uname -s) == Linux ]] || die 'AppImage packages must be built on Linux'
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo_root"
header_version=$(awk -F'"' '/^\[/ { p = ($0 == "[package]") } p && /^version = "/ { print $2; exit }' rust/format/Cargo.toml)
version=${VERSION:-$header_version}
[[ $version == "$header_version" && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || \
    die "VERSION '$version' does not match rust/format/Cargo.toml '$header_version'"

case $(uname -m) in
    x86_64|amd64) native_arch=x86_64 ;;
    aarch64|arm64) native_arch=aarch64 ;;
    *) die "unsupported native AppImage architecture: $(uname -m)" ;;
esac
case ${ARCH:-$native_arch} in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "unsupported AppImage architecture: ${ARCH:-$native_arch}" ;;
esac
[[ $arch == "$native_arch" ]] || \
    die "ARCH=$arch does not match the native build architecture $native_arch"

dist_dir=${DIST_DIR:-${TMPDIR:-/tmp}/zupt-release}
mkdir -p -- "$dist_dir"
dist_dir=$(cd -- "$dist_dir" && pwd -P)
case $dist_dir/ in "$repo_root"/*) die 'DIST_DIR must be outside the repository' ;; esac
output=$dist_dir/ZUPT-GUI-$version-linux-$arch.AppImage
[[ ! -e $output && ! -L $output ]] || die "refusing to overwrite existing output: $output"
exec {dist_fd}<"$dist_dir/."
python3 scripts/publish-package.py --check-directory "$dist_fd" "$dist_dir"

appimagetool=${APPIMAGETOOL:-appimagetool}
appimagetool=$(command -v -- "$appimagetool" 2>/dev/null || true)
[[ -n $appimagetool ]] || die 'appimagetool not found; no network fallback is performed'
runtime_file=${APPIMAGE_RUNTIME_FILE:-}
[[ -n $runtime_file && -s $runtime_file ]] || \
    die 'set APPIMAGE_RUNTIME_FILE to a non-empty verified local type-2 runtime'
runtime_file=$(cd -- "$(dirname -- "$runtime_file")" && pwd -P)/$(basename -- "$runtime_file")
runtime_compliance_file=${APPIMAGE_RUNTIME_COMPLIANCE_FILE:-}
[[ -n $runtime_compliance_file && -s $runtime_compliance_file ]] || \
    die 'set APPIMAGE_RUNTIME_COMPLIANCE_FILE to the audited runtime license/source-compliance notice'
runtime_compliance_file=$(cd -- "$(dirname -- "$runtime_compliance_file")" && pwd -P)/$(basename -- "$runtime_compliance_file")

for command_name in make python3 readelf file sha256sum; do
    command -v -- "$command_name" >/dev/null 2>&1 || \
        die "required command not found: $command_name"
done

jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '1')}
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-gui-appimage.XXXXXXXX")
appdir=$work/ZUPT-GUI.AppDir
image_tmp=$work/$(basename -- "$output")
cleanup() {
    make -C "$repo_root" clean >/dev/null 2>&1 || true
    chmod -R u+rwX "$work" 2>/dev/null || true
    rm -rf -- "$work"
    exec {dist_fd}<&-
}
trap cleanup EXIT HUP INT TERM

make clean
make -j"$jobs" V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0
make V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0 check
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make rust
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make gui
cli=$repo_root/build/rust/release/zupt
gui=$repo_root/build/rust/release/zupt-gui
[[ -x $cli ]] || die 'source-built Rust CLI is missing'
[[ -x $gui ]] || die 'source-built Rust GUI is missing'
rust_cli_version=$("$cli" version) || die 'Rust CLI version command failed'
grep -Fq -- 'Implementation: Rust' <<<"$rust_cli_version" || \
    die 'selected CLI is not the Rust implementation'
ZUPT_BIN=$cli QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$gui" --selftest || die 'native GUI self-test failed'
readelf -h "$cli" >/dev/null || die 'Rust CLI is not a valid ELF binary'
readelf -h "$gui" >/dev/null || die 'Rust GUI is not a valid ELF binary'
if readelf -d "$cli" 2>/dev/null | grep -Eq '(RPATH|RUNPATH|libvuptsdk|libpqvaptvupt|vendor/)'; then
    readelf -d "$cli" >&2
    die 'CLI has RPATH/RUNPATH or an optional-library reference'
fi
install -Dm0755 -- "$cli" "$appdir/usr/bin/zupt"
install -Dm0755 -- "$gui" "$appdir/usr/bin/zupt-gui.bin"

install -Dm0644 gui/assets/zupt-icon.png \
    "$appdir/usr/share/icons/hicolor/256x256/apps/zupt-gui.png"
install -Dm0644 gui/packaging/zupt-gui.desktop \
    "$appdir/usr/share/applications/zupt-gui.desktop"
install -d "$appdir/usr/share/licenses/zupt"
install -m 0644 LICENSE LICENSE-AGPL-3.0 LICENSE-GPL-3.0 \
    LICENSE-BSD-2-Clause LICENSE-BSD-3-Clause LICENSE-CC0-1.0 NOTICE \
    THIRD-PARTY-NOTICES.md "$appdir/usr/share/licenses/zupt/"
install -d "$appdir/usr/share/licenses/zupt-gui"
install -m 0644 LICENSE-AGPL-3.0 \
    "$appdir/usr/share/licenses/zupt-gui/LICENSE-AGPL-3.0"
bash scripts/install-rust-licenses.sh --gui \
    "$appdir/usr/share/licenses/zupt-gui/rust-vendor"
install -m 0644 gui/LICENSE-GUI \
    "$appdir/usr/share/licenses/zupt-gui/LICENSE-GUI"
install -m 0644 gui/assets/README.md \
    "$appdir/usr/share/licenses/zupt-gui/ASSET-PROVENANCE.md"
install -Dm0644 "$runtime_compliance_file" \
    "$appdir/usr/share/licenses/zupt/AppImage-runtime-compliance.txt"
cp -- "$appdir/usr/share/icons/hicolor/256x256/apps/zupt-gui.png" \
    "$appdir/zupt-gui.png"

cat >"$appdir/usr/bin/zupt-gui" <<'WRAP'
#!/bin/sh
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
export ZUPT_BIN="$here/zupt"
exec "$here/zupt-gui.bin" "$@"
WRAP
chmod 0755 "$appdir/usr/bin/zupt-gui"
cat >"$appdir/AppRun" <<'APPRUN'
#!/bin/sh
appdir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec "$appdir/usr/bin/zupt-gui" "$@"
APPRUN
chmod 0755 "$appdir/AppRun"
cp -- "$appdir/usr/share/applications/zupt-gui.desktop" "$appdir/"

forbidden=$(find "$appdir" -type f \( \
    -name '*.o' -o -name '*.obj' -o -name '*.a' -o -name '*.so' -o \
    -name '*.so.*' -o -name '*.dll' -o -name '*.dylib' \
    \) ! -path "$appdir/usr/bin/zupt" ! -path "$appdir/usr/bin/zupt-gui.bin" -print)
[[ -z $forbidden ]] || { printf '%s\n' "$forbidden" >&2; die 'compiled library/object in AppDir'; }

appdir_version=$(QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$appdir/AppRun" --version) || die 'AppDir GUI version command failed'
grep -Fq -- "zupt-gui $version" <<<"$appdir_version" || \
    die 'AppDir GUI/CLI integration check failed'
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software "$appdir/AppRun" --selftest || \
    die 'AppDir GUI self-test failed'
export ARCH=$arch APPIMAGE_EXTRACT_AND_RUN=1
"$appimagetool" --runtime-file "$runtime_file" "$appdir" "$image_tmp"
chmod 0755 "$image_tmp"
file "$image_tmp" | grep -q ELF || die 'generated AppImage does not have ELF magic'
image_version=$(QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$image_tmp" --version) || die 'generated AppImage version command failed'
grep -Fq -- "zupt-gui $version" <<<"$image_version" || \
    die 'generated AppImage execution check failed'
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software "$image_tmp" --selftest || \
    die 'generated AppImage GUI self-test failed'

python3 scripts/publish-package.py --executable "$dist_fd" "$dist_dir" "$image_tmp"
sha256sum "$output"
printf 'PASS: built and execution-tested %s\n' "$output"
