#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

# Build the native Rust GUI package from reviewed sources. The Rust CLI is a
# separate package dependency and is built locally for integration smoke tests.

set -Eeuo pipefail
umask 022
export LC_ALL=C

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo_root"

header_version=$(awk -F'"' '/^\[/ { p = ($0 == "[package]") } p && /^version = "/ { print $2; exit }' rust/format/Cargo.toml)
version=${VERSION:-$header_version}
[[ $version == "$header_version" && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || \
    die "VERSION '$version' does not match rust/format/Cargo.toml '$header_version'"

dist_dir=${DIST_DIR:-${TMPDIR:-/tmp}/zupt-release}
mkdir -p -- "$dist_dir"
dist_dir=$(cd -- "$dist_dir" && pwd -P)
case $dist_dir/ in "$repo_root"/*) die 'DIST_DIR must be outside the repository' ;; esac
for command_name in make python3 dpkg-deb dpkg-architecture dpkg-shlibdeps gzip readelf sha256sum; do
    command -v -- "$command_name" >/dev/null 2>&1 || \
        die "required command not found: $command_name"
done
deb_arch=$(dpkg-architecture -qDEB_HOST_ARCH)
build_arch=$(dpkg-architecture -qDEB_BUILD_ARCH)
[[ $deb_arch == "$build_arch" ]] || die 'GUI DEB builder only supports native architecture builds'
[[ $deb_arch =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "invalid Debian architecture: $deb_arch"
output=$dist_dir/zupt-gui_${version}_${deb_arch}.deb
[[ ! -e $output && ! -L $output ]] || die "refusing to overwrite existing output: $output"
# The suffix requires a directory, so a substituted FIFO cannot block this open.
exec {dist_fd}<"$dist_dir/."
python3 scripts/publish-package.py --check-directory "$dist_fd" "$dist_dir"

jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '1')}
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-gui-deb.XXXXXXXX")
stage=$work/stage
extract=$work/extract
cleanup() {
    make -C "$repo_root" clean >/dev/null 2>&1 || true
    chmod -R u+rwX "$work" 2>/dev/null || true
    rm -rf -- "$work"
    exec {dist_fd}<&-
}
trap cleanup EXIT HUP INT TERM

printf '[GUI deb] validating source-only CLI dependency %s\n' "$version"
make clean
make -j"$jobs" V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0
make V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0 check
compat_cli_version=$(./zupt version) || die 'CLI version command failed'
grep -Fq -- "zupt $version" <<<"$compat_cli_version" || \
    die 'CLI version check failed'
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make rust
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make gui
cli=$repo_root/build/rust/release/zupt
binary=$repo_root/build/rust/release/zupt-gui
[[ -x $cli && -x $binary ]] || die 'Rust GUI/CLI release binaries are missing'
rust_cli_version=$("$cli" version) || die 'Rust CLI version command failed'
grep -Fq -- 'Implementation: Rust' <<<"$rust_cli_version" || \
    die 'selected CLI is not the Rust implementation'
ZUPT_BIN=$cli QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$binary" --selftest || die 'native GUI self-test failed'
readelf -h "$binary" >/dev/null || die 'GUI executable is not a valid ELF binary'
mkdir -p -- "$work/debian"
printf 'Source: zupt-gui\nPackage: zupt-gui\n' >"$work/debian/control"
shlib_record=$(cd -- "$work" && dpkg-shlibdeps -O -e"$binary") || \
    die 'could not resolve GUI shared-library dependencies'
shlib_deps=${shlib_record#shlibs:Depends=}
[[ $shlib_deps != "$shlib_record" && -n $shlib_deps ]] || die 'GUI shared-library dependency list is empty'

mkdir -p -- "$stage"
bash gui/install.sh --destdir "$stage" --prefix /usr
[[ ! -e $stage/usr/bin/vaptvupt-gui ]] || die 'legacy vaptvupt-gui alias must not be packaged'

install -d -- "$stage/usr/share/doc/zupt-gui" "$stage/DEBIAN"
install -m 0644 -- gui/README.md "$stage/usr/share/doc/zupt-gui/README.md"
install -m 0644 -- README.pt-BR.md DOCUMENTACAO.pt-BR.md \
    "$stage/usr/share/doc/zupt-gui/"
gzip -9n -c CHANGELOG.md >"$stage/usr/share/doc/zupt-gui/changelog.gz"
install -m 0644 -- LICENSE-AGPL-3.0 "$stage/usr/share/doc/zupt-gui/copyright"
gzip -9n -- "$stage/usr/share/man/man1/zupt-gui.1"

installed_kib=$(du -sk "$stage/usr" | awk '{print $1}')
# dpkg-shlibdeps sees ELF links, not QML modules loaded by the engine.
qml_runtime_deps='qt6-qpa-plugins, qt6-image-formats-plugins, qml6-module-qtmultimedia, qml6-module-qtqml, qml6-module-qtqml-models, qml6-module-qtqml-workerscript,
 qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-dialogs, qml6-module-qtquick-layouts, qml6-module-qtquick-templates, qml6-module-qtquick-window'
cat >"$stage/DEBIAN/control" <<EOF
Package: zupt-gui
Version: $version
Section: utils
Priority: optional
Architecture: $deb_arch
Depends: $shlib_deps,
 $qml_runtime_deps,
 zupt (= $version)
Installed-Size: $installed_kib
Maintainer: Cristian Cezar Moisés <sac@securityops.co>
Homepage: https://github.com/cristiancmoises/zupt
Description: native Qt graphical interface for the ZUPT backup utility
 The Rust GUI creates, inspects, verifies, and extracts .zupt archives through
 the separately packaged zupt command. Runtime Qt Quick modules are required.
EOF

forbidden=$(find "$stage" -type f \( \
    -name '*.o' -o -name '*.obj' -o -name '*.a' -o -name '*.so' -o \
    -name '*.so.*' -o -name '*.dll' -o -name '*.dylib' -o -name '*.exe' \
    \) ! -path "$stage/usr/bin/zupt-gui" -print)
[[ -z $forbidden ]] || { printf '%s\n' "$forbidden" >&2; die 'compiled artifact in GUI package'; }

package_tmp=$work/$(basename -- "$output")
source_epoch=${SOURCE_DATE_EPOCH:-$(sed -n '1p' .source-date-epoch 2>/dev/null || true)}
[[ $source_epoch =~ ^[0-9]+$ ]] || die 'SOURCE_DATE_EPOCH is not available'
SOURCE_DATE_EPOCH=$source_epoch dpkg-deb -Zxz --build --root-owner-group \
    "$stage" "$package_tmp" >/dev/null
dpkg-deb --info "$package_tmp" >/dev/null
dpkg-deb --contents "$package_tmp" >"$work/contents.txt"
grep -q './usr/bin/zupt-gui' "$work/contents.txt" || die 'GUI launcher missing from .deb'
if grep -Eq '(/usr/bin/vaptvupt-gui|\.(o|obj|a|so|so\.[^/]+|dll|dylib|exe)$)' "$work/contents.txt"; then
    cat "$work/contents.txt" >&2
    die 'forbidden compatibility alias or compiled artifact in .deb'
fi

mkdir -p -- "$extract"
dpkg-deb --extract "$package_tmp" "$extract"
python3 scripts/check-installed-docs.py "$repo_root" "$extract" zupt-gui
installed_binary=$extract/usr/bin/zupt-gui
[[ -x $installed_binary ]] || die 'installed GUI binary is missing or not executable'
readelf -h "$installed_binary" >/dev/null || die 'installed GUI payload is not ELF'
ZUPT_BIN=$cli QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$installed_binary" --selftest || die 'installed GUI/CLI integration check failed'

python3 scripts/publish-package.py "$dist_fd" "$dist_dir" "$package_tmp"
printf 'PASS: built and content-validated %s\n' "$output"
