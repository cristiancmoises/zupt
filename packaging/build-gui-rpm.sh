#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

# Build a native Rust GUI RPM and source RPM. Build the latter from a curated,
# checksummed offline source closure; never seed it with a prebuilt executable.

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

for command_name in make python3 rpmbuild rpm rpm2cpio cpio tar sha256sum readelf; do
    command -v -- "$command_name" >/dev/null 2>&1 || \
        die "required command not found: $command_name"
done
# The suffix requires a directory, so a substituted FIFO cannot block this open.
exec {dist_fd}<"$dist_dir/."
python3 scripts/publish-package.py --check-directory "$dist_fd" "$dist_dir"

jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '1')}
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-gui-rpm.XXXXXXXX")
top=$work/rpmbuild
tree=$work/zupt-gui-$version
extract=$work/extract
mkdir -p -- "$top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "$tree" "$extract"
cleanup() {
    make -C "$repo_root" clean >/dev/null 2>&1 || true
    chmod -R u+rwX "$work" 2>/dev/null || true
    rm -rf -- "$work"
    exec {dist_fd}<&-
}
trap cleanup EXIT HUP INT TERM

printf '[GUI rpm] validating source-only CLI dependency %s\n' "$version"
make clean
make -j"$jobs" V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0
make V=1 WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0 check
compat_cli_version=$(./zupt version) || die 'CLI version command failed'
grep -Fq -- "zupt $version" <<<"$compat_cli_version" || \
    die 'CLI version check failed'
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make rust
RUSTUP_TOOLCHAIN=1.93.0 CARGO_NET_OFFLINE=true make gui
cli=$repo_root/build/rust/release/zupt
gui=$repo_root/build/rust/release/zupt-gui
[[ -x $cli && -x $gui ]] || die 'Rust GUI/CLI release binaries are missing'
rust_cli_version=$("$cli" version) || die 'Rust CLI version command failed'
grep -Fq -- 'Implementation: Rust' <<<"$rust_cli_version" || \
    die 'selected CLI is not the Rust implementation'
ZUPT_BIN=$cli QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$gui" --selftest || die 'native GUI self-test failed'
readelf -h "$gui" >/dev/null || die 'GUI executable is not a valid ELF binary'

# The shared source manifest verifies every GUI Rust input and vendored crate
# checksum. Extra paths here are only installer, documentation, and notices.
python3 scripts/gui-source-files.py --root "$repo_root" >"$work/gui-source-files.txt" || \
    die 'GUI source closure validation failed'
while IFS= read -r path; do
    [[ -n $path && $path != /* && $path != *'..'* && -f $repo_root/$path ]] || \
        die "invalid GUI source closure path: $path"
    case $path in
        build/*|target/*|rust/target/*|rust/gui/target/*|rust/gui/build/*| \
        *.o|*.obj|*.a|*.so|*.so.*|*.dll|*.dylib|*.exe) \
            die "generated binary is forbidden in GUI source closure: $path" ;;
    esac
    cp -a --parents -- "$path" "$tree/"
done <"$work/gui-source-files.txt"
for path in \
    gui/install.sh gui/packaging/zupt-gui.desktop gui/assets/zupt-icon.png \
    gui/assets/README.md gui/LICENSE-GUI gui/README.md doc/zupt-gui.1 \
    scripts/install-rust-licenses.sh LICENSE LICENSE-AGPL-3.0 \
    README.pt-BR.md DOCUMENTACAO.pt-BR.md docs/USER_GUIDE.md \
    docs/GUIA_USUARIO.pt-BR.md SECURITY.md DISTRIBUTION.md AUDIT.md \
    docs/images/vault-{gallery,gif,webp,mp4,webm}.png \
    INSTALL.md THREAT_MODEL.md; do
    [[ -f $path ]] || die "required GUI packaging source is missing: $path"
    cp -a --parents -- "$path" "$tree/"
done
[[ ! -e $tree/build && ! -e $tree/target ]] || die 'generated build output entered GUI source tree'

source_epoch=${SOURCE_DATE_EPOCH:-$(sed -n '1p' .source-date-epoch 2>/dev/null || true)}
[[ $source_epoch =~ ^[0-9]+$ ]] || die 'SOURCE_DATE_EPOCH is not available'
source_tar=$top/SOURCES/zupt-gui-$version.tar.gz
tar --sort=name --mtime="@$source_epoch" --owner=0 --group=0 --numeric-owner \
    -czf "$source_tar" -C "$work" "zupt-gui-$version"
tar -tzf "$source_tar" >"$work/source-tar-members.txt"
if grep -Eq '^zupt-gui-[^/]+/(target|build)/|^zupt-gui-[^/]+/rust/(target|build|gui/(target|build))/' \
    "$work/source-tar-members.txt" || grep -Eq '\.(o|obj|a|so|so\.[^/]+|dll|dylib|exe)$' \
    "$work/source-tar-members.txt"; then
    die 'generated binary or target directory entered GUI source RPM'
fi

cat >"$top/SPECS/zupt-gui.spec" <<'EOF'
Name:           zupt-gui
Version:        @VERSION@
Release:        1
Summary:        Native Qt GUI for the ZUPT backup utility
License:        AGPL-3.0-or-later AND Apache-2.0 AND BSD-1-Clause AND BSD-3-Clause AND MIT AND Unicode-3.0 AND Unlicense
URL:            https://github.com/cristiancmoises/zupt
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  rust >= 1.93
BuildRequires:  cargo >= 1.93
BuildRequires:  qt6-qtbase-devel
BuildRequires:  qt6-qtdeclarative-devel
BuildRequires:  qt6-qtmultimedia-devel
BuildRequires:  qt6-qtimageformats
BuildRequires:  qt6qml(QtQuick.Controls)
BuildRequires:  make
Requires:       qt6-qtbase-gui
Requires:       qt6-qtdeclarative
Requires:       qt6-qtmultimedia
Requires:       qt6-qtimageformats
Requires:       qt6qml(QtQuick.Controls)
Requires:       zupt = %{version}

%description
The native Qt GUI creates, inspects, verifies, and extracts .zupt archives
through the separately packaged Rust zupt command. Qt Quick runtime modules
are required on the host.

%prep
%autosetup

%build
# rust-cpp stores metadata in the generated C++ object for cpp_macros to read.
# Its cc crate processes CXXFLAGS after configured flags, so Fedora's exported
# -flto=auto would override cpp_build's earlier -fno-lto. Keep every RPM flag
# and append the required opt-out only to these native bridge compilations.
CXXFLAGS="${CXXFLAGS:-} -fno-lto" cargo build --locked --offline --features desktop --release \
    --manifest-path rust/gui/Cargo.toml

%check
export PATH="$(qmake6 -query QT_INSTALL_BINS):$PATH"
CXXFLAGS="${CXXFLAGS:-} -fno-lto" cargo test --locked --offline --features desktop --all-targets \
    --manifest-path rust/gui/Cargo.toml
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    qmltestrunner -input rust/gui/tests/qml
version_output=$(QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    rust/gui/target/release/zupt-gui --version) || {
    echo 'GUI version command failed' >&2
    exit 1
}
case $version_output in
    *"zupt-gui @VERSION@"*) ;;
    *) echo 'GUI version check failed' >&2; exit 1 ;;
esac

%install
install -Dm0755 rust/gui/target/release/zupt-gui %{buildroot}%{_bindir}/zupt-gui
install -Dm0644 gui/packaging/zupt-gui.desktop %{buildroot}%{_datadir}/applications/zupt-gui.desktop
install -Dm0644 gui/assets/zupt-icon.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/zupt-gui.png
install -Dm0644 doc/zupt-gui.1 %{buildroot}%{_mandir}/man1/zupt-gui.1
install -Dm0644 LICENSE %{buildroot}%{_datadir}/licenses/zupt-gui/LICENSE
install -Dm0644 LICENSE-AGPL-3.0 %{buildroot}%{_datadir}/licenses/zupt-gui/LICENSE-AGPL-3.0
install -Dm0644 gui/LICENSE-GUI %{buildroot}%{_datadir}/licenses/zupt-gui/LICENSE-GUI
install -Dm0644 gui/assets/README.md %{buildroot}%{_datadir}/licenses/zupt-gui/ASSET-PROVENANCE.md
bash scripts/install-rust-licenses.sh --gui \
    %{buildroot}%{_datadir}/licenses/zupt-gui/rust-vendor
install -Dm0644 gui/README.md %{buildroot}%{_datadir}/doc/zupt-gui/README.md
install -d %{buildroot}%{_datadir}/doc/zupt-gui/docs
install -m0644 README.pt-BR.md DOCUMENTACAO.pt-BR.md SECURITY.md \
    DISTRIBUTION.md AUDIT.md INSTALL.md THREAT_MODEL.md \
    %{buildroot}%{_datadir}/doc/zupt-gui/
install -m0644 docs/USER_GUIDE.md docs/GUIA_USUARIO.pt-BR.md \
    %{buildroot}%{_datadir}/doc/zupt-gui/docs/
install -d %{buildroot}%{_datadir}/doc/zupt-gui/docs/images
install -m0644 docs/images/vault-gallery.png docs/images/vault-gif.png docs/images/vault-webp.png docs/images/vault-mp4.png docs/images/vault-webm.png \
    %{buildroot}%{_datadir}/doc/zupt-gui/docs/images/

%files
%license %{_datadir}/licenses/zupt-gui/LICENSE
%license %{_datadir}/licenses/zupt-gui/LICENSE-AGPL-3.0
%license %{_datadir}/licenses/zupt-gui/LICENSE-GUI
%doc %{_datadir}/licenses/zupt-gui/ASSET-PROVENANCE.md
%license %{_datadir}/licenses/zupt-gui/rust-vendor/*/*
%doc %{_datadir}/doc/zupt-gui
%{_bindir}/zupt-gui
%{_datadir}/applications/zupt-gui.desktop
%{_datadir}/icons/hicolor/256x256/apps/zupt-gui.png
%{_mandir}/man1/zupt-gui.1*

%changelog
* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - @VERSION@-1
- Package the integrated GUI under its restored ZUPT identity.
- Require the separately built source-only baseline CLI package.
EOF
sed -i "s/@VERSION@/$version/g" "$top/SPECS/zupt-gui.spec"

rpmbuild --define "_topdir $top" -ba "$top/SPECS/zupt-gui.spec"

find "$top/RPMS" -type f -name "zupt-gui-$version-*.rpm" -print | sort > "$work/main-rpms.txt"
mapfile -t main_rpms < "$work/main-rpms.txt"
find "$top/SRPMS" -type f -name "zupt-gui-$version-*.src.rpm" -print | sort > "$work/source-rpms.txt"
mapfile -t source_rpms < "$work/source-rpms.txt"
[[ ${#main_rpms[@]} -eq 1 ]] || die "expected one GUI RPM, found ${#main_rpms[@]}"
[[ ${#source_rpms[@]} -eq 1 ]] || die "expected one GUI source RPM, found ${#source_rpms[@]}"

main_rpm=${main_rpms[0]}
source_rpm=${source_rpms[0]}
metadata=$(rpm -qp --qf '%{NAME}' "$main_rpm")
[[ $metadata == zupt-gui ]] || \
    die 'GUI binary RPM name metadata is not zupt-gui'
metadata=$(rpm -qp --qf '%{VERSION}' "$main_rpm")
[[ $metadata == "$version" ]] || \
    die 'GUI binary RPM version metadata does not match the release'
metadata=$(rpm -qp --qf '%{ARCH}' "$main_rpm")
expected_arch=$(rpm --eval '%{_arch}')
[[ $metadata == "$expected_arch" ]] || \
    die "GUI binary RPM architecture '$metadata' differs from native '$expected_arch'"
metadata=$(rpm -qp --qf '%{RELEASE}' "$main_rpm")
[[ $metadata == 1 ]] || \
    die 'GUI binary RPM release metadata is not 1'
metadata=$(rpm -qp --qf '%{SOURCEPACKAGE}' "$main_rpm")
[[ $metadata == '(none)' ]] || \
    die 'GUI binary RPM is marked as a source package'
metadata=$(rpm -qp --qf '%{SOURCERPM}' "$main_rpm")
[[ $metadata == "$(basename -- "$source_rpm")" ]] || \
    die 'GUI binary RPM does not reference the matching source RPM'
metadata=$(rpm -qp --qf '%{NAME}' "$source_rpm")
[[ $metadata == zupt-gui ]] || \
    die 'GUI source RPM name metadata is not zupt-gui'
metadata=$(rpm -qp --qf '%{VERSION}' "$source_rpm")
[[ $metadata == "$version" ]] || \
    die 'GUI source RPM version metadata does not match the release'
metadata=$(rpm -qp --qf '%{RELEASE}' "$source_rpm")
[[ $metadata == 1 ]] || \
    die 'GUI source RPM release metadata is not 1'
metadata=$(rpm -qp --qf '%{SOURCEPACKAGE}' "$source_rpm")
[[ $metadata == 1 ]] || \
    die 'GUI source RPM is not marked as a source package'
metadata=$(rpm -qp --qf '%{SOURCERPM}' "$source_rpm")
[[ $metadata == '(none)' ]] || \
    die 'GUI source RPM unexpectedly references another source RPM'
rpm -qpl "$source_rpm" | sort > "$work/source-members.txt"
mapfile -t source_members < "$work/source-members.txt"
expected_source_members=("zupt-gui-${version}.tar.gz" zupt-gui.spec)
[[ ${#source_members[@]} -eq 2 && \
    ${source_members[*]} == "${expected_source_members[*]}" ]] || \
    die 'GUI source RPM payload is not the exact Source0/spec pair'

rpm -qpl "$main_rpm" >"$work/contents.txt"
grep -q '^/usr/bin/zupt-gui$' "$work/contents.txt" || die 'GUI executable missing from RPM'
if grep -Eq '(^/usr/bin/vaptvupt-gui$|\.(o|obj|a|so|so\.[^/]+|dll|dylib|exe)$)' "$work/contents.txt"; then
    cat "$work/contents.txt" >&2
    die 'forbidden compatibility alias or compiled artifact in GUI RPM'
fi
(cd -- "$extract" && rpm2cpio "$main_rpm" | cpio -idm --quiet)
python3 scripts/check-installed-docs.py "$repo_root" "$extract" zupt-gui
installed_gui=$extract/usr/bin/zupt-gui
[[ -x $installed_gui ]] || die 'installed GUI executable is missing'
readelf -h "$installed_gui" >/dev/null || die 'installed GUI payload is not ELF'
ZUPT_BIN=$cli QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    "$installed_gui" --selftest || die 'installed GUI/CLI integration check failed'

python3 scripts/publish-package.py "$dist_fd" "$dist_dir" "$main_rpm" "$source_rpm"
printf 'PASS: built and content-validated GUI RPM and source RPM in %s\n' "$dist_dir"
