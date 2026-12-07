#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

set -Eeuo pipefail

umask 022
export LC_ALL=C

die() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo_root"

header_version=$(awk -F'"' '/^\[/ { p = ($0 == "[package]") } p && /^version = "/ { print $2; exit }' rust/format/Cargo.toml)
version=${VERSION:-$header_version}
[[ -n $version && $version == "$header_version" ]] || \
    die "VERSION '$version' does not match rust/format/Cargo.toml '$header_version'"
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid package version: $version"

spec=packaging/opensuse/zupt.spec
[[ -f $spec ]] || die "spec file not found: $spec"
spec_version=$(sed -n 's/^Version:[[:space:]]*//p' "$spec" | head -n 1)
[[ $spec_version == "$version" ]] || die "spec version '$spec_version' does not match '$version'"

dist_dir=${DIST_DIR:-${TMPDIR:-/tmp}/zupt-release}
mkdir -p -- "$dist_dir"
dist_dir=$(cd -- "$dist_dir" && pwd -P)

for command_name in make python3 git rpmbuild rpm rpm2cpio cpio date readelf sha256sum tar; do
    command -v -- "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
done
# The suffix requires a directory, so a substituted FIFO cannot block this open.
exec {dist_fd}<"$dist_dir/."
python3 scripts/publish-package.py --check-directory "$dist_fd" "$dist_dir"

work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-rpm.XXXXXXXX")
top=$work/rpmbuild
extract=$work/extract
mkdir -p -- "$top/BUILD" "$top/BUILDROOT" "$top/RPMS" "$top/SOURCES" \
    "$top/SPECS" "$top/SRPMS" "$extract"

cleanup() {
    chmod -R u+rwX "$work" 2>/dev/null || true
    rm -rf -- "$work"
    exec {dist_fd}<&-
}
trap cleanup EXIT HUP INT TERM

source_tar=$top/SOURCES/zupt-${version}.tar.gz
printf '[rpm] creating audited source archive for ZUPT %s\n' "$version"
make DIST_TARBALL="$source_tar" WITH_SDK=0 WITH_PQBOX=0 dist
archive_version=$(tar -xOf "$source_tar" "zupt-${version}/rust/format/Cargo.toml" | \
    awk -F'"' '/^\[/ { p = ($0 == "[package]") } p && /^version = "/ { print $2; exit }')
[[ $archive_version == "$version" ]] || die "source archive version is '$archive_version', expected '$version'"

install -m 0644 "$spec" "$top/SPECS/zupt.spec"
# OBS converts zupt.changes into RPM changelog metadata.  Standalone
# rpmbuild does not, so add an equivalent release entry only to the temporary
# spec used for this release artifact.
changelog_sections=$(grep -Ec '^%changelog[[:space:]]*$' "$top/SPECS/zupt.spec" || true)
[[ $changelog_sections -eq 1 ]] || \
    die "expected exactly one %changelog section, found $changelog_sections"
source_epoch=${SOURCE_DATE_EPOCH:-$(sed -n '1p' .source-date-epoch 2>/dev/null || true)}
[[ $source_epoch =~ ^[0-9]+$ ]] || die 'SOURCE_DATE_EPOCH is not available'
changelog_date=$(date -u --date="@$source_epoch" '+%a %b %d %Y')
cat >> "$top/SPECS/zupt.spec" <<EOF

* $changelog_date Cristian Cezar Moisés <sac@securityops.co> - $version-0
- Build the release package from audited source with optional SDK and PQBOX
  features disabled.
EOF
rpmbuild --define "_topdir $top" -ba "$top/SPECS/zupt.spec"

find "$top/RPMS" -type f -name "zupt-${version}-*.rpm" \
    ! -name '*-debuginfo-*' ! -name '*-debugsource-*' -print | sort > "$work/main-rpms.txt"
mapfile -t main_rpms < "$work/main-rpms.txt"
[[ ${#main_rpms[@]} -eq 1 ]] || die "expected one main RPM, found ${#main_rpms[@]}"
main_rpm=${main_rpms[0]}

find "$top/SRPMS" -type f -name "zupt-${version}-*.src.rpm" -print | sort > "$work/source-rpms.txt"
mapfile -t source_rpms < "$work/source-rpms.txt"
[[ ${#source_rpms[@]} -eq 1 ]] || die "expected one source RPM, found ${#source_rpms[@]}"
source_rpm=${source_rpms[0]}

metadata=$(rpm -qp --qf '%{NAME}' "$main_rpm")
[[ $metadata == zupt ]] || \
    die 'binary RPM name metadata is not zupt'
metadata=$(rpm -qp --qf '%{VERSION}' "$main_rpm")
[[ $metadata == "$version" ]] || \
    die 'binary RPM version metadata does not match the release'
metadata=$(rpm -qp --qf '%{RELEASE}' "$main_rpm")
[[ $metadata == 0 ]] || \
    die 'binary RPM release metadata is not 0'
metadata=$(rpm -qp --qf '%{SOURCEPACKAGE}' "$main_rpm")
[[ $metadata == '(none)' ]] || \
    die 'binary RPM is marked as a source package'
metadata=$(rpm -qp --qf '%{SOURCERPM}' "$main_rpm")
[[ $metadata == "$(basename -- "$source_rpm")" ]] || \
    die 'binary RPM does not reference the matching source RPM'
metadata=$(rpm -qp --qf '%{NAME}' "$source_rpm")
[[ $metadata == zupt ]] || \
    die 'source RPM name metadata is not zupt'
metadata=$(rpm -qp --qf '%{VERSION}' "$source_rpm")
[[ $metadata == "$version" ]] || \
    die 'source RPM version metadata does not match the release'
metadata=$(rpm -qp --qf '%{RELEASE}' "$source_rpm")
[[ $metadata == 0 ]] || \
    die 'source RPM release metadata is not 0'
metadata=$(rpm -qp --qf '%{SOURCEPACKAGE}' "$source_rpm")
[[ $metadata == 1 ]] || \
    die 'source RPM is not marked as a source package'
metadata=$(rpm -qp --qf '%{SOURCERPM}' "$source_rpm")
[[ $metadata == '(none)' ]] || \
    die 'source RPM unexpectedly references another source RPM'
rpm -qpl "$source_rpm" | sort > "$work/source-members.txt"
mapfile -t source_members < "$work/source-members.txt"
expected_source_members=("zupt-${version}.tar.gz" zupt.spec)
[[ ${#source_members[@]} -eq 2 && \
    ${source_members[*]} == "${expected_source_members[*]}" ]] || \
    die 'source RPM payload is not the exact Source0/spec pair'

rpm -qpi "$main_rpm" >/dev/null
rpm -qpl "$main_rpm" > "$work/contents.txt"
if grep -Eq '(^/usr/bin/vaptvupt$|\.(o|obj|a|so|so\.[^/]+|dll|dylib)$)' "$work/contents.txt"; then
    cat "$work/contents.txt" >&2
    die 'forbidden alias or compiled library/object found in RPM contents'
fi
if grep -q '^/usr/local/' "$work/contents.txt"; then
    cat "$work/contents.txt" >&2
    die 'RPM contains files below /usr/local'
fi

(cd -- "$extract" && rpm2cpio "$main_rpm" | cpio -idm --quiet)
python3 scripts/check-installed-docs.py "$repo_root" "$extract" zupt
binary=$extract/usr/bin/zupt
[[ -x $binary ]] || die 'RPM does not contain executable /usr/bin/zupt'
elf_header=$(readelf -h "$binary")
if ! grep -Eq 'Type:[[:space:]]+DYN' <<< "$elf_header"; then
    die 'RPM executable is not a position-independent executable (PIE)'
fi
program_headers=$(readelf -W -l "$binary")
if ! grep -q 'GNU_RELRO' <<< "$program_headers"; then
    die 'RPM executable lacks a GNU_RELRO segment'
fi
stack_segment=$(grep 'GNU_STACK' <<< "$program_headers") || \
    die 'RPM executable has a missing or executable GNU_STACK segment'
[[ -n $stack_segment && $stack_segment != *RWE* ]] || \
    die 'RPM executable has a missing or executable GNU_STACK segment'
dynamic_section=$(readelf -d "$binary")
if grep -Eq '(RPATH|RUNPATH)' <<< "$dynamic_section"; then
    grep -E '(RPATH|RUNPATH)' <<< "$dynamic_section" >&2
    die 'RPM executable contains RPATH/RUNPATH'
fi
if grep -Eqi '(vendor/|libvuptsdk|libpqvaptvupt)' <<< "$dynamic_section"; then
    die 'RPM executable references a vendored optional library'
fi
bash scripts/test-installed-zupt.sh "$binary"

artifacts=("$main_rpm" "$source_rpm")
python3 scripts/publish-package.py "$dist_fd" "$dist_dir" "${artifacts[@]}"

printf 'PASS: built and extracted-package-tested %s\n' "$dist_dir/$(basename -- "$main_rpm")"
printf 'PASS: built source RPM %s\n' "$dist_dir/$(basename -- "$source_rpm")"
