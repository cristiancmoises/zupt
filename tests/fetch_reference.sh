#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
#
# Install the published ZUPT 5.2.10 x86_64 Linux executable as the independent
# wire-format oracle for differential tests. Both the signed release package
# and the executable inside it are pinned by SHA-256, so the result does not
# depend on the implementation under test. Requires network access; `make
# check` never calls this script.
set -Eeuo pipefail
umask 022
export LC_ALL=C

readonly url=https://github.com/cristiancmoises/zupt/releases/download/v5.2.10/zupt_5.2.10_amd64.deb
readonly package_sha256=3a306f6ac0c968dcb6b8a2c336dbc1d0d319ecbba83035d40b3b19e97d673f95
readonly binary_sha256=0f6581273f6534170f556a9a85a4befbce622cdcefc1ad261f8a247e3405a8ce

[[ $# == 1 ]] || { printf 'Usage: %s OUTPUT\n' "$0" >&2; exit 2; }
output=$1
case $(uname -s)/$(uname -m) in
    Linux/x86_64) ;;
    *) printf 'The 5.2.10 reference executable requires x86_64 Linux\n' >&2; exit 2 ;;
esac

digest() {
    sha256sum -- "$1" | awk '{ print $1 }'
}

if [[ -f $output && $(digest "$output") == "$binary_sha256" ]]; then
    printf 'Reference already present: %s\n' "$output"
    exit 0
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-reference.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 20 --max-time 180 --max-filesize 4194304 \
    --retry 2 --output "$work/reference.deb" "$url"
[[ $(digest "$work/reference.deb") == "$package_sha256" ]] || {
    printf 'Reference package checksum mismatch\n' >&2
    exit 1
}

mkdir "$work/root"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -x "$work/reference.deb" "$work/root"
else
    (cd "$work" && ar x reference.deb data.tar.zst)
    zstd -q -d -c "$work/data.tar.zst" | tar -x -C "$work/root" ./usr/bin/zupt
fi
[[ -f $work/root/usr/bin/zupt && ! -L $work/root/usr/bin/zupt ]] || {
    printf 'Reference package does not contain usr/bin/zupt\n' >&2
    exit 1
}
[[ $(digest "$work/root/usr/bin/zupt") == "$binary_sha256" ]] || {
    printf 'Reference executable checksum mismatch\n' >&2
    exit 1
}
mkdir -p -- "$(dirname -- "$output")"
install -m 0755 "$work/root/usr/bin/zupt" "$output.tmp"
mv -f -- "$output.tmp" "$output"
version=$("$output" --version | head -n 1)
[[ $version == 'zupt 5.2.10 (ZUPT)' ]] || {
    printf 'Unexpected reference version: %s\n' "$version" >&2
    exit 1
}
printf 'Reference installed: %s (%s)\n' "$output" "$version"
