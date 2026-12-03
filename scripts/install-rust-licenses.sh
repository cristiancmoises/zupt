#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve bundled Rust dependency notices in installed CLI and SDK packages.
set -euo pipefail

uninstall=0
if [[ ${1:-} == --uninstall ]]; then
    uninstall=1
    shift
fi
if [[ $# != 1 || -z $1 ]]; then
    printf 'usage: %s [--uninstall] LICENSE_DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
destination=$1
shopt -s nullglob
packages=("$root"/rust/vendor/*/Cargo.toml)
(( ${#packages[@]} > 0 )) || { printf 'No bundled Rust manifests found\n' >&2; exit 1; }

# Validate the complete input before creating an incomplete notice tree.
for manifest in "${packages[@]}"; do
    package=${manifest%/Cargo.toml}
    licenses=("$package"/LICENSE* "$package"/COPYING*)
    (( ${#licenses[@]} > 0 )) || {
        printf 'Missing bundled license: %s\n' "${package##*/}" >&2
        exit 1
    }
done

for manifest in "${packages[@]}"; do
    package=${manifest%/Cargo.toml}
    output=$destination/${package##*/}
    if (( ! uninstall )); then
        install -d -- "$output"
    fi
    for notice in "$package"/LICENSE* "$package"/COPYING* \
                  "$package"/COPYRIGHT* "$package"/NOTICE* "$package"/ZUPT-PATCH.md; do
        [[ -f $notice ]] || continue
        if (( uninstall )); then
            rm -f -- "$output/${notice##*/}"
        else
            install -m 0644 -- "$notice" "$output/"
        fi
    done
    # Only remove empty directories; unrelated installed files are preserved.
    if (( uninstall )) && [[ -d $output ]]; then
        rmdir -- "$output" 2>/dev/null || true
    fi
done
if (( uninstall )) && [[ -d $destination ]]; then
    rmdir -- "$destination" 2>/dev/null || true
fi
