#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

# Install the integrated ZUPT GUI from the checked-out source tree.
# This script installs an already built Rust executable and never downloads packages.

set -Eeuo pipefail

die() {
    printf 'zupt-gui install: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: gui/install.sh [OPTIONS]

  --user                 install below $HOME/.local
  --prefix DIR           installation prefix (default: /usr/local)
  --destdir DIR          staging root for package builds
  --legacy-alias         install opt-in vaptvupt-gui compatibility symlink
  -h, --help             show this help

Build first with make gui (Rust 1.93 and Qt 6 development files required).
ZUPT_GUI_BINARY can select a previously built native GUI executable.
The Qt 6 runtime and zupt CLI must be installed; select the CLI with ZUPT_BIN.
VAPTVUPT_BIN remains a renamed-era compatibility fallback.
EOF
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/.." && pwd -P)
prefix=/usr/local
destdir=${DESTDIR:-}
legacy_alias=0

while (($#)); do
    case $1 in
        --user)
            [[ -n ${HOME:-} ]] || die 'HOME is unset; cannot use --user'
            prefix=$HOME/.local
            ;;
        --prefix)
            (($# >= 2)) || die '--prefix requires a directory'
            prefix=$2
            shift
            ;;
        --destdir)
            (($# >= 2)) || die '--destdir requires a directory'
            destdir=$2
            shift
            ;;
        --legacy-alias) legacy_alias=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
    shift
done

[[ $prefix == /* ]] || die '--prefix must be an absolute path'
[[ -z $destdir || $destdir == /* ]] || die '--destdir must be an absolute path'

bindir=${BINDIR:-$prefix/bin}
datadir=${DATADIR:-$prefix/share}
binary=${ZUPT_GUI_BINARY:-$repo_root/build/rust/release/zupt-gui}

for source_file in \
    "$script_dir/assets/zupt-icon.png" \
    "$script_dir/packaging/zupt-gui.desktop" \
    "$repo_root/doc/zupt-gui.1" \
    "$repo_root/LICENSE" \
    "$repo_root/LICENSE-AGPL-3.0" \
    "$script_dir/LICENSE-GUI" \
    "$script_dir/assets/README.md" \
    "$repo_root/docs/USER_GUIDE.md" \
    "$repo_root/docs/GUIA_USUARIO.pt-BR.md" \
    "$repo_root"/docs/images/vault-{gallery,gif,webp,mp4,webm}.png \
    "$repo_root/SECURITY.md" \
    "$repo_root/DISTRIBUTION.md" \
    "$repo_root/AUDIT.md" \
    "$repo_root/INSTALL.md" \
    "$repo_root/THREAT_MODEL.md"; do
    [[ -f $source_file ]] || die "required source file is missing: $source_file"
done

[[ -f $binary && -x $binary ]] || die "Rust GUI executable is missing: $binary; run make gui"
[[ $bindir == /* && $datadir == /* ]] || die 'BINDIR and DATADIR must be absolute paths'

stage_bindir=$destdir$bindir
stage_datadir=$destdir$datadir
stage_docdir=$stage_datadir/doc/zupt-gui
install -d -- "$stage_bindir" \
    "$stage_datadir/applications" \
    "$stage_datadir/icons/hicolor/256x256/apps" \
    "$stage_datadir/man/man1" \
    "$stage_datadir/licenses/zupt-gui" \
    "$stage_docdir/docs"

install -m 0755 -- "$binary" "$stage_bindir/zupt-gui"
install -m 0644 -- "$script_dir/packaging/zupt-gui.desktop" \
    "$stage_datadir/applications/zupt-gui.desktop"
install -m 0644 -- "$script_dir/assets/zupt-icon.png" \
    "$stage_datadir/icons/hicolor/256x256/apps/zupt-gui.png"
install -m 0644 -- "$repo_root/doc/zupt-gui.1" \
    "$stage_datadir/man/man1/zupt-gui.1"
install -m 0644 -- "$repo_root/LICENSE" \
    "$stage_datadir/licenses/zupt-gui/LICENSE"
install -m 0644 -- "$repo_root/LICENSE-AGPL-3.0" \
    "$stage_datadir/licenses/zupt-gui/LICENSE-AGPL-3.0"
install -m 0644 -- "$script_dir/LICENSE-GUI" \
    "$stage_datadir/licenses/zupt-gui/LICENSE-GUI"
install -m 0644 -- "$script_dir/assets/README.md" \
    "$stage_datadir/licenses/zupt-gui/ASSET-PROVENANCE.md"
install -m 0644 -- "$repo_root/docs/USER_GUIDE.md" \
    "$repo_root/docs/GUIA_USUARIO.pt-BR.md" "$stage_docdir/docs/"
install -d "$stage_docdir/docs/images"
install -m 0644 "$repo_root"/docs/images/vault-{gallery,gif,webp,mp4,webm}.png "$stage_docdir/docs/images/"
install -m 0644 -- "$repo_root/SECURITY.md" "$repo_root/DISTRIBUTION.md" \
    "$repo_root/AUDIT.md" "$repo_root/INSTALL.md" "$repo_root/THREAT_MODEL.md" \
    "$stage_docdir/"

bash "$repo_root/scripts/install-rust-licenses.sh" --gui \
    "$stage_datadir/licenses/zupt-gui/rust-vendor"

if ((legacy_alias)); then
    ln -s -- zupt-gui "$stage_bindir/vaptvupt-gui"
fi

if [[ -z $destdir ]]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$datadir/applications" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q "$datadir/icons/hicolor" >/dev/null 2>&1 || true
    fi
fi

printf 'Installed zupt-gui below %s%s\n' "$destdir" "$prefix"
if ((!legacy_alias)); then
    printf 'Legacy vaptvupt-gui alias was not installed (use --legacy-alias to opt in).\n'
fi
