#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise installer/launcher routing without requiring a display or rebuilding Qt.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-rust-gui-install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
binary="$work/built gui"
cat >"$binary" <<'GUI'
#!/bin/sh
printf '%s\n' "$@"
GUI
chmod 0755 "$binary"
prefix="/opt/zupt gui's"
stage=$work/stage
ZUPT_GUI_BINARY="$binary" bash "$root/gui/install.sh" --destdir "$stage" --prefix "$prefix"
installed=$stage$prefix/bin/zupt-gui
cmp -- "$binary" "$installed"
[[ ! -e $stage$prefix/lib/zupt-gui/zupt_gui.py ]]
[[ ! -e $stage$prefix/bin/vaptvupt-gui ]]
"$installed" --extract 'two words.zupt' >"$work/args"
printf '%s\n' --extract 'two words.zupt' >"$work/expected"
cmp -- "$work/expected" "$work/args"
for file in docs/USER_GUIDE.md docs/GUIA_USUARIO.pt-BR.md SECURITY.md INSTALL.md \
    docs/images/vault-{gallery,gif,webp,mp4,webm}.png; do
    cmp -- "$root/$file" "$stage$prefix/share/doc/zupt-gui/$file"
done
cmp -- "$root/rust/gui/vendor/qmetaobject-0.2.10/LICENSE" \
    "$stage$prefix/share/licenses/zupt-gui/rust-vendor/qmetaobject-0.2.10/LICENSE"
ZUPT_GUI_BINARY="$binary" bash "$root/gui/zupt-gui" --extract 'two words.zupt' >"$work/source-args"
cmp -- "$work/expected" "$work/source-args"
(
    cd -- "$work"
    ZUPT_GUI_BINARY='built gui' bash "$root/gui/zupt-gui" --extract 'two words.zupt'
) >"$work/relative-args"
cmp -- "$work/expected" "$work/relative-args"
status=0
ZUPT_GUI_BINARY="$work/missing" bash "$root/gui/install.sh" --destdir "$work/rejected" --prefix /usr >"$work/missing.log" 2>&1 || status=$?
[[ $status == 1 && ! -e $work/rejected ]]
grep -Fq 'Rust GUI executable is missing' "$work/missing.log"
printf 'PASS: Rust GUI install, arguments, notices, and missing-build rejection\n'
