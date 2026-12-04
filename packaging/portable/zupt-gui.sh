#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
gui=$here/build/rust/release/zupt-gui
if [ ! -x "$gui" ]; then
    printf '%s\n' 'Build this source bundle first. See README.txt for the offline Cargo command.' >&2
    exit 1
fi
if [ -z "${ZUPT_BIN:-}" ] && [ -x "$here/zupt" ]; then
    export ZUPT_BIN="$here/zupt"
fi
exec "$gui" "$@"
