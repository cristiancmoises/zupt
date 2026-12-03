#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
export LC_ALL=C
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
scope=${1:?expected probe, channel, or product}
guix=${2:?missing Guix executable}
work=${3:?missing private runner work directory}
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]]
[[ -x $guix && -d $work ]]
read_free() {
  local available
  available=$(df -B1 --output=avail -- "$1" | tail -1) || return 1
  [[ $available =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}
reserve=$((2*1024*1024*1024))
case $scope in
  probe)
    shift 3
    drv=$("$guix" repl -q -- "$base/probe.scm" "$@")
    workspace=$((128*1024*1024)) minimum_nar=0 minimum_transfer=0
    later=$((6*1024*1024*1024))
    ;;
  channel)
    # Before authenticated resolution, permit a 2 GiB bootstrap workspace
    # and preserve capacity for the measured cold application closure.
    store_free=$(read_free /gnu/store)
    tmp_free=$(read_free /tmp)
    (( store_free >= 12*1024*1024*1024 && tmp_free >= 4*1024*1024*1024 ))
    drv=$(timeout --foreground 30m "$guix" repl -q -- "$base/channel.scm")
    workspace=$((2*1024*1024*1024))
    minimum_nar=0 minimum_transfer=0
    later=$((6*1024*1024*1024))
    ;;
  product)
    drv=$("$guix" build -d -n --no-offload -f packaging/guix/zupt.scm)
    workspace=$((4*1024*1024*1024))
    # Cold-cache measurement at the authenticated channel revision. The live
    # plan takes precedence when it needs more capacity.
    minimum_nar=3534894352 minimum_transfer=767163688 later=0
    ;;
  *) exit 2 ;;
esac
[[ $drv =~ ^/gnu/store/[0-9a-df-np-sv-z]{32}-[A-Za-z0-9._+-]+\.drv$ && -f $drv ]]
list="$work/$scope.dependencies"
summary=$("$guix" repl -q -- "$base/plan.scm" "$scope" prepare "$drv" "$list")
[[ $summary =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)$ ]]
count=${BASH_REMATCH[1]} unpacked=${BASH_REMATCH[2]} download=${BASH_REMATCH[3]}
mapfile -t inputs < "$list"
(( count == ${#inputs[@]} ))
printf '%s plan: %s dependency outputs, %s bytes unpacked, %s bytes transfer\n' \
  "$scope" "$count" "$unpacked" "$download"
(( unpacked >= minimum_nar )) || unpacked=$minimum_nar
(( download >= minimum_transfer )) || download=$minimum_transfer
same_fs=false
[[ $(stat -c %d /tmp) != "$(stat -c %d /gnu/store)" ]] || same_fs=true
required_store=$(( unpacked + (unpacked+3)/4 + download + reserve + later ))
if [[ $same_fs == true ]]; then required_store=$((required_store + workspace)); fi
store_free=$(read_free /gnu/store)
tmp_free=$(read_free /tmp)
printf '%s capacity: store %s free (%s required), temp %s free (%s workspace)\n' \
  "$scope" "$store_free" "$required_store" "$tmp_free" "$workspace"
(( store_free >= required_store && tmp_free >= workspace + reserve ))
if ((count)); then
  timeout --foreground 40m "$guix" build --max-jobs=0 --no-offload \
    --substitute-urls='https://bordeaux.guix.gnu.org https://ci.guix.gnu.org' "${inputs[@]}"
fi
# Refuse a missing compiler/library before enabling builds. All remaining
# derivations must match the scope's narrow source/module/application list.
summary=$("$guix" repl -q -- "$base/plan.scm" "$scope" check "$drv" "$work/unused")
[[ $summary == '0 0 0' ]]
tmp_free=$(read_free /tmp)
store_free=$(read_free /gnu/store)
(( tmp_free >= workspace + reserve && store_free >= reserve + later ))
if [[ $scope == product ]]; then
  rust=$("$guix" build -M0 --no-offload rust:out)
  cargo=$("$guix" build -M0 --no-offload rust:cargo)
  qt=$("$guix" build -M0 --no-offload qtbase:out)
  rust_version=$("$rust/bin/rustc" --version)
  cargo_version=$("$cargo/bin/cargo" --version)
  qt_version=$("$qt/bin/qmake" -query QT_VERSION)
  printf 'Rust toolchain %s, %s, Qt %s\n' "$rust_version" "$cargo_version" "$qt_version"
  [[ $rust_version == 'rustc 1.98.1 '* && $cargo_version == 'cargo 1.98.1 '* && $qt_version == 6.12.0 ]]
fi
"$guix" build --no-substitutes --no-offload -M1 -c2 --timeout=7200 --verbosity=2 "$drv" > "$work/$scope.path" &
builder=$!
while kill -0 "$builder" 2>/dev/null; do
  if ! store_free=$(read_free /gnu/store) || ! tmp_free=$(read_free /tmp) ||
     (( store_free < reserve + later || tmp_free < reserve )); then
    kill "$builder" 2>/dev/null || true
    wait "$builder" || true
    printf 'Guix %s build stopped at the filesystem reserve\n' "$scope" >&2
    exit 1
  fi
  sleep 5
done
wait "$builder"
IFS= read -r output < "$work/$scope.path"
[[ $output =~ ^/gnu/store/[0-9a-df-np-sv-z]{32}-[A-Za-z0-9._+-]+$ ]]
if [[ $scope == product ]]; then
  [[ -x $output/bin/zupt-gui ]]
  "$guix" gc --references "$output" > "$work/gui-references"
  mapfile -t cli < <(grep -E '^/gnu/store/[0-9a-df-np-sv-z]{32}-zupt-rust-5[.]2[.]10$' "$work/gui-references")
  (( ${#cli[@]} == 1 ))
  banner=$("${cli[0]}/bin/zupt" --version)
  [[ $banner == *'Implementation: Rust'* ]]
  "$output/bin/zupt-gui" --version
  QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software timeout 90s "$output/bin/zupt-gui" --selftest
elif [[ $scope == channel ]]; then
  [[ -x $output/bin/guix ]]
else
  [[ -f $output ]]
  cat -- "$output"
fi
