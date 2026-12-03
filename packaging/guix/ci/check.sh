#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -Eeuo pipefail
umask 077
export LC_ALL=C GIT_TERMINAL_PROMPT=0
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]]
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(dpkg --print-architecture) == amd64 ]]
[[ -d $RUNNER_TEMP && ! -L $RUNNER_TEMP ]]
for path in / "$RUNNER_TEMP" /tmp; do
  free=$(df -B1 --output=avail -- "$path" | tail -1)
  read -r free <<< "$free"
  [[ $free =~ ^[0-9]+$ ]]
  if [[ $(stat -c %d "$path") == "$(stat -c %d /)" ]]; then
    (( free >= 13*1024*1024*1024 ))
  else
    (( free >= 4*1024*1024*1024 ))
  fi
done
work=$(mktemp -d "$RUNNER_TEMP/zupt-guix.XXXXXXXX")
mkdir -m 0700 "$work/config" "$work/cache"
apt_work=$(mktemp -d /var/tmp/zupt-guix-apt.XXXXXXXX)
chmod 0755 "$apt_work"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
version=1.4.0-6build1
deb="guix_${version}_amd64.deb"
timeout --foreground 10m sudo apt-get update
(
  cd "$apt_work"
  timeout --foreground 10m apt-get download "guix=$version"
  chmod 0644 "$deb"
  printf '%s  %s\n' '3ff64b1b5343039daea60bb11a06be992337315208b6e5596c4af5dded6cdad6' "$deb" | sha256sum -c -
)
timeout --foreground 20m sudo apt-get install --yes --no-install-recommends "$apt_work/$deb"
[[ $(dpkg-query -W -f='${Version}' guix) == "$version" ]]
sudo systemctl start guix-daemon.service
systemctl is-active --quiet guix-daemon.service
pid=$(systemctl show --property=MainPID --value guix-daemon.service)
[[ $pid =~ ^[1-9][0-9]*$ && $(awk '/^Uid:/{print $3}' "/proc/$pid/status") == 0 ]]
mapfile -d '' -t argv < "/proc/$pid/cmdline"
[[ ${argv[0]##*/} == guix-daemon ]]
have_group=false have_discovery=false
for option in "${argv[@]}"; do
  case $option in
    --build-users-group=_guixbuild) have_group=true ;;
    --discover=no) have_discovery=true ;;
    --disable-chroot|--disable-chroot=*) exit 1 ;;
  esac
done
[[ $have_group == true && $have_discovery == true ]]
for server in bordeaux.guix.gnu.org ci.guix.gnu.org; do
  # The runner reads the public key. Only the daemon authorization needs root.
  # shellcheck disable=SC2024
  sudo /usr/bin/guix archive --authorize < "/usr/share/guix/$server.pub"
done
group=$(getent group _guixbuild | cut -d: -f3)
[[ $group =~ ^[1-9][0-9]*$ ]]
mapfile -t users < <(getent passwd | awk -F: '$1 ~ /^_guixbuilder[0-9]+$/ {print $1}')
uids=()
for user in "${users[@]}"; do
  memberships=$(id -G "$user")
  [[ " $memberships " == *" $group "* ]]
  uids+=("$(id -u "$user")")
done
(( ${#uids[@]} >= 2 ))
witness_dir=$(mktemp -d /var/tmp/zupt-guix-witness.XXXXXXXX)
chmod 0755 "$witness_dir"
witness="$witness_dir/host-only"
printf '%s\n' 'Guix build confinement witness' > "$witness"
chmod 0644 "$witness"
outside=$(sudo -u "${users[0]}" -- cat "$witness")
[[ $outside == 'Guix build confinement witness' ]]
bash "$base/realize.sh" probe /usr/bin/guix "$work" "$witness" "$group" "${uids[@]}"
bash "$base/realize.sh" channel /usr/bin/guix "$work"
IFS= read -r profile < "$work/channel.path"
guix="$profile/bin/guix"
"$guix" describe --profile="$profile" --format=json > "$work/channel.json"
python3 - "$work/channel.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    channels = json.load(stream)
if len(channels) != 1 or channels[0].get("name") != "guix" or channels[0].get("commit") != "ecbebf72c5f59f96aed8d18cfdd0097d7230a1e2":
    raise SystemExit("Unexpected Guix channel profile")
PY
bash "$base/realize.sh" product "$guix" "$work"
