#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -Eeuo pipefail
export LC_ALL=C

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo_root"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

for script in packaging/build-deb.sh packaging/build-appimage.sh packaging/build-dmg.sh scripts/test-installed-zupt.sh; do
    bash -n "$script" || fail "shell syntax failed: $script"
done

# The source tree contains only the Rust implementation; no package build may
# reintroduce a selectable C implementation.
for path in Makefile packaging/build-deb.sh packaging/build-appimage.sh packaging/build-dmg.sh \
            packaging/debian/rules packaging/rpm/zupt.spec packaging/opensuse/zupt.spec; do
    if grep -Eq 'IMPLEMENTATION=c|c-reference' "$path"; then
        fail "$path still selects a C implementation"
    fi
done
fake_dir=$(mktemp -d "${TMPDIR:-/tmp}/zupt-package-selection.XXXXXX")
trap 'chmod -R u+rwX "$fake_dir" 2>/dev/null || true; rm -rf -- "$fake_dir"' EXIT HUP INT TERM

grep -Fq 'macOS package executable is not the Rust implementation' packaging/build-dmg.sh || \
    fail 'DMG staged-product smoke test does not verify Rust identity'
for valid_identity in 'Implementation: Rust' 'Implementation: Rust; migration incomplete'; do
    printf '%s\n' "$valid_identity" | grep -Eq '^Implementation: Rust[[:space:]]*(;.*)?$' || \
        fail "valid Rust identity was rejected: $valid_identity"
done
if printf '%s\n' 'Implementation: Rust compatibility wrapper' | \
    grep -Eq '^Implementation: Rust[[:space:]]*(;.*)?$'; then
    fail 'Rust identity check accepted an unsupported suffix'
fi

fake_cli=$fake_dir/zupt
cat > "$fake_cli" <<'EOF'
#!/usr/bin/env sh
case ${1:-} in
    --version) printf 'zupt 5.2.10 (ZUPT)\n' ;;
    --help) printf 'Usage: zupt\n' ;;
    --definitely-invalid-option) printf "Unknown command\n"; exit 1 ;;
    *) exit 1 ;;
esac
EOF
chmod 0755 "$fake_cli"
if scripts/test-installed-zupt.sh "$fake_cli" >"$fake_dir/output" 2>&1; then
    fail 'installed-product check accepted a CLI without Rust identity'
fi
grep -Fq 'did not identify the Rust zupt implementation' "$fake_dir/output" || {
    cat "$fake_dir/output" >&2
    fail 'legacy CLI rejection did not report the Rust identity failure'
}
if scripts/test-installed-zupt.sh "$fake_cli" --c-reference >"$fake_dir/c-reference-output" 2>&1; then
    fail 'incomplete C reference fixture unexpectedly passed archive operations'
fi
if ! grep -Fq 'PASS: --version' "$fake_dir/c-reference-output" ||
   grep -Fq 'did not identify the C ZUPT reference implementation' "$fake_dir/c-reference-output"; then
    cat "$fake_dir/c-reference-output" >&2
    fail 'explicit C-reference mode did not accept the C identity'
fi

printf 'PASS: distro package builds and staged identity are Rust-only\n'
