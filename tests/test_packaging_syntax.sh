#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2025-2026 Cristian Cezar Moisés

set -Eeuo pipefail
export LC_ALL=C

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$root"

pass_count=0
fail_count=0
skip_count=0
pass() { pass_count=$((pass_count + 1)); printf 'PASS: %s\n' "$*"; }
fail() { fail_count=$((fail_count + 1)); printf 'FAIL: %s\n' "$*" >&2; }
skip() { skip_count=$((skip_count + 1)); printf 'SKIP: %s\n' "$*"; }

has_exact_line_crlf_safe() {
    local expected=$1 path=$2 line
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        if [[ $line == "$expected" ]]; then
            return 0
        fi
    done < "$path"
    return 1
}

version=$(sed -n 's/^#define ZUPT_VERSION_STRING "\([^"]*\)".*/\1/p' include/zupt.h)
[[ -n $version ]] || { printf 'FAIL: cannot determine upstream version\n' >&2; exit 1; }

check_gui_installed_docs() (
    set -Eeuo pipefail
    local work stage prefix share doc source_file installed fixture missing status
    work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-gui-docs.XXXXXXXX") || exit 1
    trap 'rm -rf -- "$work"' EXIT
    export ZUPT_GUI_BINARY=$work/zupt-gui
    printf '#!/bin/sh\nexit 0\n' >"$ZUPT_GUI_BINARY"
    chmod 0755 "$ZUPT_GUI_BINARY"
    stage=$work/stage
    prefix='/opt/zupt test'
    share=$prefix/custom-share
    doc=$stage$share/doc/zupt-gui
    BINDIR=$prefix/bin LIBEXECDIR=$prefix/lib/zupt-gui DATADIR=$share \
        bash gui/install.sh --destdir "$stage" --prefix "$prefix" || exit 1
    [[ ! -e $stage$prefix/bin/vaptvupt-gui && ! -L $stage$prefix/bin/vaptvupt-gui ]] || exit 1
    for source_file in docs/USER_GUIDE.md docs/GUIA_USUARIO.pt-BR.md \
        SECURITY.md DISTRIBUTION.md AUDIT.md INSTALL.md THREAT_MODEL.md; do
        installed=$doc/$source_file
        [[ -f $installed && ! -L $installed ]] || {
            printf 'missing installed GUI document: %s\n' "$source_file" >&2
            exit 1
        }
        cmp -- "$source_file" "$installed" || exit 1
    done
    python3 - "$doc" <<'PY' || exit 1
import stat
import sys
from pathlib import Path

doc = Path(sys.argv[1])
for name in (
    "docs/USER_GUIDE.md",
    "docs/GUIA_USUARIO.pt-BR.md",
    "SECURITY.md",
    "DISTRIBUTION.md",
    "AUDIT.md",
    "INSTALL.md",
    "THREAT_MODEL.md",
):
    if stat.S_IMODE((doc / name).stat().st_mode) != 0o644:
        raise SystemExit(f"incorrect installed GUI documentation mode: {name}")
PY

    bash gui/install.sh --destdir "$work/native" --prefix /usr || exit 1
    python3 scripts/check-installed-docs.py "$root" "$work/native" zupt-gui || exit 1

    # Omitted source guides must fail before creating a partial installation.
    fixture=$work/source
    for source_file in gui/install.sh \
        gui/assets/zupt-icon.png gui/packaging/zupt-gui.desktop doc/zupt-gui.1 \
        LICENSE LICENSE-AGPL-3.0 gui/LICENSE-GUI gui/assets/README.md \
        docs/USER_GUIDE.md docs/GUIA_USUARIO.pt-BR.md SECURITY.md DISTRIBUTION.md \
        AUDIT.md INSTALL.md THREAT_MODEL.md; do
        mkdir -p -- "$fixture/$(dirname -- "$source_file")" || exit 1
        cp -- "$source_file" "$fixture/$source_file" || exit 1
    done
    for missing in USER_GUIDE.md GUIA_USUARIO.pt-BR.md; do
        mv -- "$fixture/docs/$missing" "$fixture/docs/$missing.removed" || exit 1
        stage=$work/rejected-$missing
        if bash "$fixture/gui/install.sh" --destdir "$stage" --prefix /usr \
            > "$work/rejection.log" 2>&1; then
            status=0
        else
            status=$?
        fi
        [[ $status == 1 ]] || {
            cat -- "$work/rejection.log" >&2
            printf 'missing GUI guide returned %s, expected 1\n' "$status" >&2
            exit 1
        }
        grep -Fq "required source file is missing: $fixture/docs/$missing" "$work/rejection.log" || exit 1
        [[ ! -e $stage ]] || exit 1
        mv -- "$fixture/docs/$missing.removed" "$fixture/docs/$missing" || exit 1
    done
)

if check_gui_installed_docs; then
    pass 'GUI installer stages bilingual guides and rejects missing guides before installation'
else
    fail 'GUI installer documentation staging or missing-guide handling'
fi

for script in packaging/build-deb.sh packaging/build-rpm.sh \
    packaging/build-appimage.sh packaging/build-gui-appimage.sh \
    packaging/build-gui-deb.sh packaging/build-gui-rpm.sh packaging/build-portable-gui.sh \
    gui/packaging/appimage/build-appimage.sh packaging/build-dmg.sh \
    scripts/check-source-only.sh scripts/export-opensuse-package.sh \
    scripts/test-installed-zupt.sh packaging/opensuse/source-audit.sh; do
    if bash -n "$script"; then pass "$script shell syntax"; else fail "$script shell syntax"; fi
done

if command -v make >/dev/null 2>&1; then
    if bash tests/test_rust_package_selection.sh; then
        pass 'distro package builds select and identify the Rust implementation'
    else
        fail 'distro package Rust implementation selection'
    fi
else
    skip 'make unavailable for distro package implementation selection'
fi

if ! command -v make >/dev/null 2>&1; then
    skip 'make unavailable for Debian rules syntax'
elif make -n -f packaging/debian/rules override_dh_auto_build >/dev/null; then
    pass 'Debian rules make syntax'
else
    fail 'Debian rules make syntax'
fi

check_recipe_version() {
    local recipe=$1 recipe_version=$2
    local legacy_path='' legacy_marker='# RELEASE_RECIPE_STATE=verified-legacy-5.2.9'
    case $recipe in
        AUR) legacy_path=packaging/aur/PKGBUILD ;;
        Homebrew) legacy_path=packaging/homebrew/zupt.rb ;;
        Guix) legacy_path=packaging/guix/zupt.scm; legacy_marker=';; RELEASE_RECIPE_STATE=verified-legacy-5.2.9' ;;
    esac
    if [[ $version == 5.2.10 && $recipe_version == 5.2.9 && -n $legacy_path ]] &&
       grep -Fqx "$legacy_marker" "$legacy_path"; then
        pass "$recipe explicitly remains the verified legacy 5.2.9 recipe (not a 5.2.10 package)"
        return
    fi
    if [[ $recipe_version == "$version" ]]; then
        pass "$recipe version is $version"
    else
        fail "$recipe version is '$recipe_version' (expected $version)"
    fi
}

check_recipe_version AUR \
    "$(sed -n 's/^pkgver=//p' packaging/aur/PKGBUILD)"
check_recipe_version Debian \
    "$(sed -n '1s/^zupt (\([^-]*\)-.*/\1/p' packaging/debian/changelog)"
check_recipe_version Fedora \
    "$(awk '/^Version:/{print $2; exit}' packaging/rpm/zupt.spec)"
check_recipe_version Homebrew \
    "$(sed -n 's/^[[:space:]]*version "\([^"]*\)".*/\1/p' packaging/homebrew/zupt.rb)"
check_recipe_version Nix \
    "$(sed -n 's/^[[:space:]]*version = "\([^"]*\)";.*/\1/p' packaging/nix/flake.nix | head -1)"
check_recipe_version Guix \
    "$(sed -n 's/^(define %zupt-version "\([^"]*\)")/\1/p' packaging/guix/zupt.scm)"
check_recipe_version openSUSE \
    "$(awk '/^Version:/{print $2; exit}' packaging/opensuse/zupt.spec)"
check_recipe_version GUI-Deb-Control \
    "$(awk '/^Version:/{print $2; exit}' gui/packaging/deb/control)"

if grep -Fqx \
       'Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz' \
       packaging/rpm/zupt.spec &&
   ! grep -Fq '/releases/download/' packaging/rpm/zupt.spec; then
    pass 'Fedora source uses the tag archive rather than a public release tarball'
else
    fail 'Fedora source still depends on a public release tarball'
fi

if [[ $version == 5.2.10 ]]; then
    if grep -Fqx '# RELEASE_RECIPE_STATE=verified-legacy-5.2.9' packaging/aur/PKGBUILD &&
       grep -Fqx '# RELEASE_RECIPE_STATE=verified-legacy-5.2.9' packaging/homebrew/zupt.rb &&
       grep -Fqx ';; RELEASE_RECIPE_STATE=verified-legacy-5.2.9' packaging/guix/zupt.scm; then
        # Compare the PKGBUILD variable references literally, not this shell's values.
        # shellcheck disable=SC2016
        if grep -Fqx 'pkgver=5.2.9' packaging/aur/PKGBUILD &&
           grep -Fqx '  version "5.2.9"' packaging/homebrew/zupt.rb &&
           grep -Fqx '(define %zupt-version "5.2.9")' packaging/guix/zupt.scm &&
           grep -Fqx 'source=("${pkgname}-${pkgver}.tar.gz::https://github.com/cristiancmoises/zupt/releases/download/v${pkgver}/${pkgname}-${pkgver}.tar.gz")' packaging/aur/PKGBUILD &&
           grep -Fqx "sha256sums=('24e1e3251c0bbcab049d3a7c3f1451e1b824fbb95ef454ca7c03077c8a470171')" packaging/aur/PKGBUILD &&
           grep -Fqx '  url "https://github.com/cristiancmoises/zupt/releases/download/v5.2.9/zupt-5.2.9.tar.gz"' packaging/homebrew/zupt.rb &&
           grep -Fqx '  sha256 "24e1e3251c0bbcab049d3a7c3f1451e1b824fbb95ef454ca7c03077c8a470171"' packaging/homebrew/zupt.rb &&
           grep -Fqx '          "/releases/download/v" %zupt-version' packaging/guix/zupt.scm &&
           grep -Fqx '          "/zupt-" %zupt-version ".tar.gz"))' packaging/guix/zupt.scm &&
           grep -Fqx '     (base32 "0w818y57q1q3gk559x2yp7xj9f71a4a3yz1skl2apg0b3hjy7q94"))))' packaging/guix/zupt.scm; then
            pass 'all three legacy recipe versions, source URLs and verified 5.2.9 hashes are exact'
        else
            fail 'legacy recipe declarations do not match the exact verified 5.2.9 state'
        fi
    elif grep -Eq 'RELEASE_RECIPE_STATE=|24e1e3251c0bbcab049d3a7c3f1451e1b824fbb95ef454ca7c03077c8a470171|0w818y57q1q3gk559x2yp7xj9f71a4a3yz1skl2apg0b3hjy7q94' \
        packaging/aur/PKGBUILD packaging/homebrew/zupt.rb packaging/guix/zupt.scm; then
        fail 'legacy 5.2.9 pins require all three exact legacy recipe declarations'
    fi
fi

# Runtime package versions are derived from the same source header.
# shellcheck disable=SC2016
if grep -Fqx "VERSION=\${VERSION:-$version}" install.sh && \
   grep -Fq 'scripts\build-rust-gui-windows.ps1' gui/packaging/windows/build-windows.bat && \
   has_exact_line_crlf_safe 'if (-not $Version) { $Version = $sourceVersion }' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'Requested installer version differs from include/zupt.h' scripts/build-rust-gui-windows.ps1 && \
   grep -Fqx "Version: $version" gui/packaging/deb/control && \
   grep -Fqx 'Architecture: any' gui/packaging/deb/control && \
   grep -Fq 'zupt (= ${binary:Version})' gui/packaging/deb/control && \
   ! grep -Eq 'python3|pyside|pyqt' gui/packaging/deb/control; then
    pass 'native GUI package versions derive from or match the source header'
else
    fail 'native GUI package version or runtime metadata is inconsistent'
fi

if grep -En 'REPLACE_AFTER|REPLACE_WITH|sha256sums=\(.SKIP.|base32 .REPLACE' \
    packaging/aur/PKGBUILD packaging/homebrew/zupt.rb packaging/guix/zupt.scm; then
    if git tag --points-at HEAD 2>/dev/null | grep -Fxq "v$version"; then
        fail 'tagged release recipes contain an unpinned source checksum'
    else
        pass 'release recipe checksums are explicitly pending final archive generation'
    fi
else
    pass 'release recipe source checksums are pinned'
fi

if [[ -x packaging/debian/rules ]]; then
    pass 'Debian rules is executable'
else
    fail 'Debian rules is not executable'
fi
if command -v dpkg-parsechangelog >/dev/null 2>&1; then
    if dpkg-parsechangelog -l packaging/debian/changelog >/dev/null; then
        pass 'Debian changelog parses'
    else
        fail 'Debian changelog does not parse'
    fi
else
    skip 'dpkg-parsechangelog unavailable'
fi

if command -v ruby >/dev/null 2>&1; then
    if ruby -c packaging/homebrew/zupt.rb >/dev/null; then
        pass 'Homebrew formula Ruby syntax'
    else
        fail 'Homebrew formula Ruby syntax'
    fi
else
    skip 'Ruby unavailable for Homebrew syntax'
fi

if command -v nix-instantiate >/dev/null 2>&1; then
    if nix-instantiate --parse packaging/nix/flake.nix >/dev/null; then
        pass 'Nix flake syntax'
    else
        fail 'Nix flake syntax'
    fi
else
    skip 'nix-instantiate unavailable for flake syntax'
fi

if command -v guile >/dev/null 2>&1; then
    if guile -c '(use-modules (guix gexp)) (call-with-input-file "packaging/guix/zupt.scm" (lambda (p) (let loop ((x (read p))) (unless (eof-object? x) (loop (read p))))))'; then
        pass 'Guix recipe reader syntax'
    else
        fail 'Guix recipe reader syntax'
    fi
    if guile --no-auto-compile -q -s tests/test_guix_gui_install_plan.scm; then
        pass 'Guix CLI fixtures/guides and GUI copy, launcher, desktop and check phases'
    else
        fail 'Guix CLI fixtures/guides and GUI copy, launcher, desktop and check phases'
    fi
else
    skip 'Guile unavailable for Guix syntax'
    skip 'Guile unavailable for Guix CLI/GUI phase tests'
fi

if command -v xmllint >/dev/null 2>&1; then
    if xmllint --noout packaging/opensuse/_service; then
        pass 'openSUSE service XML'
    else
        fail 'openSUSE service XML'
    fi
elif python3 -c 'import xml.etree.ElementTree as E; E.parse("packaging/opensuse/_service")' 2>/dev/null; then
    pass 'openSUSE service XML (Python parser)'
else
    fail 'openSUSE service XML'
fi

service=packaging/opensuse/_service
spec=packaging/opensuse/zupt.spec
if grep -Fq '<service name="obs_scm"' "$service" && \
   grep -Fq '<param name="url">https://github.com/cristiancmoises/zupt.git</param>' "$service" && \
   grep -Fq "<param name=\"revision\">refs/tags/v$version</param>" "$service" && \
   grep -Fq '<param name="submodules">disable</param>' "$service" && \
   grep -Fq '<param name="lfs">disable</param>' "$service" && \
   grep -Fq '<service name="tar" mode="buildtime"' "$service" && \
   grep -Fq '<service name="recompress" mode="buildtime"' "$service"; then
    pass 'openSUSE services use canonical immutable source-only input'
else
    fail 'openSUSE services do not use the required immutable source-only input'
fi

if grep -Fq 'APPIMAGE_RUNTIME_COMPLIANCE_FILE' packaging/build-appimage.sh && \
   grep -Fq 'APPIMAGE_RUNTIME_COMPLIANCE_FILE' packaging/build-gui-appimage.sh && \
   grep -Fq 'AppImage-runtime-compliance.txt' packaging/build-appimage.sh && \
   grep -Fq 'AppImage-runtime-compliance.txt' packaging/build-gui-appimage.sh; then
    pass 'AppImage helpers require and bundle external compliance evidence'
else
    fail 'AppImage helper compliance policy is incomplete'
fi

if ! grep -Eiq 'release-appimage|appimagetool|APPIMAGE_RUNTIME_FILE|[.]AppImage' \
        .github/workflows/ci.yml .github/workflows/cross-platform.yml \
        .github/workflows/promote-release.yml; then
    pass 'release workflows do not build or promote AppImage assets'
else
    fail 'a release workflow still builds or promotes an AppImage asset'
fi

if grep -Fq 'archive declared-size limit exceeded before extraction' scripts/check-source-only.sh && \
   grep -Fq 'global archive declared-size budget exceeded' scripts/check-source-only.sh && \
   grep -Fq 'SOURCE_AUDIT_ARCHIVE_SECONDS' scripts/check-source-only.sh && \
   grep -Fq 'compressed archive declared size is rejected before extraction' tests/test_source_only.sh; then
    pass 'source scanner bounds archive members, expansion and CPU time before extraction'
else
    fail 'source scanner archive resource bounds or regressions are incomplete'
fi

tumbleweed_job=$(sed -n '/^  tumbleweed-rpm:/,/^  gui-rpm-package:/p' \
    .github/workflows/ci.yml)
fedora_gui_job=$(sed -n '/^  gui-rpm-package:/,/^  linux-portable:/p' \
    .github/workflows/ci.yml)
if grep -Fq 'os.chdir(service_dir)' <<<"$tumbleweed_job"; then
    pass 'OBS service executor enters its isolated working directory'
else
    fail 'OBS service executor does not enter its isolated working directory'
fi

# These matches intentionally assert the literal Actions variable in YAML.
# shellcheck disable=SC2016
if grep -Fq 'git config --global --add safe.directory "$GITHUB_WORKSPACE"' \
        <<<"$tumbleweed_job" && \
   grep -Fq 'if rpm -q busybox-gawk >/dev/null 2>&1; then' \
        <<<"$tumbleweed_job" && \
   grep -Fq 'zypper --non-interactive remove busybox-gawk' \
        <<<"$tumbleweed_job" && \
   grep -Fq 'git config --global --add safe.directory "$GITHUB_WORKSPACE"' \
        <<<"$fedora_gui_job"; then
    pass 'RPM container jobs trust the exact workspace and replace busybox-gawk'
else
    fail 'RPM container workspace trust or busybox-gawk replacement is incomplete'
fi

# These are literal shell expressions required inside the promotion workflow.
# shellcheck disable=SC2016
if grep -Fq 'zupt-gui_${VERSION}_all.deb' .github/workflows/promote-release.yml && \
   grep -Fq 'zupt-gui-$VERSION-1.noarch.rpm' .github/workflows/promote-release.yml && \
   grep -Fq 'zupt-gui-$VERSION-1.src.rpm' .github/workflows/promote-release.yml && \
   grep -Fq 'zupt-$VERSION-linux-x86_64.tar.xz' .github/workflows/promote-release.yml && \
   grep -Fq 'zupt-gui-$VERSION-portable.zip' .github/workflows/promote-release.yml && \
   grep -Fq 'zupt >= $VERSION' .github/workflows/promote-release.yml; then
    pass 'release promotion allowlists gated CLI and GUI package formats'
else
    fail 'release promotion is missing a gated package format or dependency check'
fi

if ! grep -Eqi 'git[.]securityops[.]co|forgejo|canonical server|GitHub mirror' \
        .github/workflows/promote-release.yml && \
   grep -Fq 'GitHub is the canonical upstream release' \
        .github/workflows/promote-release.yml; then
    pass 'GitHub is the sole canonical release target'
else
    fail 'release promotion still depends on a non-GitHub canonical forge'
fi

if grep -Fq 'path: out/*.zip' .github/workflows/cross-platform.yml && \
   ! grep -Fq 'out/*.exe' .github/workflows/cross-platform.yml && \
   grep -Fq 'windows_zip_name=' .github/workflows/promote-release.yml && \
   ! grep -Fq 'windows_exe_name=' .github/workflows/promote-release.yml; then
    pass 'Windows release policy promotes the notice-bearing ZIP only'
else
    fail 'Windows workflow still permits a bare EXE release asset'
fi

windows_notices_ok=1
for notice in MINGW-CRT-COPYING.txt COPYING.MinGW-w64-runtime.txt \
    COPYING.MinGW-w64.txt GCC-COPYING3.txt \
    GCC-RUNTIME-LIBRARY-EXCEPTION.txt; do
    grep -Fq "$notice" .github/workflows/cross-platform.yml || \
        windows_notices_ok=0
    grep -Fq "$notice" .github/workflows/promote-release.yml || \
        windows_notices_ok=0
done
if ((windows_notices_ok)); then
    pass 'static Windows bundle preserves MinGW and GCC runtime notices'
else
    fail 'static Windows bundle omits MinGW or GCC runtime notices'
fi

if grep -Eiq 'AppImage.*(not|excluded|outside)' SECURITY.md && \
   grep -Eiq 'AppImage.*(not|excluded|outside)' THREAT_MODEL.md && \
   grep -Eiq 'AppImage.*(not|excluded|outside)' AUDIT.md && \
   grep -Eiq 'AppImage.*(not|excluded|outside)' doc/zupt.1; then
    pass 'current security and user documentation records release exclusions'
else
    fail 'current documentation still permits an AppImage or bare EXE claim'
fi

handoff_legal_ok=1
for legal_file in LICENSE LICENSE-AGPL-3.0 LICENSE-GPL-3.0 LICENSE-COMMERCIAL \
    LICENSE-BSD-2-Clause LICENSE-BSD-3-Clause LICENSE-CC0-1.0 \
    NOTICE THIRD-PARTY-NOTICES.md; do
    grep -Fq "$legal_file" scripts/export-opensuse-package.sh || \
        handoff_legal_ok=0
done
if ((handoff_legal_ok)) && \
   grep -Fq 'handoff legal file is missing or empty' scripts/export-opensuse-package.sh; then
    pass 'openSUSE handoff includes and checks complete public legal payload'
else
    fail 'openSUSE handoff omits or does not validate a public legal file'
fi

# Compare the PowerShell variable references literally.
# shellcheck disable=SC2016
if grep -Fq 'QT-NOTICE.txt' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'MSVC-RUNTIME-NOTICE.txt' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'Assert-NonemptyFile (Join-Path $noticeInput $notice)' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'Qt 6.8 SBOM SPDX files are missing' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'Qt license texts are missing' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'Copy-RustDependencyLicenses' scripts/build-rust-gui-windows.ps1 && \
   grep -Fq 'RUST-DEPENDENCY-NOTICE.txt' scripts/build-rust-gui-windows.ps1; then
    pass 'native Windows GUI helper requires Qt, MSVC and Rust runtime provenance'
else
    fail 'native Windows GUI helper permits incomplete runtime provenance'
fi

if grep -Fqx '  macOS:    bash zupt-gui.command' packaging/portable/README.txt && \
   grep -Fqx '  POSIX:    bash zupt-gui.sh' packaging/portable/README.txt && \
   grep -Fq 'does not restore executable permissions' packaging/portable/README.txt && \
   grep -Fq 'chmod u+x zupt-gui.command' packaging/portable/README.txt && \
   ! grep -Fqx '  POSIX:    ./zupt-gui.sh' packaging/portable/README.txt; then
    pass 'portable GUI instructions do not assume executable archive permissions'
else
    fail 'portable GUI instructions assume executable archive permissions'
fi

if grep -Eq '^Name:[[:space:]]+zupt$' "$spec" && \
   grep -Eq '^Source0:[[:space:]]+%\{name\}-%\{version\}\.tar\.gz$' "$spec" && \
   grep -Eq '^License:[[:space:]]+AGPL-3\.0-or-later AND GPL-3\.0-or-later AND BSD-2-Clause AND BSD-3-Clause AND CC0-1\.0 AND MIT AND Unicode-3\.0$' "$spec" && \
   grep -Eq '^BuildRequires:[[:space:]]+rust >= 1\.93$' "$spec" && \
   grep -Eq '^BuildRequires:[[:space:]]+cargo >= 1\.93$' "$spec" && \
   grep -Fq 'bash scripts/install-rust-licenses.sh' "$spec" && \
   grep -Fq '%license %{_datadir}/licenses/%{name}/rust' "$spec" && \
   grep -Eq '^Provides:[[:space:]]+bundled\(vaptvupt-codec\) = 2\.65\.13$' "$spec" && \
   grep -Eq '^Provides:[[:space:]]+vaptvupt = %\{version\}-%\{release\}$' "$spec" && \
   grep -Eq '^Obsoletes:[[:space:]]+vaptvupt < %\{version\}$' "$spec" && \
   grep -Fq 'WITH_SDK=0 WITH_PQBOX=0' "$spec" && \
   grep -Fq 'INSTALL_LEGACY_ALIAS=0' "$spec" && \
   grep -Fq 'INSTALL_LICENSES=0' "$spec" && \
   grep -Fq '%{_bindir}/zupt' "$spec" && \
   ! grep -Fq '%{_bindir}/vaptvupt' "$spec"; then
    pass 'openSUSE spec source, license, features and alias policy'
else
    fail 'openSUSE spec source, license, features or alias policy'
fi

check_opensuse_manpage_suffix() (
    set -Eeuo pipefail
    local work suffix count
    work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-rpm-manpage.XXXXXXXX") || exit 1
    trap 'rm -rf -- "$work"' EXIT
    for suffix in .gz .xz ''; do
        if [[ -n $suffix ]]; then
            rpmspec -P --define '_mandir /usr/share/man' \
                --define "ext_man $suffix" "$spec" \
                > "$work/parsed" 2> "$work/errors" || {
                cat -- "$work/errors" >&2
                exit 1
            }
        else
            rpmspec -P --define '_mandir /usr/share/man' --undefine ext_man \
                "$spec" > "$work/parsed" 2> "$work/errors" || {
                cat -- "$work/errors" >&2
                exit 1
            }
        fi
        count=$(grep -Fxc "/usr/share/man/man1/zupt.1$suffix" "$work/parsed") || {
            printf 'cannot count expanded man-page path for suffix %q\n' "$suffix" >&2
            exit 1
        }
        [[ $count == 1 ]] || {
            printf 'incorrect expanded man-page path for suffix %q\n' "$suffix" >&2
            exit 1
        }
    done
)

check_opensuse_parser_status() (
    set -Eeuo pipefail
    local work real_grep real_rpmspec control status
    work=$(mktemp -d "${TMPDIR:-/tmp}/zupt-rpm-parser-status.XXXXXXXX") || exit 1
    trap 'rm -rf -- "$work"' EXIT
    real_grep=$(type -P grep) || exit 1
    real_rpmspec=$(type -P rpmspec) || exit 1
    [[ $real_grep == /* ]] || real_grep=$PWD/$real_grep
    [[ $real_rpmspec == /* ]] || real_rpmspec=$PWD/$real_rpmspec
    # Forward real output before failing, so plausible output cannot hide an
    # unsuccessful parser or counter. Other grep invocations remain unchanged.
    cat > "$work/grep" <<'TOOL' || exit 1
#!/bin/sh
"${ZUPT_TEST_REAL_GREP:?}" "$@" || exit "$?"
if [ "${ZUPT_TEST_PARSER_CONTROL:-}" = grep ] &&
   [ "${1:-}" = -Fxc ] && [ "${2:-}" = /usr/share/man/man1/zupt.1.gz ]; then
    printf 'controlled grep failure after complete output\n' >&2
    exit 73
fi
TOOL
    cat > "$work/rpmspec" <<'TOOL' || exit 1
#!/bin/sh
"${ZUPT_TEST_REAL_RPMSPEC:?}" "$@" || exit "$?"
if [ "${ZUPT_TEST_PARSER_CONTROL:-}" = rpmspec ]; then
    printf 'controlled rpmspec failure after complete output\n' >&2
    exit 73
fi
TOOL
    chmod 0755 "$work/grep" "$work/rpmspec" || exit 1
    for control in success grep rpmspec; do
        if PATH="$work:$PATH" ZUPT_TEST_REAL_GREP="$real_grep" \
            ZUPT_TEST_REAL_RPMSPEC="$real_rpmspec" ZUPT_TEST_PARSER_CONTROL="$control" \
            check_opensuse_manpage_suffix > "$work/$control.out" 2> "$work/$control.err"; then
            status=0
        else
            status=$?
        fi
        printf 'RPM helper status control: %s exit=%s\n' "$control" "$status" || exit 1
        if [[ $control == success ]]; then
            [[ $status == 0 && ! -s $work/$control.out && ! -s $work/$control.err ]] || exit 1
        else
            [[ $status == 1 ]] || {
                printf 'RPM helper accepted %s failure after complete output\n' "$control" >&2
                exit 1
            }
            grep -Fxq "controlled $control failure after complete output" \
                "$work/$control.err" || { cat -- "$work/$control.err" >&2; exit 1; }
            if [[ $control == grep ]]; then
                grep -Fq 'cannot count expanded man-page path' "$work/$control.err" || {
                    cat -- "$work/$control.err" >&2
                    exit 1
                }
            fi
        fi
    done
)

if grep -Fq 'LICENSE-BSD-3-Clause' packaging/build-deb.sh && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/build-deb.sh && \
   [[ $(grep -Fc 'LICENSE-BSD-3-Clause' packaging/build-dmg.sh) -ge 2 ]] && \
   [[ $(grep -Fc 'LICENSE-CC0-1.0' packaging/build-dmg.sh) -ge 2 ]] && \
   grep -Fq 'LICENSE-BSD-3-Clause' packaging/build-appimage.sh && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/build-appimage.sh && \
   grep -Fq 'LICENSE-BSD-3-Clause' packaging/build-gui-appimage.sh && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/build-gui-appimage.sh && \
   grep -Fq 'LICENSE-BSD-3-Clause' .github/workflows/cross-platform.yml && \
   grep -Fq 'LICENSE-CC0-1.0' .github/workflows/cross-platform.yml && \
   grep -Fq 'LICENSE-BSD-3-Clause' .github/workflows/promote-release.yml && \
   grep -Fq 'LICENSE-CC0-1.0' .github/workflows/promote-release.yml && \
   grep -Fq 'LICENSE-BSD-3-Clause' packaging/debian/zupt.docs && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/debian/zupt.docs; then
    pass 'binary bundle paths preserve BSD-3-Clause and CC0-1.0 texts'
else
    fail 'a binary bundle path omits BSD-3-Clause or CC0-1.0 text'
fi

if grep -Fq 'LICENSE-BSD-3-Clause' gui/packaging/flatpak/dev.zupt.gui.yml && \
   grep -Fq 'LICENSE-CC0-1.0' gui/packaging/flatpak/dev.zupt.gui.yml && \
   grep -Fq 'ZUPT_WINDOWS_RUNTIME_NOTICES_DIR' gui/packaging/windows/build-windows.bat && \
   grep -Fq 'MANIFEST.txt' gui/packaging/windows/build-windows.bat && \
   grep -Fq 'LICENSE-BSD-3-Clause' packaging/windows/zupt-gui.iss && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/windows/zupt-gui.iss && \
   grep -Fq 'RuntimeNoticesDir' packaging/windows/zupt-gui.iss && \
   grep -Fq 'LICENSE-BSD-3-Clause' sdk/Makefile.sdk && \
   grep -Fq 'LICENSE-CC0-1.0' sdk/Makefile.sdk && \
   grep -Fq 'LICENSE-BSD-3-Clause' packaging/homebrew/zupt.rb && \
   grep -Fq 'LICENSE-CC0-1.0' packaging/nix/flake.nix && \
   grep -Fq 'LICENSEDIR' Makefile && \
   grep -Fq 'LICENSE-BSD-3-Clause' Makefile && \
   grep -Fq 'LICENSE-GUI' gui/install.sh; then
    pass 'auxiliary bundles install project and external-runtime notices'
else
    fail 'an auxiliary bundle omits project or external-runtime notices'
fi

if command -v rpmspec >/dev/null 2>&1; then
    if check_opensuse_manpage_suffix && check_opensuse_parser_status; then
        pass 'openSUSE spec expands man-page paths and rejects failed parser/count commands'
    else
        fail 'openSUSE spec rpmspec parse or man-page expansion'
    fi
else
    skip 'rpmspec unavailable'
fi

if command -v shellcheck >/dev/null 2>&1; then
    shell_files=(
        packaging/build-deb.sh
        packaging/build-rpm.sh
        packaging/build-appimage.sh
        packaging/build-gui-appimage.sh
        packaging/build-gui-deb.sh
        packaging/build-gui-rpm.sh
        packaging/build-portable-gui.sh
        gui/packaging/appimage/build-appimage.sh
        packaging/build-dmg.sh
        packaging/opensuse/source-audit.sh
        scripts/check-source-only.sh
        scripts/export-opensuse-package.sh
        scripts/test-installed-zupt.sh
        tests/test_source_only.sh
        tests/test_packaging_syntax.sh
    )
    if shellcheck -x "${shell_files[@]}"; then
        pass 'ShellCheck tracked shell scripts'
    else
        fail 'ShellCheck tracked shell scripts'
    fi
else
    skip 'ShellCheck unavailable'
fi

for workflow in .github/workflows/*.yml; do
    if grep -Eq 'pull_request_target:' "$workflow"; then
        fail "$workflow uses pull_request_target"
    else
        pass "$workflow avoids pull_request_target"
    fi
    if grep -Eqi 'git[[:space:]]+push|credential\.helper[[:space:]]+store' "$workflow"; then
        fail "$workflow contains unsafe publishing command"
    else
        pass "$workflow avoids direct Git credential mutation"
    fi
done

printf 'SUMMARY: PASS=%d FAIL=%d SKIP=%d\n' "$pass_count" "$fail_count" "$skip_count"
((fail_count == 0))
