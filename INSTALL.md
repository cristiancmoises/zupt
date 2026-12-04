# Installing ZUPT

The current development checkout defaults to Rust on Linux and macOS and requires
Rust/Cargo 1.93 or later. Native Windows builds use the MSVC script below.
Platform and release qualification remain in progress. Release
downloads and pinned recipe checksums below describe the published 5.2.10
artifacts; they do not identify a published Rust migration release.

This guide covers the ZUPT 5.2.10 CLI and optional desktop GUI, using desktop
archive format 1.6. The canonical source is [GitHub](https://github.com/cristiancmoises/zupt).
Obtain signed tags, official packages and `SHA256SUMS` from the
[release page](https://github.com/cristiancmoises/zupt/releases), and select the
asset matching your operating system and architecture. Historical assets keep
their original tar/ZIP/DMG or native formats.

## Choosing an installation method

- Build from the immutable source tag when you want the upstream source-only
  path described below.
- Use a distribution package only when it matches your distribution release
  and architecture.
- Release-page DEB/RPM/SRPM and the five `.zupt` bundles are separate artifacts.
  Their presence does not make them part of the
  Git tree or upstream source archive. Use only artifacts whose release notes
  record a successful format-specific test for your target.

## 5.2.10 bundle formats and verification

The 5.2.10 bundle contract uses five genuine, unencrypted VaptVupt level-9
`.zupt` containers. Obtain the matching assets from the selected release page:

| Bundle | Contents and prerequisites |
|---|---|
| `zupt-5.2.10-source.zupt` | Exact final signed source tree; a trusted desktop Zupt decoder is needed to unpack it. |
| `zupt-5.2.10-linux-x86_64.zupt` | Static-musl Linux x86_64 CLI and complete runtime notices. |
| `zupt-5.2.10-windows-x86_64.zupt` | Native x86_64 CLI and five mandatory MinGW/GCC runtime notices; no Qt GUI. |
| `zupt-5.2.10-macos-arm64.zupt` | CLI-only `ZUPT-5.2.10-macOS-arm64.dmg`; not a universal binary or Qt GUI. |
| `zupt-gui-5.2.10-portable.zupt` | Frontend source/scripts/notices; Python, PySide6 or PyQt6, and a matching `zupt` CLI remain external. |

Native packages are `zupt_5.2.10_amd64.deb`, CLI binary/source RPMs
`zupt-5.2.10-0.{x86_64,src}.rpm`, `zupt-gui_5.2.10_all.deb`, and GUI
`zupt-gui-5.2.10-1.{noarch,src}.rpm`. Do not install an SRPM as a binary package.
AppImage, AppDir, Flatpak and platform GUI installers are not in this delivery.

In an empty directory, save your package, the [SHA-256 checksum list](https://github.com/cristiancmoises/zupt/releases/download/v5.2.10/SHA256SUMS),
its [detached signature](https://github.com/cristiancmoises/zupt/releases/download/v5.2.10/SHA256SUMS.asc),
and the [public signing key](https://github.com/cristiancmoises/zupt/releases/download/v5.2.10/release-key.asc).
The [Codeberg release](https://codeberg.org/berkeley/zupt/releases/tag/v5.2.10) provides the same files.

Run `gpg --show-keys --fingerprint release-key.asc`. Confirm that the file contains one
public key and verify its full fingerprint through an independently trusted channel. The expected fingerprint is
`0CFA43B9AA9642EAAF2BE983C4C661C9ECFB46E8`.
Then verify the signed list and the file you downloaded. This example checks the source bundle.

```sh
gpg --dearmor --output release-key.gpg release-key.asc &&
gpgv --keyring ./release-key.gpg SHA256SUMS.asc SHA256SUMS &&
awk '$2 == "zupt-5.2.10-source.zupt"' SHA256SUMS | sha256sum --check -
```

To check another package against the verified list, repeat the last line with its exact filename inside the double quotes.
If you downloaded all packages and the public key, `sha256sum --check SHA256SUMS` checks all 12 entries.
Once the source bundle reports `OK`, test and extract it.

```sh
zupt test zupt-5.2.10-source.zupt &&
zupt extract -o source-check zupt-5.2.10-source.zupt
```

Use a new extraction directory and inspect the restored files. A trusted 5.2.9
desktop CLI is one bootstrap option for plain format-1.6 bundles. Validate
compatibility with the selected release; this does not imply encrypted/PQ
interoperability. Do not rename a tarball to `.zupt`.
Extraction restores regular file contents, not executable modes. For the
verified Linux CLI bundle, restore only its executable permission:

```sh
zupt test zupt-5.2.10-linux-x86_64.zupt
zupt extract -o linux-check zupt-5.2.10-linux-x86_64.zupt
chmod u+x linux-check/zupt-5.2.10-linux-x86_64/zupt
linux-check/zupt-5.2.10-linux-x86_64/zupt --version
```

Forge-generated source archives and standard SRPM build inputs are separate
internal/downstream inputs, not manually uploaded `.tar.gz` release downloads.

The manifest and signature must match the exact files being installed. A local
extracted DEB/RPM smoke test is not a native installation test; see
[DISTRIBUTION.md](DISTRIBUTION.md) for the required package gates. Earlier
artifacts signed with the legacy key
`CF8BA569591B6E7F4D24B0736C95BFAE0646DCCA` retain their own verification scope.

## Historical releases (not current validation)

Historical assets retain their release-specific formats and signatures. Use the
matching extraction tool and verification instructions, and keep earlier tags
and checksums immutable. The [audit history](AUDIT.md#recorded-validation-and-historical-results)
summarizes prior outcomes; they do not qualify a different release or package.

## Build requirements

The default CLI build requires:

- Rust and Cargo 1.93 or later;
- a C toolchain for linking and the independent C compatibility tests;
- GNU make;
- the platform C library, math library, and threading support;
- standard build utilities including `gzip` for installation and source export.

It does not need a vendored binary, OpenSSL, libargon2, `libvuptsdk`, or
`libpqvaptvupt`. Dependencies must be installed before the build; `make` does
not download anything. Cargo builds the bundled source dependencies with
`--locked --offline`. The normal build cache is `build/rust`; use
`RUST_TARGET_DIR` to place it elsewhere. Check `rustc --version` and
`cargo --version`: older distribution releases may ship an insufficient toolchain.

Typical package-manager commands are:

```sh
# Debian / Ubuntu
sudo apt install build-essential cargo rustc gzip

# Fedora / RHEL family
sudo dnf install gcc make rust cargo gzip

# openSUSE
sudo zypper install gcc make rust cargo gzip

# Arch Linux
sudo pacman -S base-devel rust gzip
```

Package names can differ by distribution release. These commands are examples,
not a statement that 5.2.10 has been accepted into each distribution repository.

### Native Windows development build

Use PowerShell 7.2 or later in an x64 MSVC developer environment with the Windows
SDK and Rust 1.93.0 for `x86_64-pc-windows-msvc` already installed. From this source
checkout, choose a new output directory and run:

```powershell
./scripts/build-rust-windows.ps1 -OutputDirectory out/windows-rust
./tests/test_windows_rust_products.ps1 -Products out/windows-rust
```

The script builds offline with the committed lockfiles. It rejects existing
output directories and Rust compiler flag overrides, and selects the static CRT.
Output includes `bin/zupt.exe`, `bin/zuptsdk.dll`, `include/zuptsdk.h`,
`lib/zuptsdk.lib` (DLL import library), and `lib/zuptsdk-static.lib` (static library).
Static C consumers use `/MT` and the libraries recorded in
`lib/native-static-libs.txt`. The product test compiles independent C callers
against both SDK forms and tests CLI round trips and runtime dependencies.
Native Windows qualification is still in progress. Redistribution must also
include the project and dependency notices described in [DISTRIBUTION.md](DISTRIBUTION.md).

## Build and test from source

After verifying and extracting the source bundle above, enter and audit its
tree. Restore execute permission on the source checker and the three test
wrappers that execute themselves through temporary symlinks:

```sh
cd source-check/zupt-5.2.10-source
chmod u+x scripts/check-source-only.sh \
  tests/test_frama_aes_nist_wrapper.sh \
  tests/test_frama_ans_decode_bounds_wrapper.sh \
  tests/test_jasmin_source_wrapper.sh
bash scripts/check-source-only.sh --tree .
```

A Git checkout retains tracked execute modes. For a release-pinned build,
select and verify a published signed tag as described in the
[source-build guide](docs/USER_GUIDE.md#build-from-source). Build the source-only feature set with:

```sh
scripts/check-source-only.sh --tree .
make clean
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 1)" \
  WITH_SDK=0 WITH_PQBOX=0 V=1
make WITH_SDK=0 WITH_PQBOX=0 check
./zupt --version
./zupt --help
```

Pin downstream recipes to the selected signed tag and verify the source digest.
Never bypass checksum verification to make a mismatched recipe work.

The default build provides the native password, ML-KEM-768 + X25519 hybrid
`--pq`, and ML-KEM-768 `--pq-only` paths. See `SECURITY.md` and
`THREAT_MODEL.md` before selecting an encryption mode.

For password encryption, prefer one of the explicit non-argv inputs:

```sh
# Interactive, without terminal echo; compress confirms the password.
zupt compress --password-prompt backup.zupt files/

# Read the first line of a mode-0600 file.
zupt test --pass-file /secure/path/password.txt backup.zupt

# Read the first line from an inherited descriptor.
zupt extract --pass-fd 3 -o restored backup.zupt 3</secure/path/password.txt
```

`-p/--password PASSWORD` remains available for compatibility, but the password
can be visible in shell history and process listings. `--pass-file` and
`--pass-fd` reject empty, NUL-containing, or overlong input and remove the
line-ending delimiter.

`make check` is the downstream-safe test gate. `make test-all` runs the broader
upstream suite. Optional tests remain conditional on their corresponding
system-built dependencies and must be reported as skipped when unavailable.

## Install

The upstream default prefix is `/usr/local`:

```sh
sudo make WITH_SDK=0 WITH_PQBOX=0 install
zupt --version
```

For a distribution-style `/usr` installation, or when building a package:

```sh
make DESTDIR="$pkgroot" PREFIX=/usr \
  WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0 install
```

`DESTDIR` stages the files below a package root; it is not embedded in installed
paths. `PREFIX`, `BINDIR`, `LIBDIR`, `INCLUDEDIR`, and `MANDIR` can be overridden
without replacing packager-supplied compiler or linker flags.

The default installation provides `zupt`. To install the `vaptvupt` command
and manual-page compatibility aliases for versions 3.0.0 through 5.2.1, use:

```sh
sudo make INSTALL_LEGACY_ALIAS=1 install
```

The openSUSE main package installs `/usr/bin/zupt` as the primary command and
does not need the optional compatibility alias.

To remove an installation made with the same prefix:

```sh
sudo make PREFIX=/usr/local uninstall
```

### Downstream recipe validation

For an installation, select an official published release and its matching
recipe. Verify the recipe source URL,
checksum and exact signed source commit, then build and test it with the
target package manager.

The Rust development recipes for Arch, Homebrew, Guix and Nix pin the same
source archive at commit `f63172cb1bc63607e8770dee4ef483e1747d97dd`.
The Arch and Homebrew development packages install the Rust CLI and C ABI SDK,
including the bundled dependency notices. Their development package versions
append the short source revision to the CLI version. The signed v5.2.10
release recipes remain available separately.

On x86_64 Arch Linux, install the PKGBUILD dependencies and build the package.

```sh
cd packaging/aur/zupt-rust-dev
makepkg --cleanbuild
```

For Homebrew, put the formula in a local tap. From the repository root,
create the tap once, then install and test its source build.

```sh
brew tap-new local/zupt-dev
install -m 0644 packaging/homebrew/zupt-rust-dev.rb "$(brew --repo local/zupt-dev)/Formula/zupt-rust-dev.rb"
brew install --build-from-source local/zupt-dev/zupt-rust-dev
brew test local/zupt-dev/zupt-rust-dev
```

The Guix entry point selects the Qt desktop GUI
and includes its matching Rust CLI. From the repository root, build the store
output with `guix build -f packaging/guix/zupt.scm`.

The Nix flake defines separate x86_64 Linux outputs. Build the CLI with
`nix build ./packaging/nix#zupt` or the desktop GUI with
`nix build ./packaging/nix#zupt-gui`. The GUI package supplies its CLI on
the launcher's search path. Set `ZUPT_BIN` to select a different executable.
Inspect the resulting store output before changing a user profile.

## Optional system integrations

Rust implements the supported archive formats directly, including Argon2id and
SDK/PQBox recipient compatibility. It does not link the optional external
providers. `make sdk` builds ZUPT's own Rust C ABI library.

For the retained C implementation, the external SDK and PQBOX integrations are
independent and disabled by default:

```sh
# Requires a system libvuptsdk development package or explicit SDK_* flags
make IMPLEMENTATION=c WITH_SDK=1 WITH_PQBOX=0

# Requires a system libpqvaptvupt development package or explicit PQBOX_* flags
make IMPLEMENTATION=c WITH_SDK=0 WITH_PQBOX=1

# Enable both only when both system dependencies are installed
make IMPLEMENTATION=c WITH_SDK=1 WITH_PQBOX=1
```

The Makefile normally obtains flags from `pkg-config`. A packager may provide
`SDK_CPPFLAGS`/`SDK_LDLIBS` or `PQBOX_CPPFLAGS`/`PQBOX_LDLIBS` explicitly. A
missing dependency is an error: there is no download and no fallback to a local
precompiled library.

Textual assembly under `jasmin/` can be selected separately with
`WITH_JASMIN=1` on a supported x86_64 compiler target. The directory contains
Jasmin-generated outputs and a separately identified hand-written production
unit; it is off by default and the portable C implementations are the baseline
build. Do not infer that an architecture is supported until that target has
actually built and passed its tests.

## GUI

This checkout builds a Rust/Qt desktop frontend and the matching Rust CLI.
Use Rust 1.93 or newer, a C++ compiler, qmake and Qt 6 with Qt Quick Controls,
Dialogs, Layouts and the platform plugin for your desktop. On Apple Silicon
with Apple Clang 21, use Qt 6.11.1 or a later release containing the
[Qt ARM yield intrinsic fix](https://github.com/qt/qtbase/blob/v6.11.1/src/corelib/thread/qyieldcpu.h).

```sh
make gui
ZUPT_BIN="$PWD/zupt" gui/zupt-gui --version
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software ZUPT_BIN="$PWD/zupt" gui/zupt-gui --selftest
make check-gui
```

`make install-gui` installs the desktop executable, file-manager entry and
notices into the selected prefix. For a private staged installation use
`make DESTDIR=/absolute/path/to/staging PREFIX=/usr install-gui`. Install
the matching CLI with `make install`.

The published 5.2.10 portable frontend has its own instructions. For a Rust
portable source bundle built from this checkout, verify the archive and
follow its README.txt. Build from the extracted directory:

```sh
cargo build --locked --offline --manifest-path rust/gui/Cargo.toml --features desktop --bin zupt-gui --release --target-dir build/rust
ZUPT_BIN=/absolute/path/to/verified/zupt bash zupt-gui.sh
```

## Troubleshooting

If the CLI is not found, inspect the selected prefix:

```sh
command -v zupt
printf '%s\n' "$PATH"
```

If the GUI cannot find it, install the CLI in a directory on `PATH` or set
`ZUPT_BIN` to its absolute path. `VAPTVUPT_BIN` remains a compatibility
fallback. For graphical startup errors, check the selected Qt 6 installation
and its runtime module paths with `qmake -query` and run the headless test above.

For build failures, rerun with `V=1` and include the compiler target, full build
command, and first error in the issue report. Do not attach credentials,
private keys, passwords, or sensitive archives.

Report issues at:
`https://github.com/cristiancmoises/zupt/issues`.
