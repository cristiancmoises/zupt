# ZUPT GUI

[English installation guide](../INSTALL.md#gui) |
[Português do Brasil](../DOCUMENTACAO.pt-BR.md#interface-gráfica)

The desktop application in this source tree uses Rust and Qt Quick. It starts
the local ZUPT CLI for archive, disk and key operations. The About tab shows
the selected CLI's version and capabilities. Historical release packages and
their checksums are available from the [5.2.10 release page](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.10).

## Requirements

Install Rust 1.93 or newer, a C++ compiler, qmake and Qt 6 development files.
Qt Quick, Controls, Dialogs, Layouts and a platform plugin are needed at
runtime. For Apple Silicon with Apple Clang 21, use Qt 6.11.1 or a later
version containing the [ARM intrinsic fix](https://github.com/qt/qtbase/blob/v6.11.1/src/corelib/thread/qyieldcpu.h).
Select the Qt 6 executable with `QMAKE` when several qmake versions are installed.

## Run from the source tree

```sh
make gui
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

`make gui` builds both executables. The source launcher accepts `--extract
ARCHIVE` or `--compress FILE...`. A file-manager drop selects the initial
operation from the first item. To check a build and its matching CLI, run:

```sh
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software ZUPT_BIN="$PWD/zupt" gui/zupt-gui --selftest
make check-gui
```

The self-test waits for a rendered six-tab window and a responsive CLI.
`make check-gui` runs Rust controller and worker tests, QML interaction
tests, and archive, password, recipient-key and disk-image workflows using
the built CLI. `make check-gui-reference` runs the retained Python reference
suite and requires PySide6 or PyQt6. Keep `make check` for the core CLI and SDK
checks on hosts without a desktop toolkit.

The GUI runs commands directly with separate argument and password channels.
Each operation has a time limit of two hours. Closing the window requests
cancellation and waits for the workers up to the shutdown deadline. CLI output
is bounded. Inspect the destination after an interrupted disk restore.

The GUI sends passwords through an anonymous pipe using `--pass-fd 0`.
Passwords are absent from child command arguments and the GUI command log;
no password file is created. This requires a CLI supporting `--pass-fd`.
Passwords must be 1–255 UTF-8 bytes without NUL, CR, or LF. The worker keeps its copy in a zeroizing buffer. A Qt input field can retain a
copy until it is cleared.

The GUI honors explicit CLI capabilities, including fixed VaptVupt levels.
When level selection is unavailable for AUTO/VaptVupt, select LZHP to choose
a compression level. Older C banners retain their existing level controls.

## Functions

| Area | Function |
|---|---|
| Keys | Generate keys supported by the selected CLI build |
| Compress | Select input, compression settings, and an available encryption mode |
| Extract | Detect archive encryption, request the needed credential, and extract |
| Verify | Inspect archive metadata or run the CLI integrity check |
| About | Display the selected CLI version and capabilities |
| Disk | Front end for the CLI disk backup and restore commands |

Windows supports raw-device backup and regular image-file restore. Linux and
macOS also support restore to supported raw devices after archive and capacity
checks. Disk operations can require additional operating-system privileges. Run only
the specific CLI operation that needs them; do not run the whole desktop session
as root.

## Desktop integration

`gui/install.sh --user` installs the integration supported by that script for
the current user. Review the script and its destination paths before running
it. File-manager menus and file associations differ across desktops and
operating systems and must be tested on the target system.

The installer also places the English and pt-BR user guides under
`PREFIX/share/doc/zupt-gui/docs/`, with `SECURITY.md` and `DISTRIBUTION.md`
in the parent documentation directory. A `DATADIR` override changes the
`share` location. Use `--destdir` to inspect a temporary installation without
modifying the host. `bash tests/test_packaging_syntax.sh` checks the actual
staged bytes and modes, custom paths and rejection of missing guides; it
does not build or approve a native package. Links to source headers and
test scripts still require the source checkout.

## Packaged GUI builds

The Rust GUI DEB and RPM contain an executable for the build architecture
and depend on Qt 6 and a matching CLI. The RPM also produces an offline
source package. The portable `.zupt` source bundle includes the Rust
application, QML, checksummed dependencies and notices. After verification
and extraction, follow its README.txt to build on the destination host.

On Linux the downstream AppImage helper bundles the GUI and CLI. It requires
the Qt 6 runtime and QML modules on the host. Its build requires a verified
type-2 runtime and the corresponding license/source compliance record in
`APPIMAGE_RUNTIME_COMPLIANCE_FILE`.

The Windows installer build needs the x64 MSVC developer shell, Rust 1.93,
Qt 6.8.3 for MSVC, Python 3 and Inno Setup 6. Download the 6.8.3 source ZIPs
for qtbase, qtdeclarative, qtsvg, qttools and qttranslations from the
[Qt release archive](https://download.qt.io/archive/qt/6.8/6.8.3/submodules/).
The following PowerShell commands prepare their original notices, verify
their release hashes and build the installer from the repository root:

```powershell
$work = Join-Path $env:TEMP ("zupt-installer-" + [guid]::NewGuid().ToString('N'))
$qtNotices = Join-Path $work 'qt-notices'
$provided = Join-Path $work 'provided-notices'
New-Item -ItemType Directory -Path $provided -Force | Out-Null
python scripts/prepare-qt-runtime-notices.py --archives C:\Downloads\qt-6.8.3 --output $qtNotices
if ($LASTEXITCODE -ne 0) { throw 'Qt source verification failed' }
Copy-Item "$qtNotices/MANIFEST.txt", "$qtNotices/QT-NOTICE.txt", `
    'packaging/windows/MSVC-RUNTIME-NOTICE.txt' -Destination $provided
$env:ZUPT_QT_LICENSES_DIR = Join-Path $qtNotices 'qt-licenses'
$env:ZUPT_WINDOWS_RUNTIME_NOTICES_DIR = $provided
pwsh -File scripts/build-rust-gui-windows.ps1 -OutputDirectory "$work/product"
```

Setup checks the installed Microsoft Visual C++ v14 x64 runtime against the
compiler version used for the build. A machine missing the prerequisite
can obtain it from [Microsoft](https://aka.ms/vc14/vc_redist.x64.exe).
The package uses the Windows Direct3D 11 runtime and Qt Quick's built-in
software renderer.

Verify each package on its intended platform before
distributing it. Historical release artifacts retain their original formats.

## Troubleshooting

```sh
qmake -query QT_VERSION
zupt --version
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software ZUPT_BIN=/absolute/path/to/zupt gui/zupt-gui --selftest
```

Set `ZUPT_DEBUG=1` to show the executable paths and result of CLI discovery
on standard error. If startup fails, include the platform, Qt version, selected CLI version and
the non-sensitive diagnostic in the report. Qt reports a missing platform or
QML plugin on standard error. On Linux a Wayland session can retry once with
XWayland when the first window never becomes visible and an X display is
available. Set `ZUPT_NO_XCB_FALLBACK=1` to keep the original backend.

## License

The current GUI source is AGPL-3.0-or-later. Published historical revisions
include MIT notices whose grants remain applicable to the exact material
distributed under them. See `gui/LICENSE-GUI`, the 5.2.2 licensing erratum in
`CHANGELOG.md`, and the repository-level license notices.
