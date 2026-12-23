# ZUPT GUI

[English installation guide](../INSTALL.md#gui) |
[Português do Brasil](../DOCUMENTACAO.pt-BR.md#interface-gráfica)

The desktop application in this source tree uses Rust and Qt Quick. It starts
the local ZUPT CLI for archive, disk and key operations. The About tab shows
the selected CLI's version and capabilities. Historical release packages and
their checksums are available from the [5.2.11 release page](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11).

## Requirements

Install Rust 1.93 or newer, a C++ compiler, qmake and Qt 6 development files.
Qt Quick, Controls, Dialogs, Layouts and a platform plugin are needed at
runtime. For Apple Silicon with Apple Clang 21, use Qt 6.11.1 or a later
version containing the [ARM intrinsic fix](https://github.com/qt/qtbase/blob/v6.11.1/src/corelib/thread/qyieldcpu.h).
Select the Qt 6 executable with `QMAKE` when several qmake versions are installed.

### Desktop layout in 5.2.12

The complete ZUPT “Compress & Protect” logo appears in the header.
Its shield, name and slogan keep their original proportions. Six tabs
share a compact navigation bar. A cyan line identifies the selected tab.
Path labels remain visible after a file is selected. The bottom bar shows
CLI readiness. The default window is 880 × 640 and the minimum is 720 × 500.

Run `make check-vault` to capture the desktop as `captures/desktop.png`.
Set `ZUPT_DEMO_COMPACT=1` to repeat the native playback and captures with
a 720 × 500 window. Use a fresh output directory for every run.

The test driver requests redraws and waits for successive `frameSwapped`
notifications with stable lock-button geometry before capturing media views.
The existing deadline still fails runs that cannot complete.
Set `ZUPT_DEMO_CAPTURE_DELAY=1` to inject a 180 ms GUI-thread pause in each
media capture sequence. This exercises controlled scheduling delays with
synthetic media. Keep these runs separate from performance comparisons.

### Media vault in 5.2.12

Install Qt Multimedia headers before building, its QML module and multimedia
backend for video playback, and Qt Image Formats for WebP. When Qt modules
are installed in separate prefixes, set `ZUPT_QT_MULTIMEDIA_INCLUDE` to the
directory containing `QtMultimedia/QMediaPlayer` and add the corresponding
library, QML and plugin directories to the Qt search paths. Builds without
Multimedia headers cannot play audio or video; image and text previews remain available.

PDF previews additionally require Qt PDF headers and libraries. For separate
prefixes, set `ZUPT_QT_PDF_INCLUDE` to the directory containing
`QtPdf/QPdfDocument` and `ZUPT_QT_PDF_LIBRARY` to its library directory.
Keep the Qt modules compatible with the Qt runtime used by the application.
Without PDF support the vault reports a preview error for PDF files.

The document provider regression uses synthetic PDF pages held in memory:

```sh
work=$(mktemp -d)
c++ -std=c++17 -fPIC -no-pie -DZUPT_PDF rust/gui/tests/vault_documents.cpp \
  -o "$work/vault-documents" $(pkg-config --cflags --libs Qt6Quick Qt6Pdf)
QT_QPA_PLATFORM=offscreen "$work/vault-documents"
rm -r "$work"
```

For the complete document workflow, use a matching CLI and build with both
Qt PDF and Qt Multimedia enabled. The fixture generator creates temporary
hybrid-recipient keys and an encrypted archive, then tests, extracts and
compares it before the GUI run. The native driver opens the actual window,
backend and CLI; it checks wrong-key rejection, literal UTF-8 text, Word and
spreadsheet documents, queued edits saved to a new archive, copying a member
out, PDF navigation, audio playback controls, invalid documents and locking. It also
checks that the viewer leaves no extracted files in its isolated directory.

```sh
work=$(mktemp -d)
export ZUPT_BIN="$(command -v zupt)"
python3 rust/gui/tests/document-fixture.py "$work/fixture" --cli "$ZUPT_BIN"
ZUPT_DOCUMENT_FIXTURE="$work/fixture" ZUPT_DOCUMENT_OUTPUT="$work/result" \
  CARGO_TARGET_DIR="$work/target" QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
  cargo run --locked --offline --manifest-path rust/gui/Cargo.toml --example vault_documents
# Retain the exit status and any needed test logs before removing the workspace.
rm -r "$work"
```

With the matching CLI, use **Extract → Open vault**. [Media formats and limits](../docs/USER_GUIDE.md#media-vault)

Screenshots from the running Rust/Qt application with Qt 6.12 on GNU Guix,
captured with synthetic images and videos in a password-protected archive.
The [main README](../README.md#desktop-application-and-media-vault) shows
every supported format; `make vault-screenshots` reproduces them.

[![The vault gallery](../docs/images/vault-gallery.png)](../docs/images/vault-gallery.png)

| GIF | Animated WebP |
| --- | --- |
| ![Coral animation](../docs/images/vault-gif.png) | ![Eclipse animation](../docs/images/vault-webp.png) |
| MP4 | WebM |
| ![Solstice playback with position slider](../docs/images/vault-mp4.png) | ![Arctic playback with position slider](../docs/images/vault-webm.png) |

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
the built CLI. Keep `make check` for the core CLI and SDK checks on hosts
without a desktop toolkit.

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

### Reproduce the vault playback test

Use a qualified native Qt 6 test environment with FFmpeg, animated WebP,
GIF and working MP4/WebM decoders. Run `make check-vault` to build the GUI,
create synthetic samples and capture the desktop, gallery and four previews.
The printed workspace contains `demo/` and `captures/`. To run the same
check directly with an existing matching CLI, use the repository root.

```sh
export ZUPT_BIN="$PWD/zupt"
work=$(mktemp -d)
sh rust/gui/tests/media-fixture.sh "$work/demo"
export ZUPT_DEMO_ARCHIVE="$work/demo/demo.zupt" ZUPT_DEMO_OUTPUT="$work/captures"
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software cargo run --release --locked --offline \
  --manifest-path rust/gui/Cargo.toml --example vault_playback
```

### Benchmark the GUI and check vault privacy

Use a Linux desktop test environment with Python 3.11 or later and the media
dependencies above. Run `make bench-gui GUI_BENCH_RUNS=5`. The command creates
a private workspace and prints its location. Review `measurements/metrics.json`
and the six screenshots under each `measurements/run-*/`. Only run this
driver against synthetic media. Each run starts a fresh native Qt process,
opens the same encrypted sample and uses the matching CLI. The normal desktop
executable contains no benchmark mode.

| Metric | Measurement |
| --- | --- |
| `ready_us` | From GUI setup and CLI discovery to the first ready observation |
| `denied_us`, `unlock_us` | Wrong password rejection and successful authentication in separate attempts |
| `gallery_us` | From observing unlock to ten loaded thumbnails and two video tiles |
| `gif_us`, `webp_us` | Selection to an observed change of frame |
| `mp4_us`, `webm_us` | Selection until a video track reports playback beyond one second |
| `lock_us` | Synchronous close, clearing the catalog and checking that further preview requests fail |
| `tick_p95_us`, `tick_max_us` | Intervals of a 16 ms Qt timer, including rendering and capture overhead |
| `gui_peak_kib` | Linux peak resident memory of the GUI process, excluding the CLI and GPU |

The driver samples presentation every 40 ms. Timing includes event scheduling.
The lock time does not measure OS memory erasure or the child process exit.
Each video must pause, mute, seek and resume. The five media screenshots must contain
varying pixels in the central image area. The driver checks that the encrypted
input remains unchanged and rejects extra files beside the input, in the
capture directory or in the benchmark working directory. Each process gets
a private temporary path under the workspace. After exit, only empty directory
trees may remain there. On lock the driver checks that thumbnails, playback
and selection have cleared and the backend refuses new reads. It checks both
output streams for the fixture names and passwords before reporting numeric
results. These checks cannot rule out unrelated OS or decoder caches.

The report records the CLI, driver and archive SHA-256 digests. For repeatable
comparisons use the same machine, software renderer, Qt build, codecs, fixture
and CPU allocation. Use 20 or more samples to estimate the 95th percentile.
For fewer than 20, nearest-rank p95 is the largest sample. Establish a reviewed
baseline before supplying a JSON object of positive integer p95 limits through
`ZUPT_GUI_LIMITS`. For example, a file containing `{"lock_us": 100000}`
checks a 100 ms ceiling. Calibrate that value for the target machine.
Without limits the run enforces functional and privacy checks and reports
timings without a performance verdict. Provide an existing synthetic archive to
the driver for direct comparisons between builds.

```sh
ZUPT_BIN="$PWD/zupt" python3 -B rust/gui/tests/bench_gui.py \
  --runner build/rust/release/examples/vault_playback \
  --archive "$work/demo/demo.zupt" --output "$work/comparison" --runs 20
```

## Functions

| Area | Function |
|---|---|
| Keys | Generate keys supported by the selected CLI build |
| Compress | Select input, compression settings, and an available encryption mode |
| Extract | Unlock an encrypted media gallery or extract files to a destination |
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
