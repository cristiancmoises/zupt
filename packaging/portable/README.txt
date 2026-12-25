ZUPT graphical interface — portable Rust source bundle
======================================================

The archive contains the Rust GUI, its Qt Quick interface, Cargo.lock, bundled
Rust dependency sources and notices, platform launchers, desktop artwork and
the English and Brazilian Portuguese user guides. Build it for the machine
where it will run. The matching ZUPT command is supplied separately.

Build from the extracted directory
----------------------------------

Install Rust 1.93, a C++ compiler, Qt 6 development files and qmake. On Windows,
use the x64 MSVC developer environment with the corresponding MSVC Qt build.
Use the same Qt installation at build time and at runtime. Qt Quick Controls,
Dialogs, Layouts and a platform plugin are required. Select the Qt 6 qmake
using QMAKE if multiple Qt installations share the machine.

For the media vault, add Qt Image Formats for WebP, Qt Multimedia headers
at build time, its QML module and a playback backend with the desired codecs.
Open an encrypted archive under Extract, enter the password or select the
matching private key, then choose Open vault. Lock vault closes the reader.

  cargo build --locked --offline --manifest-path rust/gui/Cargo.toml --features desktop --bin zupt-gui --release --target-dir build/rust

The vendor licenses accompany the Rust sources. The GUI dependency checksums
and upstream archive digests are in rust/gui/vendor. The root rust/vendor
inventory also records shared crates used by the rest of ZUPT.

Run
---

Install the matching ZUPT CLI (5.2.12), place its executable next to the
launcher or set ZUPT_BIN to its absolute path. Run the launcher for this host:

  Windows:  zupt-gui.bat
  macOS:    bash zupt-gui.command
  POSIX:    bash zupt-gui.sh

The .zupt format restores file contents but does not restore executable permissions.
For the macOS Finder launcher, use chmod u+x zupt-gui.command after verifying
and building the bundle. The launchers forward archive paths and other
arguments directly to the built GUI. Pass --selftest to verify CLI discovery
and the six-tab Qt window in a graphical session.

Documentation
-------------

docs/USER_GUIDE.md and docs/GUIA_USUARIO.pt-BR.md describe archive operations.
SECURITY.md, DISTRIBUTION.md, AUDIT.md, INSTALL.md and THREAT_MODEL.md accompany
the guides. Repository references to CLI source and tests require the full
checkout. Consulte DOCUMENTACAO.pt-BR.md para orientações em português.

The application is licensed under AGPL-3.0-or-later. LICENSE-GUI and the 5.2.2
erratum in CHANGELOG.md describe historical MIT grants and their scope.
ASSET-PROVENANCE.md records the source and license of the included artwork.
