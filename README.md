# ZUPT

<img src="gui/assets/zupt-wordmark.png" alt="ZUPT — Compress &amp; Protect" width="320">

[English](README.md) | [Português do Brasil](README.pt-BR.md)

ZUPT is a backup archiver with VaptVupt compression and optional
authenticated encryption. It archives files and directories in `.zupt`
containers, supports multithreaded operation and provides a Rust/Qt desktop
interface.

**5.2.12 is a release candidate.** It tightens secure buffer handling in the
Rust SDK and includes the Android desktop archive reader. Existing archives
and keys need no conversion. See the [changes](CHANGELOG.md) and
[validation requirements](REGRESSION.md) before testing this branch.

The desktop window brings back the dark tabs and cyan underline from
5.2.10. The header displays the complete ZUPT “Compress & Protect” logo.
The status bar shows CLI availability.

**Media vault in 5.2.12.** In **Extract**, select an encrypted `.zupt`, enter
the password or choose the matching private key, then select **Open vault**.
Browse photos, animated GIF and WebP files, and videos inside the desktop
app. **Lock vault** closes the reader. [Formats, memory limits and Qt requirements](docs/USER_GUIDE.md#media-vault)

![ZUPT-GUI encrypted vault with ten image thumbnails and two video tiles](docs/images/vault-gallery.png)

See the [GIF](docs/images/vault-gif.png), [animated WebP](docs/images/vault-webp.png),
[MP4](docs/images/vault-mp4.png) and [WebM](docs/images/vault-webm.png)
previews. The screenshots use synthetic media and show the vault before
the desktop theme was restored.

Run `make check-vault` for native playback with synthetic media and
`make bench-gui` for repeated latency, memory and privacy checks.
See the [GUI benchmark protocol](gui/README.md#benchmark-the-gui-and-check-vault-privacy).

**Published release: ZUPT 5.2.11.** The command-line tool, SDK with a C ABI,
and Qt desktop application are implemented in Rust. The release tag and
this maintenance branch can differ; use the signed tag to reproduce the
published packages. The ZUPT SDK and the separately distributed
[libvuptsdk](https://git.securityops.co/cristiancmoises/libvuptsdk) are
distinct deliverables. Tests for one do not validate the other.

[Downloads](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11) ·
[Installation](INSTALL.md) · [User guide](docs/USER_GUIDE.md) ·
[Website](https://zupt.securityops.co)

New native recipient keys use ML-KEM-1024, combined with X25519 in the
recommended `--pq` mode. Existing ML-KEM-768 keys and archives remain readable;
archives encrypted to an old key retain its old profile. New keys and archives
require the updated reader. See [the versioned PQ profile](THREAT_MODEL.md#current-rust-native-pq-profile)
for migration commands, compatibility and validation limits.

**Archive compatibility.** Unencrypted archives still use format 1.6.
New encrypted archives use format 1.7 and require ZUPT 5.2.11 or a compatible
newer reader. ZUPT 5.2.11 can restore older encrypted backups; verify the
restore with your existing keys before retiring an older installation.

## Install

Download CLI bundles, desktop bundles and native packages from the
[release page](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11).
See [INSTALL.md](INSTALL.md) for platform requirements, checksum verification
and installation instructions.
Verify the detached signature on `SHA256SUMS` and then check the package
you downloaded. The tag's native CI tested the macOS DMG, but the public
macOS arm64 download is a portable `.zupt` bundle.


- **openSUSE Tumbleweed:** community packages are maintained in
  [OBS `home:cabelo:innovators`](https://build.opensuse.org/project/show/home:cabelo:innovators);
  see the [package page](https://software.opensuse.org/package/zupt).
- **GNU Guix:** the custom
  [Security Ops channel](https://git.securityops.com.br/cristiancmoises/securityops-channel)
  provides package definitions and channel setup instructions.
- **Other platforms:** use the release downloads or build from source below.

Thanks to Alessandro de Oliveira Faria
([Cabelo](https://build.opensuse.org/users/cabelo)) for helping maintain the
community openSUSE package.

## Command line

Create an archive, list its contents, test its integrity and restore it:

```sh
zupt compress backup.zupt documents/
zupt list backup.zupt
zupt test backup.zupt
mkdir -p restored
zupt extract -o restored backup.zupt
```

To encrypt a backup, enter the password interactively:

```sh
zupt compress --password-prompt encrypted.zupt documents/
mkdir -p restored-encrypted
zupt extract --password-prompt -o restored-encrypted encrypted.zupt
```

Unencrypted archives detect accidental corruption; they do not provide
confidentiality or cryptographic authentication. Keep the original data until
you have checked a restored copy. See `zupt --help`, `man zupt` and the
[user guide](docs/USER_GUIDE.md) for password files, post-quantum encryption
and additional options.

## Desktop interface

The desktop application in this checkout uses Rust and Qt Quick. Install Rust
1.93 or newer, a C++ compiler and Qt 6 development files, then run:

```sh
make gui
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

See the [GUI guide](gui/README.md) for setup and desktop workflows.

## Web interface

Open [ZUPT Web](https://zupt-web.securityops.co) to try the browser interface.
Uploaded files are processed on the server. Use non-sensitive sample files;
use the local CLI or desktop interface for confidential data.

## Build from source

In this checkout, use Rust and Cargo 1.93 or later, a C toolchain for linking
and compatibility checks, GNU Make, Bash, and Python 3. Dependencies are bundled
as source; Cargo runs with `--locked --offline`.

```sh
make -j2
make check
make sdk
```

These Make commands apply to Linux and macOS. For native Windows builds, see
[the MSVC instructions](INSTALL.md#native-windows-development-build).
Build artifacts use `build/rust`; set `RUST_TARGET_DIR` to use another location.
Since 5.2.11 the CLI, SDK and Qt frontend are built only from Rust; the
tree contains no C implementation. `make reference` fetches the published
5.2.10 executable, pinned by SHA-256, and `make test-rust-format` compares
archives against it. On x86-64 Linux the Rust code links the Jasmin-checked
assembly in `jasmin/` for MAC comparison, AES-256-CTR, the ML-KEM
implicit-rejection selection and the X25519 ladder swap. `make test-jasmin`
runs the formal Jasmin gate: memory-safety and constant-time checks,
EasyCrypt proofs that each routine computes its specification (for AES,
FIPS 197 AES-256 in CTR mode with a 64-bit big-endian counter), and a byte
comparison with the built executable.

See [INSTALL.md](INSTALL.md#build-requirements) for requirements and installation.

## Documentation

- [English user guide](docs/USER_GUIDE.md) and [guia em português](docs/GUIA_USUARIO.pt-BR.md).
- [GUI guide](gui/README.md) and [Portuguese reference](DOCUMENTACAO.pt-BR.md).
- [Security policy](SECURITY.md), [threat model](THREAT_MODEL.md) and [audit guide](AUDIT.md).
- [Distribution guide](DISTRIBUTION.md) and [changelog](CHANGELOG.md).

| ZUPT version | Bundled VaptVupt codec |
| --- | --- |
| 5.2.9 | 2.65.11 |
| 5.2.10 | 2.65.13 |
| 5.2.11 | 2.65.13 (Rust port) |

Sources: [GitHub](https://github.com/cristiancmoises/zupt),
[Security Ops](https://git.securityops.co/cristiancmoises/zupt),
[Security Ops Brazil](https://git.securityops.com.br/cristiancmoises/zupt) and
[Codeberg](https://codeberg.org/berkeley/zupt).

## License and contact

Copyright © 2025–2026 Cristian Cezar Moisés. The application and GUI use
[AGPL-3.0-or-later](LICENSE-AGPL-3.0); the identified codec files use
[GPL-3.0-or-later](LICENSE-GPL-3.0). Component licenses and notices are detailed
in [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

**Official contact: [sac@securityops.co](mailto:sac@securityops.co).**
This is the project's only official email address. `zupt@riseup.net` is not
associated with ZUPT. Report vulnerabilities through [SECURITY.md](SECURITY.md).
