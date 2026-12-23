# ZUPT

<img src="gui/assets/zupt-wordmark.png" alt="ZUPT — Compress &amp; Protect" width="320">

**Compressed, verifiable backups with optional post-quantum encryption.**

[English](README.md) | [Português do Brasil](README.pt-BR.md)

[Downloads](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11) ·
[Installation](INSTALL.md) · [User guide](docs/USER_GUIDE.md) ·
[Changelog](CHANGELOG.md) · [Security](SECURITY.md) ·
[Website](https://zupt.securityops.co)

ZUPT archives files and directories into `.zupt` containers using the
VaptVupt codec, with optional authenticated encryption and multithreaded
operation. The command-line tool, the SDK with a C ABI and the Qt desktop
application are implemented in Rust.

> **Release status.** The published release is **ZUPT 5.2.11**. This branch
> is the **5.2.12 release candidate**: it tightens secure buffer handling,
> adds the desktop media vault and includes the Android archive reader.
> Existing archives and keys need no conversion. Read the
> [changes](CHANGELOG.md) and [validation requirements](REGRESSION.md)
> before testing it. To reproduce published packages, build from the signed
> release tag, not from this branch.

## Highlights

- **Compression and integrity.** VaptVupt compression with corruption
  detection; `zupt test` checks an archive without extracting it.
- **Authenticated encryption.** Protect new archives with a password or a
  recipient key.
- **Post-quantum recipient keys.** New keys use ML-KEM-1024; the recommended
  `--pq` mode combines it with X25519.
- **Formally checked primitives.** On x86-64 Linux, MAC comparison,
  AES-256-CTR, ML-KEM implicit rejection and the X25519 ladder swap use
  Jasmin-checked assembly.
- **Desktop app and media vault.** A Rust/Qt Quick interface, including a
  read-only vault for browsing photos and videos inside encrypted archives.
- **Offline source builds.** Dependencies are bundled as source and Cargo
  runs with `--locked --offline`.

## Quick start

Create an archive, list it, verify it and restore it:

```sh
zupt compress backup.zupt documents/
zupt list backup.zupt
zupt test backup.zupt
mkdir -p restored
zupt extract -o restored backup.zupt
```

Encrypt with a password entered interactively:

```sh
zupt compress --password-prompt encrypted.zupt documents/
mkdir -p restored-encrypted
zupt extract --password-prompt -o restored-encrypted encrypted.zupt
```

Unencrypted archives detect accidental corruption but provide neither
confidentiality nor cryptographic authentication. Keep the original data
until you have checked a restored copy. See `zupt --help`, `man zupt` and the
[user guide](docs/USER_GUIDE.md) for password files, post-quantum encryption
and other options.

## Installation

Download CLI bundles, desktop bundles and native packages from the
[release page](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11).
Verify the detached signature on `SHA256SUMS`, then check the package you
downloaded. [INSTALL.md](INSTALL.md) covers platform requirements, checksum
verification and installation. The tag's native CI tested the macOS DMG; the
public macOS arm64 download is a portable `.zupt` bundle.

| Platform | Source |
| --- | --- |
| openSUSE Tumbleweed | Community packages in [OBS `home:cabelo:innovators`](https://build.opensuse.org/project/show/home:cabelo:innovators) ([package page](https://software.opensuse.org/package/zupt)) |
| GNU Guix | Package definitions and setup in the [Security Ops channel](https://git.securityops.com.br/cristiancmoises/securityops-channel) |
| Other platforms | Release downloads, or [build from source](#build-from-source) |

Thanks to Alessandro de Oliveira Faria
([Cabelo](https://build.opensuse.org/users/cabelo)) for helping maintain the
community openSUSE package.

## Encryption and compatibility

- New native recipient keys use ML-KEM-1024, combined with X25519 in the
  recommended `--pq` mode. Existing ML-KEM-768 keys and archives remain
  readable; archives encrypted to an old key keep its profile. New keys and
  archives require the updated reader.
- Unencrypted archives still use format 1.6. New encrypted archives use
  format 1.7 and require ZUPT 5.2.11 or a compatible newer reader.
- ZUPT 5.2.11 restores older encrypted backups. Verify a restore with your
  existing keys before retiring an older installation.

The [versioned PQ profile](THREAT_MODEL.md#current-rust-native-pq-profile)
documents migration commands, compatibility and validation limits.

## Desktop application and media vault

The desktop application uses Rust and Qt Quick. It brings back the dark tabs
and cyan underline from 5.2.10, displays the complete ZUPT
“Compress & Protect” logo and shows CLI availability in the status bar.
Setup and workflows are described in the [GUI guide](gui/README.md).

**Media vault (5.2.12).** In **Extract**, select an encrypted `.zupt`, enter
its password or choose the matching private key, then select **Open vault**.
Browse photos, animated GIF and WebP files, videos, audio, PDFs, Office documents (DOCX, XLSX, PPTX, DOC, XLS, PPT, ODF, RTF) and UTF-8 text inside the desktop
app. **Lock vault**, Esc, minimizing or closing the window ends the session.
**Manage…** renames, duplicates, deletes, adds and copies files, always into a
new, tested archive; the original is never changed.
See [formats, memory limits and Qt requirements](docs/USER_GUIDE.md#media-vault).

![ZUPT-GUI encrypted vault gallery with JPEG, PNG, BMP, GIF and WebP thumbnails, video tiles and a plain file](docs/images/vault-gallery.png)

Image and video previews opened from one password-protected
archive. Videos are shown mid-playback after pause, mute and seek.

| Images | | |
| --- | --- | --- |
| [![JPEG](docs/images/formats/vault-jpg.png)](docs/images/formats/vault-jpg.png)<br>JPEG | [![PNG](docs/images/formats/vault-png.png)](docs/images/formats/vault-png.png)<br>PNG | [![BMP](docs/images/formats/vault-bmp.png)](docs/images/formats/vault-bmp.png)<br>BMP |
| [![Animated GIF](docs/images/vault-gif.png)](docs/images/vault-gif.png)<br>Animated GIF | [![Animated WebP](docs/images/vault-webp.png)](docs/images/vault-webp.png)<br>Animated WebP | |

| Videos | | |
| --- | --- | --- |
| [![MP4](docs/images/vault-mp4.png)](docs/images/vault-mp4.png)<br>MP4 | [![MOV](docs/images/formats/vault-mov.png)](docs/images/formats/vault-mov.png)<br>MOV | [![M4V](docs/images/formats/vault-m4v.png)](docs/images/formats/vault-m4v.png)<br>M4V |
| [![MKV](docs/images/formats/vault-mkv.png)](docs/images/formats/vault-mkv.png)<br>MKV | [![WebM](docs/images/vault-webm.png)](docs/images/vault-webm.png)<br>WebM | [![AVI](docs/images/formats/vault-avi.png)](docs/images/formats/vault-avi.png)<br>AVI |
| [![OGV](docs/images/formats/vault-ogv.png)](docs/images/formats/vault-ogv.png)<br>OGV | [![MPEG](docs/images/formats/vault-mpeg.png)](docs/images/formats/vault-mpeg.png)<br>MPEG | |

The screenshots show ZUPT-GUI 5.2.12 with Qt 6.12 on GNU Guix, using
synthetic media. Files without a viewer, such as `Notes.txt`, show their
name and size. Run `make vault-screenshots` to reproduce them.

`make check-vault` runs native playback with synthetic media, and
`make bench-gui` repeats latency, memory and privacy checks; see the
[GUI benchmark protocol](gui/README.md#benchmark-the-gui-and-check-vault-privacy).

### Web interface

[ZUPT Web](https://zupt-web.securityops.co) offers a browser interface.
Uploaded files are processed on the server, so use non-sensitive sample
files there and keep confidential data on the local CLI or desktop
application.

## Build from source

Requirements: Rust and Cargo 1.93 or later, a C toolchain for linking and
compatibility checks, GNU Make, Bash and Python 3. The desktop application
also needs a C++ compiler and Qt 6 development files.

```sh
make -j2                          # CLI
make check                        # test suite
make sdk                          # SDK with C ABI
make gui                          # desktop application
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

These commands apply to Linux and macOS; for native Windows builds see
[the MSVC instructions](INSTALL.md#native-windows-development-build).
Build artifacts go to `build/rust`; set `RUST_TARGET_DIR` to use another
location. Full requirements are in [INSTALL.md](INSTALL.md#build-requirements).

### Verification

- Since 5.2.11 the CLI, SDK and Qt frontend are built only from Rust; the
  tree contains no C implementation.
- `make reference` fetches the published 5.2.10 executable, pinned by
  SHA-256, and `make test-rust-format` compares archives against it.
- `make test-jasmin` runs the formal Jasmin gate: memory-safety and
  constant-time checks, EasyCrypt proofs that each routine computes its
  specification (for AES, FIPS 197 AES-256 in CTR mode with a 64-bit
  big-endian counter), and a byte comparison with the built executable.

The ZUPT SDK and the separately distributed
[libvuptsdk](https://git.securityops.co/cristiancmoises/libvuptsdk) are
distinct deliverables; tests for one do not validate the other.

## Documentation

| Topic | Documents |
| --- | --- |
| Using ZUPT | [User guide](docs/USER_GUIDE.md) · [Guia em português](docs/GUIA_USUARIO.pt-BR.md) |
| Desktop | [GUI guide](gui/README.md) · [Portuguese reference](DOCUMENTACAO.pt-BR.md) |
| Security | [Security policy](SECURITY.md) · [Threat model](THREAT_MODEL.md) · [Audit guide](AUDIT.md) |
| Releases | [Distribution guide](DISTRIBUTION.md) · [Changelog](CHANGELOG.md) |

| ZUPT version | Bundled VaptVupt codec |
| --- | --- |
| 5.2.9 | 2.65.11 |
| 5.2.10 | 2.65.13 |
| 5.2.11 | 2.65.13 (Rust port) |
| 5.2.12 | 2.65.14 (Rust port) |

Source mirrors: [GitHub](https://github.com/cristiancmoises/zupt) ·
[Security Ops](https://git.securityops.co/cristiancmoises/zupt) ·
[Security Ops Brazil](https://git.securityops.com.br/cristiancmoises/zupt) ·
[Codeberg](https://codeberg.org/berkeley/zupt)

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License and contact

Copyright © 2025–2026 Cristian Cezar Moisés. The application and GUI use
[AGPL-3.0-or-later](LICENSE-AGPL-3.0); the identified codec files use
[GPL-3.0-or-later](LICENSE-GPL-3.0). Component licenses and notices are
detailed in [LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

**Official contact: [sac@securityops.co](mailto:sac@securityops.co).** This is
the project's only official email address. `zupt@riseup.net` is not
associated with ZUPT.
