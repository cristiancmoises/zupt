# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Fedora / RHEL / CentOS RPM spec for zupt.
#
# Build with:
#   spectool -g zupt.spec                    # fetches the tag snapshot
#   rpmbuild -ba zupt.spec                   # builds source + binary RPMs
#
# To bring a release into production:
#   1. Create and verify the final signed upstream tag.
#   2. Update %{version} below and fetch the forge-generated tag snapshot.
#   3. Compare its extracted files with the signed Git tree and record its
#      checksum in the distribution's source metadata.
#   4. Keep `make dist` tarballs private to RPM/OBS build staging; public
#      source downloads for this release use the verified .zupt bundle.
#   5. rpmbuild --define '_topdir /path/to/rpmbuild' -ba zupt.spec
#
# This is an upstream Fedora-family recipe. A target is supported only after
# that exact distribution release and architecture have built and passed the
# installed smoke test.

Name:           zupt
Version:        5.2.12
Release:        1%{?dist}
Summary:        Backup compression with authenticated and post-quantum encryption

License:        AGPL-3.0-or-later AND GPL-3.0-or-later AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND CC0-1.0 AND MIT AND Unicode-3.0
URL:            https://github.com/cristiancmoises/zupt
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  rust >= 1.93
BuildRequires:  cargo >= 1.93
BuildRequires:  git-core
BuildRequires:  make
BuildRequires:  glibc-devel
# The check target builds and runs instrumented UBSan harness regressions.
BuildRequires:  libubsan
# Independent AES-CTR oracle for the Rust archive parity checks.
BuildRequires:  openssl
BuildRequires:  python3 >= 3.8
BuildRequires:  bash
BuildRequires:  coreutils
BuildRequires:  diffutils
BuildRequires:  file
BuildRequires:  findutils
BuildRequires:  gawk
BuildRequires:  grep
BuildRequires:  gzip
BuildRequires:  sed
BuildRequires:  tar
# python3 is needed for regression and extracted-package checks.
# The shipped CLI binary has no Python dependency.

Provides:       bundled(vaptvupt-codec) = 3.0.0

%description
ZUPT is a Rust backup compression utility for Linux featuring:

  * Post-quantum hybrid encryption (ML-KEM-1024 + X25519) and full
    ML-KEM-1024 mode (--pq-only), with legacy ML-KEM-768 archive compatibility
  * AES-256-CTR + HMAC-SHA256 authenticated encryption (Encrypt-then-MAC)
  * Argon2id password key derivation, with PBKDF2-SHA256 compatibility
  * Multi-threaded compression with the VaptVupt LZ + ANS codec
  * Full-disk backup and restore with sparse-region detection
  * Authenticated encrypted-archive metadata and per-block integrity checks
  * Offline builds from pinned Rust dependency sources
  * NIST/RFC test vectors for SHA-256, SHA-3, ML-KEM-768, AES-256-CTR,
    HMAC-SHA256, X25519 and PBKDF2

Encrypted archives include an integrity trailer that authenticates the header
and footer, per-block HMAC with bound frame-preface AAD, and optional encrypted
comments. Plain archives use non-cryptographic checksums.

%prep
%autosetup -n %{name}-%{version}

%build
# Rust dependencies are bundled as source; Cargo is locked and offline.
# The C compiler driver links the Rust executable; there are no C sources.
%make_build V=1 WITH_SDK=0 WITH_PQBOX=0 \
    CFLAGS="%{optflags}" \
    LDFLAGS="%{?build_ldflags}"

%check
# Distro-safe quick, path-traversal, integrity, codec, HMAC and NIST/RFC
# checks. Full, optional-integration and dist-reproducibility suites remain
# release gates outside the package build.
%make_build V=1 WITH_SDK=0 WITH_PQBOX=0 \
    CFLAGS="%{optflags}" \
    LDFLAGS="%{?build_ldflags}" \
    check

%install
%make_install WITH_SDK=0 WITH_PQBOX=0 INSTALL_LEGACY_ALIAS=0 INSTALL_LICENSES=0 \
    PREFIX=%{_prefix} BINDIR=%{_bindir} MANDIR=%{_mandir}
bash scripts/install-rust-licenses.sh "%{buildroot}%{_datadir}/licenses/%{name}/rust"

%files
%license LICENSE LICENSE-AGPL-3.0 LICENSE-GPL-3.0 LICENSE-BSD-2-Clause LICENSE-BSD-3-Clause LICENSE-CC0-1.0 NOTICE THIRD-PARTY-NOTICES.md
%license %{_datadir}/licenses/%{name}/rust
%doc README.md README.pt-BR.md DOCUMENTACAO.pt-BR.md SECURITY.md THREAT_MODEL.md CHANGELOG.md
%doc docs DISTRIBUTION.md
%{_bindir}/%{name}
%{_datadir}/bash-completion/completions/%{name}
%{_datadir}/zsh/site-functions/_%{name}
%{_datadir}/fish/vendor_completions.d/%{name}.fish
%if 0%{?_mandir:1}
%{_mandir}/man1/%{name}.1*
%endif

%changelog
* Sat Dec 12 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.12-1
- Validate secure buffer sizes before reading input and wipe before unlocking.
- Expand SDK tests and include the Android archive reader in the source.
- Write VaptVupt frames with the VaptVupt Codec 3.0.0 Rust encoder, restoring
  the entropy stages and optimal parse; the frame format is unchanged.

* Sun Dec 06 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.11-1
- Build the command-line tool entirely from the Rust implementation; the C
  sources and Python desktop interface are removed. Jasmin-checked assembly
  remains for MAC comparison, AES-CTR, ML-KEM selection and X25519 swaps.
- Keep archive format 1.6/1.7, command-line behavior and file compatibility
  with 5.2.10, verified against the published 5.2.10 executable.

* Wed Sep 30 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.10-1
- Integrate VaptVupt 2.65.13 small-input matcher preparation, retaining Zupt
  parser bounds, platform wipes, wrapper policy and notices.
- Require fresh checks and publish new public source/Linux archives as .zupt.

* Sun Sep 06 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.9-1
- Update the bundled VaptVupt codec to 2.65.11 while preserving the archive
  format, wrapper policy, read-back check, and provenance notices.
- Add Brazilian Portuguese project and operational documentation.
- Require fresh 5.2.9 source, package, sanitizer, Windows, and macOS gates.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.8-1
- Close CodeQL High path-race findings in SDK key save, disk restore, and
  benchmark cleanup; add the SDK gate, portable raw-C1 fixture handling, and
  redirected Windows password-prompt rejection.
- Preserve immutable, unpromoted v5.2.7 run 33445470664: 13 jobs succeeded,
  macOS failed the raw-C1 fixture, and Windows was cancelled after the hosted
  job stalled; a MinGW/Wine reproduction isolated redirected _getch entry.
- Require fresh 5.2.8 gates.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.7-1
- Correct native test integration: scope SHA-NI helpers away from macOS arm64
  and preserve safe UTF-8 fixture bytes across the Windows argv boundary.
- Preserve immutable, unpromoted 5.2.6 history and require fresh 5.2.7 gates.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.6-1
- Correct native release gates: use the secure volatile wipe fallback on
  macOS and NetBSD, support Bash 3.2 empty arrays in the source scanner, and
  preserve hostile archive-path fixture bytes exactly on Windows.
- Preserve immutable, unpromoted 5.2.5 history and require fresh 5.2.6 gates.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.5-1
- Run the standalone OBS source-service chain from its isolated working
  directory and add a packaging-policy regression for that contract.
- Preserve immutable, unpromoted 5.2.4 history and require fresh 5.2.5 gates.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.4-1
- Make the static Windows GUI package-version check robust to canonical CRLF
  checkouts, advance source-only package metadata, and prepare final hashes.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.3-1
- Correct the release-package CI version checks and portable GUI version
  contract, and make the openSUSE container replace busybox-gawk before
  installing the native RPM toolchain.

* Mon Aug 31 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.2.2-1
- Source-only release; optional SDK/PQBOX integrations use system development
  packages only and are disabled for this package.
- Preserve distribution flags and debuginfo, remove RPATH/vendor-library
  fallbacks, run the real upstream check target, and restore the zupt command.

* Sat Jul 11 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.1.0-1
- Codec 2.65.0; large compression-ratio gains (auto format_v2 + level-scaled
  block window); --dedup keeps a small block; GUI compress-hang and
  job-completion-crash fixes. Wire format unchanged (v1.6).

* Fri Jul 10 2026 Cristian Cezar Moisés <sac@securityops.co> - 5.0.0-1
- ML-KEM-768 is now genuinely FIPS 203-conformant (was round-3 CRYSTALS-Kyber):
  fixed a transposed matrix-A sampling convention, the round-3 KDF, and the
  implicit-rejection domain. Validated byte-for-byte against OpenSSL 3.5's
  FIPS 203 ML-KEM-768 (tests/test_mlkem_fips203.sh, run in %%check).
- BREAKING: --pq / --pq-only keys and archives from <= 4.2.1 no longer decrypt.
  Regenerate keys and re-encrypt. Password mode / plain compression unaffected.
- Security: compress data-loss + silent-plaintext guards; AVX2 decoder heap
  OOB-read bound; overflow-safe solid-mode test path; secret-wipe on error.
- GUI reworked for the source-only build; truthful banner/help.

* Fri Jul 10 2026 Cristian Cezar Moisés <sac@securityops.co> - 4.2.1-1
- Fix: "vaptvupt info" mislabelled full post-quantum (--pq-only) archives as
  "PQ Hybrid (ML-KEM-768 + X25519)". info now reads the real enc_type from the
  encryption-header block and reports the actual mode ("ML-KEM-768 only, no
  classical layer" for --pq-only). Reader-side only; no wire-format change.

* Thu Jul 09 2026 Cristian Cezar Moisés <sac@securityops.co> - 4.2.0-1
- New native full (pure) post-quantum mode --pq-only: ML-KEM-768 as the
  sole KEM, no classical X25519 (envelope 0x06). For "PQ-only" compliance
  postures; hybrid --pq remains the recommended default. In-tree crypto.
- Security (critical): fixed AES-256-CTR keystream reuse under --dedup
  (every block now uses a fresh random 128-bit nonce). Re-encrypt any
  --dedup encrypted archives written by <= 4.1.0.
- Clearer keygen --sdk/--box guidance on source-only builds.
- Wire format v1.6 unchanged.

* Tue May 20 2025 Cristian Cezar Moisés <sac@securityops.co> - 2.4.4-1
- Initial Fedora/EPEL RPM package.
- Tracks upstream v2.4.4: distribution packaging release; archive
  format unchanged from v2.4.3 (v1.6, 0/1878 silent-accept byte
  tampers).
