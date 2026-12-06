# SPDX-License-Identifier: AGPL-3.0-or-later
# ZUPT — backup compression with hybrid post-quantum encryption
# Build system. Pure GNU make, no autotools, no cmake required.
#
# Targets:
#   make                Build the Rust zupt binary on Linux and macOS
#   make IMPLEMENTATION=c  Build the C compatibility implementation
#   make V=1            Verbose: show every command line
#   make install        Install to /usr/local (override with PREFIX=/usr)
#   make check          Run the source-only distribution test suite
#   make gui            Build the Rust Qt GUI and CLI
#   make install-gui    Install the native GUI, desktop entry, and notices
#   make check-gui      Run Qt archive workflows with the built CLI
#   make test-all       Run the extended upstream test suite
#   make test-asan      Build with AddressSanitizer + UBSan
#   make test-asan-run  Execute the sanitizer smoke test
#   make clean          Remove build artifacts
#
# Build profiles (all controllable via standard env vars):
#   CC=clang make                          Use Clang instead of GCC
#   CFLAGS="-O3 -g" make                   Override the default optimization
#   make PREFIX=/usr DESTDIR=/tmp/stage    Staged install for packagers
#
# The compiler target, rather than the build host, controls architecture
# selection. This keeps cross builds from accidentally enabling host assembly.
CC             ?= cc
CPPFLAGS       ?=
CFLAGS         ?= -O2 -g
LDFLAGS        ?=
LDLIBS         ?=
AR             ?= ar
ARFLAGS        ?= rcs
RANLIB         ?= ranlib
STRIP          ?= strip
PKG_CONFIG     ?= pkg-config
PYTHON         ?= python3
IMPLEMENTATION ?= rust
ifneq ($(IMPLEMENTATION),rust)
  ifneq ($(IMPLEMENTATION),c)
    $(error IMPLEMENTATION must be rust or c)
  endif
endif

CARGO          ?= cargo
RUSTC          ?= rustc
RUST_TARGET    ?= $(CARGO_BUILD_TARGET)
RUST_TARGET_FLAG = $(if $(RUST_TARGET),--target "$(RUST_TARGET)")
RUST_RELEASE_DIR = $(RUST_TARGET_DIR)/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
RUST_TARGET_DIR ?= build/rust
RUST_BUILD_JOBS ?= 2
RUST_GUI_BINARY = $(RUST_RELEASE_DIR)/zupt-gui
QMLTESTRUNNER  ?= qmltestrunner
ASFLAGS        ?=

# GNU make has a built-in ARFLAGS=rv. Use archive creation flags by default,
# while preserving values supplied through the environment or command line.
ifeq ($(origin ARFLAGS),default)
  ARFLAGS := rcs
endif

DESTDIR        ?=
PREFIX         ?= /usr/local
BINDIR         ?= $(PREFIX)/bin
LIBDIR         ?= $(PREFIX)/lib
INCLUDEDIR     ?= $(PREFIX)/include
DATADIR        ?= $(PREFIX)/share
MANDIR         ?= $(DATADIR)/man
MAN1DIR        ?= $(MANDIR)/man1
BASHCOMPDIR    ?= $(DATADIR)/bash-completion/completions
ZSHCOMPDIR     ?= $(DATADIR)/zsh/site-functions
FISHCOMPDIR    ?= $(DATADIR)/fish/vendor_completions.d
LICENSEDIR     ?= $(DATADIR)/licenses/zupt
GZIP           ?= gzip
GZIPFLAGS      ?= -9 -n
INSTALL_LEGACY_ALIAS ?= 0
INSTALL_LICENSES ?= 1
LICENSE_FILES  = LICENSE LICENSE-AGPL-3.0 LICENSE-GPL-3.0 \
                 LICENSE-BSD-2-Clause LICENSE-BSD-3-Clause LICENSE-CC0-1.0 \
                 NOTICE THIRD-PARTY-NOTICES.md

# Standard packager variables above are never rewritten. Project-owned flags
# are passed alongside them on every command line.
PROJECT_CPPFLAGS := -D_DEFAULT_SOURCE -Iinclude -Isrc
PROJECT_CFLAGS   := -Wall -Wextra -Woverlength-strings -std=c11
PROJECT_LDFLAGS  :=
PROJECT_CLI_LDFLAGS :=
PROJECT_LDLIBS   := -lm
EXEEXT           :=
CREATE_TEST_ALIAS := 0
FEATURE_CPPFLAGS :=
FEATURE_LDLIBS   :=

# Clang's -Wcast-align diagnoses the pointer casts required by the explicitly
# unaligned x86 load/store intrinsics, and cannot infer alignment through the
# byte-backed VaptVupt arenas.  Those arenas start at malloc alignment and all
# typed offsets are rounded to at least 8 bytes.  Keep the compatibility
# suppression local to the three audited translation units; every other file
# retains a caller-supplied -Wcast-align/-Werror policy.
CLANG_CAST_ALIGN_FLAGS :=
ifneq ($(findstring clang,$(shell $(CC) --version 2>/dev/null | head -n 1)),)
  CLANG_CAST_ALIGN_FLAGS := -Wno-cast-align
endif
CLANG_CAST_ALIGN_OBJS := src/vv_ans.o src/vv_simd.o src/zupt_sha256_shani.o

TARGET_MACHINE ?= $(shell $(CC) -dumpmachine 2>/dev/null)
TARGET_CPU     := $(firstword $(subst -, ,$(TARGET_MACHINE)))
ifeq ($(strip $(TARGET_CPU)),)
  TARGET_CPU := unknown
endif

# The Windows extraction path uses the documented NtCreateFile RootDirectory
# facility so directory components are resolved relative to pinned handles.
# A self-contained PE is required because POSIX-thread MinGW toolchains may
# otherwise add an undeclared libwinpthread-1.dll runtime dependency.
ifneq ($(strip $(findstring mingw,$(TARGET_MACHINE))$(findstring windows,$(TARGET_MACHINE))),)
  EXEEXT := .exe
  CREATE_TEST_ALIAS := 0
  PROJECT_LDFLAGS += -static
  PROJECT_CLI_LDFLAGS += -municode
  PROJECT_LDLIBS += -lntdll
endif

# pthread is part of bionic and the Windows implementation uses native APIs.
ifeq ($(findstring android,$(TARGET_MACHINE)),)
  ifeq ($(findstring mingw,$(TARGET_MACHINE)),)
    ifeq ($(findstring windows,$(TARGET_MACHINE)),)
      PROJECT_CFLAGS += -pthread
      PROJECT_LDLIBS += -pthread
    endif
  endif
endif

ifneq ($(filter $(INSTALL_LEGACY_ALIAS),0 1),$(INSTALL_LEGACY_ALIAS))
  $(error INSTALL_LEGACY_ALIAS must be 0 or 1)
endif
ifneq ($(filter $(INSTALL_LICENSES),0 1),$(INSTALL_LICENSES))
  $(error INSTALL_LICENSES must be 0 or 1)
endif

# --- Verbose build ---
V ?= 0
ifeq ($(V),1)
  Q =
else
  Q = @
endif

# --- ZUPT core sources ---
ZUPT_SOURCES = src/zupt_main.c src/zupt_format.c src/zupt_lz.c src/zupt_lzh.c \
               src/zupt_xxh.c src/zupt_sha256.c src/zupt_sha256_shani.c src/zupt_aes256.c src/zupt_crypto.c \
               src/zupt_crypto_sdk.c src/zupt_crypto_pqbox.c \
               src/zupt_predict.c src/zupt_parallel.c src/zupt_keccak.c \
               src/zupt_x25519.c src/zupt_mlkem.c src/zupt_cpuid.c src/zupt_mlock.c \
               src/zupt_filetype.c src/zupt_disk.c src/zupt_dedup.c

# --- Optional system libraries (never vendored, never downloaded) ---
WITH_SDK ?= 0
WITH_PQBOX ?= 0

ifneq ($(filter $(WITH_SDK),0 1),$(WITH_SDK))
  $(error WITH_SDK must be 0 or 1)
endif
ifneq ($(filter $(WITH_PQBOX),0 1),$(WITH_PQBOX))
  $(error WITH_PQBOX must be 0 or 1)
endif

ifeq ($(WITH_SDK),1)
  SDK_PKG_CONFIG ?= libvuptsdk
  SDK_CPPFLAGS ?= $(shell $(PKG_CONFIG) --cflags $(SDK_PKG_CONFIG) 2>/dev/null)
  SDK_LDLIBS   ?= $(shell $(PKG_CONFIG) --libs $(SDK_PKG_CONFIG) 2>/dev/null)
  ifeq ($(strip $(SDK_LDLIBS)),)
    $(error WITH_SDK=1 requires the system libvuptsdk development package; set SDK_CPPFLAGS and SDK_LDLIBS to explicit system paths if no pkg-config file is provided)
  endif
  FEATURE_CPPFLAGS += -DZUPT_WITH_SDK $(SDK_CPPFLAGS)
  FEATURE_LDLIBS   += $(SDK_LDLIBS)
endif

ifeq ($(WITH_PQBOX),1)
  PQBOX_PKG_CONFIG ?= libpqvaptvupt
  PQBOX_CPPFLAGS ?= $(shell $(PKG_CONFIG) --cflags $(PQBOX_PKG_CONFIG) 2>/dev/null)
  PQBOX_LDLIBS   ?= $(shell $(PKG_CONFIG) --libs $(PQBOX_PKG_CONFIG) 2>/dev/null)
  ifeq ($(strip $(PQBOX_LDLIBS)),)
    $(error WITH_PQBOX=1 requires the system libpqvaptvupt development package; set PQBOX_CPPFLAGS and PQBOX_LDLIBS to explicit system paths if no pkg-config file is provided)
  endif
  FEATURE_CPPFLAGS += -DZUPT_WITH_PQBOX $(PQBOX_CPPFLAGS)
  FEATURE_LDLIBS   += $(PQBOX_LDLIBS)
endif

# --- VAPTVUPT: VaptVupt codec sources (GPL-3.0-or-later; tool is AGPL-3.0-or-later) ---
VV_SOURCES = src/vv_encoder.c src/vv_decoder.c src/vv_ans.c src/vv_bcj.c \
             src/vv_huffman.c src/vv_simd.c src/vv_xxh64.c src/vaptvupt_api.c

SOURCES = $(ZUPT_SOURCES) $(VV_SOURCES)

HEADERS  = include/zupt.h include/zupt_keccak.h include/zupt_mlkem.h \
           include/zupt_x25519.h include/zupt_cpuid.h include/zupt_jasmin.h \
           include/zupt_acsl.h \
           include/vaptvupt.h include/vaptvupt_api.h include/vv_huffman.h include/vv_ans.h \
           include/vv_platform.h \
           src/zupt_thread.h src/zupt_parallel.h src/zupt_internal.h

PROGRAM     = zupt
TARGET      = $(PROGRAM)$(EXEEXT)
C_REFERENCE = build/c-reference/$(notdir $(TARGET))
LEGACY_PROGRAM = vaptvupt
LEGACY_LINK = $(LEGACY_PROGRAM)$(EXEEXT)
MANPAGE    = doc/zupt.1
MANPAGE_GZ = $(PROGRAM).1.gz

# Architecture-specific code is opt-in and isolated. The normal x86_64 build
# stays at the ABI baseline; in particular, no complete codec TU gets -mavx2.
SHANI_FLAGS :=
ifneq ($(filter x86_64 amd64 i386 i486 i586 i686,$(TARGET_CPU)),)
  SHANI_FLAGS := -msha -mssse3 -msse4.1
endif

# Optional textual assembly is disabled by default so every
# compiler/architecture has the portable C fallback. All five files are
# pinned jasminc outputs; regeneration is checked by test-jasmin-source. When
# requested, the compiler driver assembles them while preserving cross-target
# and sysroot settings.
WITH_JASMIN ?= 0
ifneq ($(filter $(WITH_JASMIN),0 1),$(WITH_JASMIN))
  $(error WITH_JASMIN must be 0 or 1)
endif
JAZZ_S = jasmin/zupt_mac_verify.s jasmin/zupt_mlkem_select.s \
         jasmin/zupt_aes_ctr.s jasmin/zupt_x25519_fe.s jasmin/zupt_aes_ctr4.s
JAZZ_O :=
ifeq ($(WITH_JASMIN),1)
  ifeq ($(filter x86_64 amd64,$(TARGET_CPU)),)
    $(error WITH_JASMIN=1 is supported only for an x86_64 compiler target; detected $(TARGET_MACHINE))
  endif
  ifneq ($(words $(wildcard $(JAZZ_S))),$(words $(JAZZ_S)))
    $(error WITH_JASMIN=1 requested, but one or more optional .s sources are missing)
  endif
  FEATURE_CPPFLAGS += -DZUPT_USE_JASMIN
  JAZZ_O := $(JAZZ_S:.s=.o)
endif

# --- Object files ---
# These objects contain the baseline codec implementation. Optimized SHA-NI
# remains in its own translation unit below and is guarded at runtime.
VV_SIMD_OBJS  = src/vv_encoder.o src/vv_decoder.o src/vv_simd.o

# The bundled codec uses the same warning policy as the application.  Do not
# add broad -Wno-* flags here: localized upstream changes are recorded in
# THIRD-PARTY-NOTICES.md and must compile without masked diagnostics.
VV_PLAIN_OBJS = src/vv_ans.o src/vv_huffman.o src/vv_xxh64.o src/vv_bcj.o src/vaptvupt_api.o
ZUPT_OBJS     = $(patsubst %.c,%.o,$(ZUPT_SOURCES))
ALL_OBJS      = $(ZUPT_OBJS) $(VV_SIMD_OBJS) $(VV_PLAIN_OBJS)

# ═══════════════════════════════════════════════════════════════════
# BUILD RULES
# ═══════════════════════════════════════════════════════════════════

.DELETE_ON_ERROR:
.PHONY: all clean install uninstall test test-all release-check test-asan test-asan-run \
        test-vectors test-f06 test-vv test-aes-nist test-frama-aes-nist test-frama-aes-nist-wrapper \
        test-huffman-estimator test-ans-allocation test-ans-decode-bounds test-entropy-literal-limit test-frama-ans-decode-bounds test-frama-ans-decode-bounds-wrapper test-jasmin-source test-jasmin-source-wrapper test-jasmin-wipe-checker test-huffman-allocation \
        test-frama-ans-reader test-frama-ans-frequencies test-frama-ans-logarithm test-frama-ans-reader-wrapper \
        test-frama-ans-log-bounds test-frama-ans-log-bounds-wrapper \
        test-sdk-adapter test-sdk-build-flags test-pqbox-envelope test-native-envelope test-native-key-read-errors \
        test-kdf-transparency test-kdf-transparency-harness fuzz-build fuzz-format fuzz-format-run \
        help audit-licenses source-audit dist test-dist-source-state test-quick-harness test-packaging-failures check check-gui

all: $(TARGET)

# Check both toolchains before building or publishing a native Rust product.
# GCC and rustc may spell the vendor component differently (or omit it).
# Fedora and openSUSE x86_64 GCC triples can omit the GNU ABI suffix.
.PHONY: rust rust-platform c-reference force-selection audit-rust-format
rust-platform:
ifneq ($(filter 1,$(WITH_SDK) $(WITH_PQBOX) $(WITH_JASMIN)),)
	@echo "External SDK/PQBox and Jasmin build switches require IMPLEMENTATION=c" >&2; exit 2
endif
	$(Q)set -eu; target="$(RUST_TARGET)"; \
		if [ -z "$$target" ]; then target=$$($(RUSTC) -vV | sed -n 's/^host: //p'); fi; \
		case "$$target" in *-linux-gnu*|*-linux-musl*|*-apple-darwin) ;; \
		  *) echo "Rust requires a supported Linux or macOS target (got '$$target')" >&2; exit 2 ;; esac; \
		cc_tuple=$$(printf '%s\n' "$(TARGET_MACHINE)" | sed \
			-e 's/^x86_64-redhat-linux$$/x86_64-linux-gnu/' \
			-e 's/^x86_64-suse-linux$$/x86_64-linux-gnu/' \
			-e 's/-[^-]*-linux-/-linux-/' -e 's/^arm64-/aarch64-/' -e 's/-apple-darwin[0-9.]*$$/-apple-darwin/'); \
		rust_tuple=$$(printf '%s\n' "$$target" | sed -e 's/-[^-]*-linux-/-linux-/' -e 's/^arm64-/aarch64-/' -e 's/-apple-darwin[0-9.]*$$/-apple-darwin/'); \
		test "$$cc_tuple" = "$$rust_tuple" || { \
			echo "CC target $(TARGET_MACHINE) and Rust target $$target differ; set CC and RUST_TARGET for a matching native ABI" >&2; exit 2; }

rust: rust-platform
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/format/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --bin zupt

.PHONY: gui install-gui audit-rust-gui test-rust-gui-install
ifeq ($(IMPLEMENTATION),rust)
gui: rust-platform $(TARGET)
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop --bin zupt-gui
else
gui:
	$(error GUI requires IMPLEMENTATION=rust)
endif

install-gui: gui
	$(Q)ZUPT_GUI_BINARY="$(abspath $(RUST_GUI_BINARY))" BINDIR="$(BINDIR)" DATADIR="$(DATADIR)" \
		bash gui/install.sh --prefix "$(PREFIX)" --destdir "$(DESTDIR)" \
		$(if $(filter 1,$(INSTALL_LEGACY_ALIAS)),--legacy-alias)

audit-rust-gui:
	$(CARGO) fmt --manifest-path rust/gui/Cargo.toml --check
	$(CARGO) clippy --locked --offline --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop --all-targets -- -D warnings

test-rust-gui-install:
	$(Q)bash tests/test_rust_gui_install.sh

.PHONY: rust-sdk rust-sdk-shared test-rust-sdk audit-rust-sdk
rust-sdk: rust-platform
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)"

# Versioned C ABI, backed entirely by the Rust static library.
rust-sdk-shared: rust-sdk
ifneq ($(findstring -apple-darwin,$(TARGET_MACHINE)),)
	$(CC) $(LDFLAGS) $(SDK_SHARED_LDFLAGS) \
		-Xlinker -force_load -Xlinker "$(RUST_RELEASE_DIR)/libzuptsdk.a" \
		$(SDK_RUST_SYSTEM_LIBS) $(LDLIBS) -o "$(RUST_RELEASE_DIR)/$(SDK_SHARED_NAME)"
else
	$(CC) $(LDFLAGS) $(SDK_SHARED_LDFLAGS) -Wl,-z,defs -Wl,--whole-archive \
		"$(RUST_RELEASE_DIR)/libzuptsdk.a" -Wl,--no-whole-archive \
		$(SDK_RUST_SYSTEM_LIBS) $(LDLIBS) -o "$(RUST_RELEASE_DIR)/$(SDK_SHARED_NAME)"
endif
	cd "$(RUST_RELEASE_DIR)" && ln -sfn "$(SDK_SHARED_NAME)" "$(SDK_SONAME)"
	cd "$(RUST_RELEASE_DIR)" && ln -sfn "$(SDK_SONAME)" "$(SDK_LINK_NAME)"

# Rust API tests and C callers cover the same public ABI.
test-rust-sdk: rust-sdk-shared
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --all-targets
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features libvuptsdk-base --all-targets
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) rust/sdk/tests/abi.c \
		-L"$(RUST_RELEASE_DIR)" -lzuptsdk $(LDLIBS) -o "$(RUST_RELEASE_DIR)/test_sdk_abi"
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) rust/sdk/tests/files.c \
		-L"$(RUST_RELEASE_DIR)" -lzuptsdk $(LDLIBS) -o "$(RUST_RELEASE_DIR)/test_sdk_files"
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) sdk/tests/test_sdk_roundtrip.c \
		-L"$(RUST_RELEASE_DIR)" -lzuptsdk $(LDLIBS) -o "$(RUST_RELEASE_DIR)/test_sdk_roundtrip"
	@set -eu; test_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-rust-sdk.XXXXXXXX"); \
		trap 'rm -rf -- "$$test_dir"' EXIT HUP INT TERM; \
		export TMPDIR="$$test_dir" $(SDK_LIBRARY_PATH_VAR)="$(abspath $(RUST_RELEASE_DIR))"; \
		"$(RUST_RELEASE_DIR)/test_sdk_abi"; \
		"$(RUST_RELEASE_DIR)/test_sdk_files"; \
		"$(RUST_RELEASE_DIR)/test_sdk_roundtrip"

# Isolated preview of two historical full-SDK field calls. No default install.
RUST_FIELDS_DIR = $(RUST_TARGET_DIR)/fields-preview
RUST_FIELDS_RELEASE_DIR = $(RUST_FIELDS_DIR)/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
RUST_FIELDS_LIB = $(RUST_FIELDS_RELEASE_DIR)/libvuptsdk-fields-preview.so.0
.PHONY: rust-sdk-fields test-rust-sdk-fields
ifneq ($(findstring linux,$(TARGET_MACHINE)),)
test-rust-sdk: test-rust-sdk-fields
rust-sdk-fields: rust-platform
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --features full-sdk-fields --target-dir "$(RUST_FIELDS_DIR)"
	$(CC) $(LDFLAGS) -shared -Wl,-z,relro,-z,now,-z,defs -Wl,-soname,libvuptsdk-fields-preview.so.0 \
		-Wl,--version-script=rust/sdk/tests/fields/fields.map -Wl,--whole-archive \
		"$(RUST_FIELDS_RELEASE_DIR)/libzuptsdk.a" -Wl,--no-whole-archive \
		$(SDK_RUST_SYSTEM_LIBS) $(LDLIBS) -o "$(RUST_FIELDS_LIB)"
test-rust-sdk-fields: rust-sdk-fields
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) --manifest-path rust/format/Cargo.toml \
		--features full-sdk-fields --lib --target-dir "$(RUST_FIELDS_DIR)" -- sdk_fields:: pq::sdk::
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) --manifest-path rust/sdk/Cargo.toml \
		--features full-sdk-fields --lib --target-dir "$(RUST_FIELDS_DIR)"
	python3 tests/test_rust_base_sdk.py --fields "$(RUST_FIELDS_LIB)"
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) rust/sdk/tests/fields/field_allocator.c \
		"$(RUST_FIELDS_LIB)" $(LDLIBS) -o "$(RUST_FIELDS_RELEASE_DIR)/field_allocator"
	LD_LIBRARY_PATH="$(abspath $(RUST_FIELDS_RELEASE_DIR))" "$(RUST_FIELDS_RELEASE_DIR)/field_allocator"
ifneq ($(filter x86_64 amd64,$(TARGET_CPU)),)
test-rust-sdk-fields: test-rust-sdk-jasmin-compare
.PHONY: test-rust-sdk-jasmin-compare
test-rust-sdk-jasmin-compare: rust-sdk-fields
	$(CC) $(CPPFLAGS) $(CFLAGS) -DZUPT_USE_JASMIN -Iinclude $(LDFLAGS) \
		rust/sdk/tests/fields/jasmin_compare.c jasmin/zupt_mac_verify.s \
		"$(RUST_FIELDS_LIB)" $(LDLIBS) -o "$(RUST_FIELDS_RELEASE_DIR)/jasmin_compare"
	LD_LIBRARY_PATH="$(abspath $(RUST_FIELDS_RELEASE_DIR))" "$(RUST_FIELDS_RELEASE_DIR)/jasmin_compare"
endif
else
rust-sdk-fields test-rust-sdk-fields:
	@echo "The field preview ELF shared library requires a native Linux toolchain" >&2; exit 2
endif

# The independent base profile has its own SONAME and versioned export map.
# Keep its artifacts separate from the default SDK, including under parallel make.
RUST_BASE_RELEASE_DIR = $(RUST_TARGET_DIR)/base-profile/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
.PHONY: test-rust-sdk-base
ifneq ($(findstring linux,$(TARGET_MACHINE)),)
test-rust-sdk: test-rust-sdk-base
test-rust-sdk-base: rust-platform
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --features libvuptsdk-base --target-dir "$(RUST_TARGET_DIR)/base-profile"
	$(CC) $(LDFLAGS) -shared -Wl,-z,relro,-z,now,-z,defs -Wl,-soname,libvuptsdk-base.so.2 \
		-Wl,--version-script=rust/sdk/tests/base/zuptsdk.map -Wl,--whole-archive \
		"$(RUST_BASE_RELEASE_DIR)/libzuptsdk.a" -Wl,--no-whole-archive \
		$(SDK_RUST_SYSTEM_LIBS) $(LDLIBS) -o "$(RUST_BASE_RELEASE_DIR)/libvuptsdk-base.so.2"
	python3 tests/test_rust_base_sdk.py "$(RUST_BASE_RELEASE_DIR)/libvuptsdk-base.so.2" rust/sdk/tests/base/zuptsdk.map
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) rust/sdk/tests/base/base_allocator.c \
		"$(RUST_BASE_RELEASE_DIR)/libvuptsdk-base.so.2" $(LDLIBS) -o "$(RUST_BASE_RELEASE_DIR)/base_shared"
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isdk/include $(LDFLAGS) rust/sdk/tests/base/base_allocator.c \
		"$(RUST_BASE_RELEASE_DIR)/libzuptsdk.a" $(SDK_RUST_SYSTEM_LIBS) $(LDLIBS) -o "$(RUST_BASE_RELEASE_DIR)/base_static"
	LD_LIBRARY_PATH="$(abspath $(RUST_BASE_RELEASE_DIR))" "$(RUST_BASE_RELEASE_DIR)/base_shared"
	"$(RUST_BASE_RELEASE_DIR)/base_static"
else
test-rust-sdk-base:
	@echo "The libvuptsdk-base ELF contract requires a native Linux toolchain" >&2; exit 2
endif


audit-rust-sdk: rust-platform
	$(CARGO) fmt --manifest-path rust/sdk/Cargo.toml --check
	$(CARGO) clippy --locked --offline --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --all-targets -- -D warnings

audit-rust-format:
	$(CARGO) fmt --manifest-path rust/format/Cargo.toml --check
	$(CARGO) clippy --locked --offline --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/format/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --all-targets -- -D warnings

# ═══════════════════════════════════════════════════════════════════
# audit-licenses — verify covered code, build, CI, and packaging files carry
# the correct SPDX marker.  Legal-document completeness is audited separately
# through LICENSE*, NOTICE, and THIRD-PARTY-NOTICES.md; this target is not a
# claim of full REUSE conformance.
# AGPL-3.0-or-later for the application/core, GPL-3.0-or-later for the
# bundled codec files, BSD-2-Clause for the two xxHash-derived units, and
# CC0-1.0 for the pq-crystals/kyber-derived portions of native ML-KEM, and
# BSD-3-Clause for curve25519-donna-derived X25519 portions.
# See THIRD-PARTY-NOTICES.md.
# ═══════════════════════════════════════════════════════════════════
audit-licenses:
	@MISSING=0; WRONG=0; \
	for f in $$(find . \( -path './.serena' -o -path './rust/vendor' -o -path './rust/gui/vendor' -o -path './rust/*/target' \) -prune -o \
	             -type f \( -name '*.rs' -o -name '*.qml' -o -name '*.c' -o -name '*.h' -o -name '*.hpp' \
	             -o -name '*.py' -o -name '*.sh' -o -name '*.yml' -o -name '*.yaml' \
	             -o -name '*.jazz' -o -name '*.s' -o -name '*.S' -o -name 'Makefile' \
	             -o -name '*.map' -o -name '*.bat' -o -name '*.command' \
	             -o -name '*.desktop' -o -name '*.nemo_action' -o -name '*.spec' \
	             -o -name '*.rb' -o -name '*.scm' -o -name '*.nix' \
	             -o -name '*.iss' -o -name '*.nsi' -o -name '*.fish' \
	             -o -name 'PKGBUILD' -o -name '_service' -o -name 'rules' \) \
	             -not -path './build/*' \
	             -not -path './build_obj/*' \
	             -not -path './sdk/build/*' -print); do \
	    case "$$f" in \
	        ./rust/sdk/tests/base/base_allocator.c|./rust/sdk/tests/base/zuptsdk.map) \
	            EXPECTED_ID="Apache-2.0" ;; \
	        ./src/zupt_mlkem.c) \
	            EXPECTED_ID="AGPL-3.0-or-later AND CC0-1.0" ;; \
	        ./src/zupt_x25519.c) \
	            EXPECTED_ID="AGPL-3.0-or-later AND BSD-3-Clause" ;; \
	        ./src/zupt_xxh.c|./rust/format/src/checksum.rs) \
	            EXPECTED_ID="AGPL-3.0-or-later AND BSD-2-Clause" ;; \
	        ./src/vv_xxh64.c) \
	            EXPECTED_ID="GPL-3.0-or-later AND BSD-2-Clause" ;; \
	        ./rust/format/src/vv*.rs|./src/vv_*.c|./src/vaptvupt_api.c|./include/vv_*.h|./include/vaptvupt*.h) \
	            EXPECTED_ID="GPL-3.0-or-later" ;; \
	        *) \
	            EXPECTED_ID="AGPL-3.0-or-later" ;; \
	    esac; \
	    HEADER=$$(sed -n '1,12p' "$$f"); \
	    HEADER_COUNT=$$(printf '%s\n' "$$HEADER" | \
	        grep -c 'SPDX-License-Identifier:' || true); \
	    ACTUAL_ID=$$(printf '%s\n' "$$HEADER" | \
	        sed -n 's/^.*SPDX-License-Identifier:[[:space:]]*//p' | \
	        sed 's/[[:space:]]*\*\/[[:space:]]*$$//; s/[[:space:]]*-->[[:space:]]*$$//; s/[[:space:]]*$$//' | \
	        head -n 1); \
	    if [ "$$HEADER_COUNT" -eq 0 ]; then \
	        echo "  ✗ $$f (missing SPDX)"; \
	        MISSING=$$((MISSING+1)); \
	    elif [ "$$HEADER_COUNT" -ne 1 ] || [ "$$ACTUAL_ID" != "$$EXPECTED_ID" ]; then \
	        echo "  ✗ $$f (wrong SPDX header, expected exactly once: $$EXPECTED_ID)"; \
	        WRONG=$$((WRONG+1)); \
	    fi; \
	done; \
	if [ $$MISSING -eq 0 ] && [ $$WRONG -eq 0 ]; then \
	    echo "  ✓ Covered code/build/CI/packaging files carry correct SPDX markers"; \
	    echo "    (AGPL core; GPL codec; BSD-2 XXH64; BSD-3 X25519; CC0 ML-KEM)"; \
	else \
	    echo ""; \
	    echo "  $$MISSING missing, $$WRONG with wrong SPDX. Aborting."; \
	    exit 1; \
	fi

# Optional Jasmin textual assembly (x86_64 only). Use the compiler driver so a
# cross compiler's target, sysroot, assembler and reproducibility flags apply.
jasmin/%.o: jasmin/%.s
	$(Q)$(CC) $(CPPFLAGS) $(ASFLAGS) -c -o $@ $<

# VaptVupt codec files are compiled for the target ABI baseline.
$(VV_SIMD_OBJS): src/%.o: src/%.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) \
		$(if $(filter $@,$(CLANG_CAST_ALIGN_OBJS)),$(CLANG_CAST_ALIGN_FLAGS)) \
		-c -o $@ $<

# VaptVupt non-SIMD files use the same warning policy.
$(VV_PLAIN_OBJS): src/%.o: src/%.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) \
		$(if $(filter $@,$(CLANG_CAST_ALIGN_OBJS)),$(CLANG_CAST_ALIGN_FLAGS)) \
		-c -o $@ $<

# ZUPT core files (the SHA-NI object has its own rule below with -msha)
ZUPT_OBJS_GENERIC = $(filter-out src/zupt_sha256_shani.o,$(ZUPT_OBJS))
$(ZUPT_OBJS_GENERIC): src/%.o: src/%.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) -c -o $@ $<

# SHA-NI path needs -msha -mssse3 -msse4.1 on x86_64.
# On non-x86_64, SHANI_FLAGS is empty and the file is a no-op TU.
src/zupt_sha256_shani.o: src/zupt_sha256_shani.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(SHANI_FLAGS) \
		$(if $(filter $@,$(CLANG_CAST_ALIGN_OBJS)),$(CLANG_CAST_ALIGN_FLAGS)) \
		-c -o $@ $<

# Select each time make runs: a timestamp alone cannot identify
# the implementation of a pre-existing conventional output. Publish by rename.
define publish_artifact
set -eu; if [ -d "$@" ]; then echo "Build output is a directory: $@" >&2; exit 1; fi; \
	temp=$$(mktemp "$@.XXXXXXXX"); trap 'rm -f -- "$$temp"' EXIT; \
	install -m $(2) "$(1)" "$$temp"; mv -f -- "$$temp" "$@"
endef

c-reference: $(C_REFERENCE)
force-selection:

# Final C link step. Order matters: CFLAGS before LDFLAGS, then objects,
# then LDLIBS — keeps GCC/Clang happy when LDFLAGS contains -pie or
# similar position-sensitive flags.
$(C_REFERENCE): $(ALL_OBJS) $(JAZZ_O)
	$(Q)mkdir -p "$(@D)"
	$(Q)$(CC) $(CFLAGS) $(PROJECT_CFLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) $(PROJECT_CLI_LDFLAGS) \
		$(ALL_OBJS) $(JAZZ_O) -o "$@" \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)

ifeq ($(IMPLEMENTATION),rust)
CLI_BUILD = rust
CLI_ARTIFACT = $(RUST_RELEASE_DIR)/zupt
else
CLI_BUILD = $(C_REFERENCE)
CLI_ARTIFACT = $(C_REFERENCE)
endif

$(TARGET): $(CLI_BUILD) force-selection
	$(Q)$(call publish_artifact,$(CLI_ARTIFACT),0755)
	@# In-tree test compatibility only. Installation emits the legacy
	@# alias solely when INSTALL_LEGACY_ALIAS=1 is requested explicitly.
	$(Q)if [ "$(CREATE_TEST_ALIAS)" = 0 ]; then \
		:; \
	elif [ -L "$(LEGACY_LINK)" ]; then \
		test "$$(readlink "$(LEGACY_LINK)")" = "$(TARGET)" || { \
			echo "ERROR: refusing to replace non-ZUPT symlink: $(LEGACY_LINK)" >&2; exit 1; \
		}; \
	elif [ -e "$(LEGACY_LINK)" ]; then \
		echo "ERROR: refusing to replace existing path: $(LEGACY_LINK)" >&2; exit 1; \
	fi; \
	if [ "$(CREATE_TEST_ALIAS)" = 1 ]; then ln -sf "$(TARGET)" "$(LEGACY_LINK)"; fi
	@if [ "$(CREATE_TEST_ALIAS)" = 1 ]; then \
		echo "Build complete: ./$(TARGET) [$(TARGET_MACHINE)] (test alias: ./$(LEGACY_LINK) -> $(TARGET))"; \
	else \
		echo "Build complete: ./$(TARGET) [$(TARGET_MACHINE)] (no in-tree compatibility alias)"; \
	fi

# ═══════════════════════════════════════════════════════════════════
# INSTALL / UNINSTALL
# ═══════════════════════════════════════════════════════════════════

install: $(TARGET)
	$(Q)mkdir -p "$(DESTDIR)$(BINDIR)"
	$(Q)install -m 0755 "$(TARGET)" "$(DESTDIR)$(BINDIR)/$(TARGET)"
	$(Q)set -e; if [ "$(INSTALL_LICENSES)" = 1 ]; then \
		mkdir -p "$(DESTDIR)$(LICENSEDIR)"; \
		install -m 0644 $(LICENSE_FILES) "$(DESTDIR)$(LICENSEDIR)/"; \
		if [ "$(IMPLEMENTATION)" = rust ]; then bash scripts/install-rust-licenses.sh "$(DESTDIR)$(LICENSEDIR)/rust"; fi; \
	fi
	$(Q)set -e; if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
		ln -sf "$(TARGET)" "$(DESTDIR)$(BINDIR)/$(LEGACY_LINK)"; \
	fi

	$(Q)set -e; if [ -f "$(MANPAGE)" ]; then \
		mkdir -p "$(DESTDIR)$(MAN1DIR)"; \
		$(GZIP) $(GZIPFLAGS) -c "$(MANPAGE)" > "$(DESTDIR)$(MAN1DIR)/$(MANPAGE_GZ)"; \
		chmod 0644 "$(DESTDIR)$(MAN1DIR)/$(MANPAGE_GZ)"; \
		if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
			ln -sf "$(MANPAGE_GZ)" "$(DESTDIR)$(MAN1DIR)/$(LEGACY_PROGRAM).1.gz"; \
		fi; \
		echo "Installed: $(DESTDIR)$(MAN1DIR)/$(MANPAGE_GZ)"; \
	else \
		echo "Warning: man page not found: $(MANPAGE)"; \
	fi

	# Shell completions (v2.4.7+). Honour distro path conventions where
	# possible; downstream packagers can override DESTDIR + the specific
	# dirs as needed.
	$(Q)set -e; if [ -f completions/zupt.bash ]; then \
		mkdir -p "$(DESTDIR)$(BASHCOMPDIR)"; \
		install -m 0644 completions/zupt.bash \
			"$(DESTDIR)$(BASHCOMPDIR)/$(PROGRAM)"; \
		if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
			ln -sf "$(PROGRAM)" "$(DESTDIR)$(BASHCOMPDIR)/$(LEGACY_PROGRAM)"; \
		fi; \
		echo "Installed: $(DESTDIR)$(BASHCOMPDIR)/$(PROGRAM)"; \
	fi
	$(Q)set -e; if [ -f completions/_zupt ]; then \
		mkdir -p "$(DESTDIR)$(ZSHCOMPDIR)"; \
		install -m 0644 completions/_zupt \
			"$(DESTDIR)$(ZSHCOMPDIR)/_$(PROGRAM)"; \
		if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
			ln -sf "_$(PROGRAM)" "$(DESTDIR)$(ZSHCOMPDIR)/_$(LEGACY_PROGRAM)"; \
		fi; \
		echo "Installed: $(DESTDIR)$(ZSHCOMPDIR)/_$(PROGRAM)"; \
	fi
	$(Q)set -e; if [ -f completions/zupt.fish ]; then \
		mkdir -p "$(DESTDIR)$(FISHCOMPDIR)"; \
		install -m 0644 completions/zupt.fish \
			"$(DESTDIR)$(FISHCOMPDIR)/$(PROGRAM).fish"; \
		if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
			ln -sf "$(PROGRAM).fish" "$(DESTDIR)$(FISHCOMPDIR)/$(LEGACY_PROGRAM).fish"; \
		fi; \
		echo "Installed: $(DESTDIR)$(FISHCOMPDIR)/$(PROGRAM).fish"; \
	fi

	@echo "Installed: $(DESTDIR)$(BINDIR)/$(TARGET)"

uninstall:
ifeq ($(IMPLEMENTATION),rust)
	$(Q)bash scripts/install-rust-licenses.sh --uninstall "$(DESTDIR)$(LICENSEDIR)/rust"
endif
	$(Q)rm -f "$(DESTDIR)$(BINDIR)/$(TARGET)"
	$(Q)rm -f "$(DESTDIR)$(MAN1DIR)/$(MANPAGE_GZ)"
	$(Q)rm -f "$(DESTDIR)$(BASHCOMPDIR)/$(PROGRAM)"
	$(Q)rm -f "$(DESTDIR)$(ZSHCOMPDIR)/_$(PROGRAM)"
	$(Q)rm -f "$(DESTDIR)$(FISHCOMPDIR)/$(PROGRAM).fish"
	$(Q)set -eu; for license_file in $(LICENSE_FILES); do \
		rm -f "$(DESTDIR)$(LICENSEDIR)/$${license_file##*/}"; \
	done
	$(Q)for item in \
		"$(DESTDIR)$(BINDIR)/$(LEGACY_LINK):$(TARGET)" \
		"$(DESTDIR)$(MAN1DIR)/$(LEGACY_PROGRAM).1.gz:$(MANPAGE_GZ)" \
		"$(DESTDIR)$(BASHCOMPDIR)/$(LEGACY_PROGRAM):$(PROGRAM)" \
		"$(DESTDIR)$(ZSHCOMPDIR)/_$(LEGACY_PROGRAM):_$(PROGRAM)" \
		"$(DESTDIR)$(FISHCOMPDIR)/$(LEGACY_PROGRAM).fish:$(PROGRAM).fish"; do \
		path=$${item%:*}; expected=$${item##*:}; \
		if [ -L "$$path" ] && [ "$$(readlink "$$path")" = "$$expected" ]; then rm -f "$$path"; fi; \
	done

# ═══════════════════════════════════════════════════════════════════
# DIST — reproducible source tarball for distro packaging
# ═══════════════════════════════════════════════════════════════════
#
# `make dist` produces zupt-VERSION.tar.gz that is BYTE-IDENTICAL given
# the same input source tree. Properties:
#
#   - Files sorted by name (stable order regardless of filesystem layout)
#   - mtime fixed to SOURCE_DATE_EPOCH (`.source-date-epoch`, then HEAD fallback)
#   - uid/gid fixed to root (0/0) via --owner / --group
#   - gzip wrapped with --no-name (no embedded timestamp/filename)
#   - No binaries, no .o, no .so. Source only.
#
# The archive always represents the tree of committed HEAD, never ignored build
# output or uncommitted files.  Archiving the tree object also avoids Git's
# commit-ID PAX header, so an export-ignored-only commit cannot change its bytes.
# Override DIST_TARBALL for a packaging work directory.
DIST_VERSION = $(shell sed -n 's/^\#define ZUPT_VERSION_STRING "\([^"]*\)".*/\1/p' include/zupt.h)
DIST_NAME = $(PROGRAM)-$(DIST_VERSION)
DIST_TARBALL ?= /tmp/$(DIST_NAME).tar.gz
SOURCE_DATE_EPOCH ?= $(shell epoch=$$(sed -n 's/^[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$$/\1/p' .source-date-epoch 2>/dev/null | head -n 1); if test -n "$$epoch"; then printf '%s' "$$epoch"; else git log -1 --format=%ct HEAD 2>/dev/null; fi)
SOURCE_AUDIT ?= scripts/check-source-only.sh

source-audit:
	$(Q)test -f "$(SOURCE_AUDIT)" || { \
		echo "ERROR: source-only scanner not found: $(SOURCE_AUDIT)" >&2; \
		exit 1; \
	}
	$(Q)bash "$(SOURCE_AUDIT)"

dist: SHELL := bash
dist:
	$(Q)set -euo pipefail; \
	export LC_ALL=C; \
	umask 022; \
	unset TAR_OPTIONS; \
	test -n "$(DIST_VERSION)" || { echo "ERROR: cannot determine source version" >&2; exit 1; }; \
	test -n "$(SOURCE_DATE_EPOCH)" || { echo "ERROR: SOURCE_DATE_EPOCH is empty" >&2; exit 1; }; \
	case "$(SOURCE_DATE_EPOCH)" in *[!0-9]*) echo "ERROR: SOURCE_DATE_EPOCH must be an integer" >&2; exit 1;; esac; \
	test -f "$(SOURCE_AUDIT)" || { echo "ERROR: source-only scanner not found: $(SOURCE_AUDIT)" >&2; exit 1; }; \
	git rev-parse --verify 'HEAD^{commit}' >/dev/null; \
	dist_tree=$$(git rev-parse --verify 'HEAD^{tree}'); \
	status=$$(git -c core.quotePath=true status --porcelain --untracked-files=normal); \
	test -z "$$status" || { \
		echo "ERROR: dist requires a clean committed source tree" >&2; \
		printf '%s\n' "$$status" | awk 'NR <= 20 { print substr($$0, 1, 256) } NR == 21 { print "[additional paths omitted]" }' >&2; \
		exit 1; \
	}; \
	tmp=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-dist.XXXXXXXX"); \
	trap 'rm -rf -- "$$tmp"' EXIT HUP INT TERM; \
	git archive --format=tar --mtime="@$(SOURCE_DATE_EPOCH)" \
		--prefix="$(DIST_NAME)/" "$$dist_tree" | \
		$(GZIP) $(GZIPFLAGS) > "$$tmp/$(DIST_NAME).tar.gz"; \
	bash "$(SOURCE_AUDIT)" --archive "$$tmp/$(DIST_NAME).tar.gz"; \
	mkdir -p "$$(dirname "$(DIST_TARBALL)")"; \
	mv -f "$$tmp/$(DIST_NAME).tar.gz" "$(DIST_TARBALL)"; \
	trap - EXIT HUP INT TERM; \
	rm -rf -- "$$tmp"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		digest=$$(sha256sum "$(DIST_TARBALL)" | awk '{print $$1}'); \
	elif command -v shasum >/dev/null 2>&1; then \
		digest=$$(shasum -a 256 "$(DIST_TARBALL)" | awk '{print $$1}'); \
	else \
		echo "ERROR: sha256sum or shasum is required" >&2; exit 1; \
	fi; \
	bytes=$$(wc -c < "$(DIST_TARBALL)"); \
	printf '\n  Reproducible source tarball:\n    %s\n    sha256: %s\n    bytes: %s\n' \
		"$(DIST_TARBALL)" "$$digest" "$$bytes"

test-dist-source-state:
	$(Q)bash tests/test_dist_source_state.sh

test-quick-harness:
	$(Q)bash tests/test_quick_harness.sh

.PHONY: test-threaded-harness
check: test-threaded-harness
test-threaded-harness: tests/test_threaded.sh tests/test_threaded_harness.sh
	$(Q)bash tests/test_threaded_harness.sh

# The Rust checks compare archives with an independent C executable.
ifeq ($(IMPLEMENTATION),rust)
check: test-rust-format test-rust-sdk
endif
.PHONY: test-build-selection
check: test-build-selection
test-build-selection:
	$(Q)MAKE="$(MAKE)" bash tests/test_build_selection.sh

ZUPT_REFERENCE ?= $(abspath $(C_REFERENCE))
.PHONY: test-rust-varint audit-rust-varint
.PHONY: test-rust-format
test-rust-format: $(if $(filter $(abspath $(C_REFERENCE)),$(ZUPT_REFERENCE)),c-reference)
	$(Q)ZUPT_REFERENCE="$(ZUPT_REFERENCE)" CARGO="$(CARGO)" $(PYTHON) -B tests/test_rust_format.py

test-rust-varint:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS)" CFLAGS="$(CFLAGS)" \
		LDFLAGS="$(LDFLAGS)" LDLIBS="$(LDLIBS)" CARGO="$(CARGO)" \
		bash tests/test_rust_varint.sh

audit-rust-varint:
	$(Q)CARGO="$(CARGO)" bash tests/test_rust_varint.sh --audit

test-packaging-failures:
	$(Q)$(PYTHON) -B tests/test_package_publication.py
	$(Q)bash tests/test_deb_packaging_failures.sh
	$(Q)bash tests/test_rpm_packaging_failures.sh

.PHONY: test-ci-credentials
check: test-ci-credentials
test-ci-credentials: tests/test_ci_credentials.py .github/workflows/ci.yml
	$(Q)$(PYTHON) -B tests/test_ci_credentials.py

# ═══════════════════════════════════════════════════════════════════
# CLEAN
# ═══════════════════════════════════════════════════════════════════

clean:
	$(Q)rm -f $(PROGRAM) $(PROGRAM).exe $(LEGACY_PROGRAM) $(LEGACY_PROGRAM).exe $(MANPAGE_GZ) \
		zupt_asan \
		test_vectors test_f06 test_vaptvupt \
		test_ans_allocation$(EXEEXT) test_ans_decode_bounds$(EXEEXT) test_aes_nist$(EXEEXT) test_huffman_allocation$(EXEEXT) test_entropy_literal_limit$(EXEEXT) \
		test_sdk_adapter$(EXEEXT) test_pqbox_envelope$(EXEEXT) test_native_envelope$(EXEEXT) test_native_key_read_errors$(EXEEXT) \
		fuzz_decompress fuzz_vv_decompress tests/fuzz_format \
		*.gcda *.gcno *.profraw *.profdata \
		src/*.o src/*.gcda src/*.gcno jasmin/*.o jasmin/*.gcda jasmin/*.gcno \
		tests/*.gcda tests/*.gcno sdk/*.gcda sdk/*.gcno
	$(Q)for link in $(LEGACY_PROGRAM) $(LEGACY_PROGRAM).exe; do \
		if [ -L "$$link" ]; then \
			case "$$(readlink "$$link")" in $(PROGRAM)|$(PROGRAM).exe) rm -f "$$link" ;; esac; \
		fi; \
	done
	$(Q)rm -rf sdk/build build build_obj coverage

# ═══════════════════════════════════════════════════════════════════
# TEST TARGETS
# ═══════════════════════════════════════════════════════════════════

test: check

# Qt is a separate dependency, not part of the distro-safe CLI check target.
# Explicit GUI validation must fail if Qt or a real CLI workflow is broken.
check-gui: gui
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop --all-targets
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" $(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--test cli_workflows -- --ignored --test-threads=1
	$(Q)QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		$(QMLTESTRUNNER) -input rust/gui/tests/qml
	$(Q)QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_BIN="$(CURDIR)/$(TARGET)" "$(RUST_GUI_BINARY)" --selftest

# Preserve the original GUI oracle for compatibility checks; it is not installed.
.PHONY: check-gui-reference
check-gui-reference: $(TARGET)
	$(Q)QT_QPA_PLATFORM=offscreen PYTHONDONTWRITEBYTECODE=1 \
		ZUPT_BIN="$(CURDIR)/$(TARGET)" $(PYTHON) tests/test_gui_workflows.py

test-all: check test-kdf-transparency
	$(Q)bash tests/regression.sh ./$(TARGET)
	$(Q)sh tests/test_threaded.sh ./$(TARGET)
	$(Q)sh tests/test_pq.sh ./$(TARGET)
	$(Q)bash tests/test_dedup_props.sh ./$(TARGET)
	$(Q)$(MAKE) test-ct-timing
	$(Q)$(MAKE) test-codec-exact-size
	$(Q)bash tests/test_mlkem_fips203.sh
	$(Q)bash tests/test_sdk.sh
	$(Q)bash tests/test_pqbox.sh
	$(Q)bash tests/test_audit.sh

.PHONY: test-codec-exact-size test-codec-exact-size-wrapper
test-codec-exact-size:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		VV_CAST_ALIGN_FLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" \
		LDLIBS="$(LDLIBS) $(PROJECT_LDLIBS)" \
		bash tests/test_codec_exact_size.sh

test-codec-exact-size-wrapper:
	$(Q)MAKE="$(MAKE)" bash tests/test_codec_exact_size_wrapper.sh

# Release-only gates need a committed Git checkout and packaging metadata.
# Keep them out of downstream %check, which intentionally has no dist rebuild.
release-check: test-all audit-licenses test-dist-source-state test-quick-harness test-packaging-failures test-jasmin-source test-jasmin-wipe-checker test-frama-ans-decode-bounds test-frama-ans-reader test-frama-ans-frequencies test-frama-ans-logarithm test-frama-ans-log-bounds test-frama-aes-nist test-portable-gui
	$(Q)$(MAKE) sdk-test
	$(Q)bash tests/test_static_analysis.sh
	$(Q)bash tests/test_packaging_syntax.sh
	$(Q)bash scripts/test-installed-zupt.sh ./$(TARGET)
	$(Q)if [ "$(WITH_SDK)" = 1 ]; then \
		bash tests/test_audit_flake.sh "$${AUDIT_FLAKE_RUNS:-3}"; \
	else \
		echo "SKIP: audit flake stress needs WITH_SDK=1 and system libvuptsdk"; \
	fi
	$(Q)$(MAKE) clean
	$(Q)bash "$(SOURCE_AUDIT)"
	$(Q)bash tests/test_dist_reproducible.sh

# ═══════════════════════════════════════════════════════════════════
# CHECK — distro-friendly safe subset
# ═══════════════════════════════════════════════════════════════════
#
# Targeted at downstream packagers (openSUSE OBS, Debian, Fedora) who
# need a `%check` / `override_dh_auto_test` target that:
#
#   - Runs in a few minutes (not the full byte-sweep arc)
#   - Doesn't call `make clean` mid-stream (rules out test_dist_reproducible.sh)
#   - Doesn't depend on tools that may be absent in the build chroot
#     (no python3 PyYAML, no ruby, no dpkg-parsechangelog)
#   - Doesn't depend on multi-threading that's flaky under emulation
#     (skips real test_threaded.sh codec work and test_pq.sh's MT subset;
#      the synthetic threaded-harness process controls still run)
#   - Covers the source-only CLI, archive safety, HMAC/integrity regressions,
#     codec checks and cryptographic primitive vectors
#   - Verifies cryptographic primitives against NIST/RFC vectors
#
# This is the recommended target for OBS %check sections.

check: check-cli test-vectors test-f06 test-vv test-aes-nist test-frama-aes-nist-wrapper test-huffman-estimator test-ans-allocation test-ans-decode-bounds test-entropy-literal-limit test-frama-ans-decode-bounds-wrapper test-frama-ans-reader-wrapper test-frama-ans-log-bounds-wrapper test-jasmin-source-wrapper test-jasmin-wipe-checker test-huffman-allocation test-sdk-adapter test-sdk-build-flags test-pqbox-envelope test-native-envelope test-fuzz-harness test-fuzz-build test-fuzz-build-wrapper test-static-analysis-harness test-worker-start test-windows-thread-start test-ct-timing-harness test-sha256-shani test-hmac-incremental test-crypto-test-wrappers test-codec-exact-size-wrapper test-kdf-transparency-harness test-installed-smoke-harness
	$(Q)./test_vectors
	@echo ""
	@echo "  ═════════════════════════════════════════"
	@echo "  All executed distro-safe checks passed (see SKIP lines above)."
	@echo "  ═════════════════════════════════════════"

.PHONY: check-cli
check-cli: $(TARGET)
	$(Q)sh tests/run_quick.sh ./$(TARGET)
	$(Q)bash tests/test_quick_harness.sh
	$(Q)bash tests/test_path_traversal.sh ./$(TARGET)
	$(Q)bash tests/test_arg_order.sh ./$(TARGET)
	$(Q)bash tests/test_password_sources.sh ./$(TARGET)
	$(Q)bash tests/test_password_tty_signal.sh ./$(TARGET)
	$(Q)bash tests/test_key_files.sh ./$(TARGET)
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" bash tests/test_f08_topmac.sh
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" bash tests/test_f09_preface.sh
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" bash tests/test_f10_kdf_default.sh
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" bash tests/test_f11_authfail_message.sh
	$(Q)ZUPT_BIN="$(CURDIR)/$(TARGET)" bash tests/test_f12_comment.sh
	$(Q)bash tests/test_atomic_archive_output.sh ./$(TARGET)
	$(Q)bash tests/test_legacy_disk_5_2_1.sh ./$(TARGET)
	$(Q)bash tests/test_disk_device_capacity.sh ./$(TARGET)
	$(Q)bash tests/test_block_swap.sh ./$(TARGET)
	$(Q)bash tests/test_block_type_confusion.sh ./$(TARGET)
	$(Q)bash tests/test_authenticated_dedup_reorder.sh ./$(TARGET)
	$(Q)bash tests/test_format_little_endian.sh ./$(TARGET)
	$(Q)bash tests/test_dedup_nonce.sh ./$(TARGET)
	$(Q)bash tests/test_gui_branding.sh ./$(TARGET)
	$(Q)bash tests/test_help_consistency.sh ./$(TARGET)
	$(Q)sh tests/test_suite_reporting.sh
	$(Q)bash tests/test_benchmark_temp_safety.sh ./$(TARGET)
	$(Q)bash tests/test_vv_decode_slack.sh ./$(TARGET)
	$(Q)bash tests/test_completions_manpage.sh
	$(Q)bash tests/test_source_only.sh

.PHONY: test-vv-decode-slack-harness
check: test-vv-decode-slack-harness
test-vv-decode-slack-harness: tests/test_vv_decode_slack.sh tests/test_vv_decode_slack_harness.sh
	$(Q)bash tests/test_vv_decode_slack_harness.sh

TEST_CRYPTO_SOURCES = src/zupt_sha256.c src/zupt_sha256_shani.c \
	src/zupt_crypto.c src/zupt_aes256.c src/zupt_xxh.c src/zupt_keccak.c \
	src/zupt_x25519.c src/zupt_mlkem.c src/zupt_cpuid.c src/zupt_mlock.c
TEST_CRYPTO_OBJS = $(TEST_CRYPTO_SOURCES:.c=.o)

test-vectors: tests/test_vectors.c $(HEADERS) $(TEST_CRYPTO_OBJS) $(JAZZ_O)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_vectors.c $(TEST_CRYPTO_OBJS) $(JAZZ_O) \
		-o test_vectors $(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)

test-native-envelope: tests/test_native_envelope.c $(HEADERS) $(TEST_CRYPTO_OBJS) $(JAZZ_O)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_native_envelope.c $(TEST_CRYPTO_OBJS) $(JAZZ_O) \
		-o test_native_envelope$(EXEEXT) \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)set -eu; test_dir=$$(mktemp -d); \
		trap 'rm -rf "$$test_dir"' EXIT HUP INT TERM; \
		./test_native_envelope$(EXEEXT) "$$test_dir"

check: test-native-key-read-errors
test-native-key-read-errors: tests/test_native_key_read_errors.c $(HEADERS) $(TEST_CRYPTO_OBJS) $(JAZZ_O)
ifeq ($(strip $(TARGET_MACHINE)),)
	@echo "FAIL: cannot determine compiler target for native key read fault injection" >&2; exit 1
else ifeq ($(strip $(TARGET_MACHINE)),unknown)
	@echo "FAIL: unknown compiler target for native key read fault injection" >&2; exit 1
else ifneq ($(findstring android,$(TARGET_MACHINE)),)
	@echo "SKIP: native key read fault injection requires GNU/Linux cookie streams and fopen wrapping"
else ifneq ($(findstring linux,$(TARGET_MACHINE)),)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_native_key_read_errors.c $(TEST_CRYPTO_OBJS) $(JAZZ_O) \
		-Wl,--wrap=fopen -Wl,--wrap=fread -Wl,--wrap=fgetc -Wl,--wrap=fclose \
		-o test_native_key_read_errors$(EXEEXT) \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)set -eu; test_dir=$$(mktemp -d); \
		trap 'rm -rf "$$test_dir"' EXIT HUP INT TERM; \
		mkdir -m 700 "$$test_dir/fixture"; \
		./test_native_key_read_errors$(EXEEXT) "$$test_dir/fixture"; \
		printf 'foreign export sentinel\n' > "$$test_dir/expected-export"; \
		cp "$$test_dir/expected-export" "$$test_dir/fixture/ZKEY-export.key"; \
		ln "$$test_dir/fixture/ZKEY-export.key" "$$test_dir/held-export"; \
		status=0; ./test_native_key_read_errors$(EXEEXT) "$$test_dir/fixture" \
			> "$$test_dir/nonempty.log" 2>&1 || status=$$?; \
		if [ "$$status" -ne 2 ]; then \
			cat "$$test_dir/nonempty.log" >&2; \
			echo 'FAIL: native key fixture did not reject a nonempty directory before testing' >&2; exit 1; \
		fi; \
		test "$$test_dir/fixture/ZKEY-export.key" -ef "$$test_dir/held-export"; \
		cmp -s "$$test_dir/fixture/ZKEY-export.key" "$$test_dir/expected-export"; \
		echo 'PASS: native key fixture preserves a preexisting export and its inode'
else
	@echo "SKIP: native key read fault injection requires GNU/Linux cookie streams and fopen wrapping"
endif

# F-06 regression — HMAC accept-on-disjoint-bits (ZUPT 2.2.5).
# Inherits $(CFLAGS) so ZUPT_USE_JASMIN is defined on x86_64 (exercising
# the original buggy path). Links the same crypto modules as test-vectors
# plus the Jasmin .o files when available.
test-f06: tests/test_f06_hmac.c $(HEADERS) $(TEST_CRYPTO_OBJS) $(JAZZ_O)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_f06_hmac.c $(TEST_CRYPTO_OBJS) $(JAZZ_O) -o test_f06 \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_f06

test-sdk-build-flags:
	$(Q)MAKE="$(MAKE)" CC="$(CC)" bash tests/test_sdk_build_flags.sh

# VAPTVUPT: VaptVupt codec unit tests
TEST_VV_OBJS = $(VV_SIMD_OBJS) $(VV_PLAIN_OBJS) src/zupt_xxh.o src/zupt_cpuid.o
test-vv: tests/test_vaptvupt.c $(HEADERS) $(TEST_VV_OBJS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) tests/test_vaptvupt.c $(TEST_VV_OBJS) \
		-o test_vaptvupt $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_vaptvupt

test-huffman-estimator:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		VV_ANS_CFLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		sh tests/test_huffman_estimator.sh

test-ans-allocation: tests/test_ans_allocation.c src/vv_ans.c $(HEADERS) src/vv_huffman.o
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		$(CLANG_CAST_ALIGN_FLAGS) $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_ans_allocation.c src/vv_huffman.o -o test_ans_allocation$(EXEEXT) \
		$(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_ans_allocation$(EXEEXT)

test-ans-decode-bounds: tests/test_ans_decode_bounds.c src/vv_ans.o src/vv_huffman.o $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		-UNDEBUG $(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_ans_decode_bounds.c src/vv_ans.o src/vv_huffman.o \
		-o test_ans_decode_bounds$(EXEEXT) $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_ans_decode_bounds$(EXEEXT)
	@echo "PASS: ANS4 rejects invalid metadata and decodes exact-sized literal and match tails"

# Keep allocation observation across all linked codec modules without changing
# production objects or depending on GNU linker interposition.
test-entropy-literal-limit: tests/test_entropy_literal_limit.c $(HEADERS) $(TEST_VV_OBJS:.o=.c)
	$(Q)set -eu; test_dir=$$(mktemp -d); \
		trap 'rm -rf "$$test_dir"' EXIT; trap 'exit 1' HUP INT TERM; \
		for source in $(TEST_VV_OBJS:.o=.c); do \
			cast_flags=; \
			case "$$source" in src/vv_ans.c|src/vv_simd.c) cast_flags="$(CLANG_CAST_ALIGN_FLAGS)" ;; esac; \
			$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
				$$cast_flags -Dmalloc=observed_malloc -c "$$source" \
				-o "$$test_dir/$${source##*/}.o"; \
		done; \
		$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
			$(LDFLAGS) $(PROJECT_LDFLAGS) tests/test_entropy_literal_limit.c \
			"$$test_dir"/*.o -o "$$test_dir/test_entropy_literal_limit$(EXEEXT)" \
			$(PROJECT_LDLIBS) $(LDLIBS); \
		"$$test_dir/test_entropy_literal_limit$(EXEEXT)"

test-frama-ans-decode-bounds:
	$(Q)sh tests/test_frama_ans_decode_bounds.sh

test-frama-ans-decode-bounds-wrapper:
	$(Q)sh tests/test_frama_ans_decode_bounds_wrapper.sh

test-frama-ans-reader:
	$(Q)sh tests/test_frama_ans_reader.sh

test-frama-ans-frequencies:
	$(Q)sh tests/test_frama_ans_reader.sh frequency

test-frama-ans-logarithm:
	$(Q)sh tests/test_frama_ans_reader.sh logarithm

test-frama-ans-reader-wrapper:
	$(Q)sh tests/test_frama_ans_reader_wrapper.sh

test-frama-ans-log-bounds:
	$(Q)sh tests/test_frama_ans_log_bounds.sh

test-frama-ans-log-bounds-wrapper:
	$(Q)sh tests/test_frama_ans_log_bounds_wrapper.sh

test-aes-nist: tests/test_aes_nist.c src/zupt_aes256.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) -UNDEBUG \
		tests/test_aes_nist.c src/zupt_aes256.c -o test_aes_nist$(EXEEXT) \
		$(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_aes_nist$(EXEEXT)
	@echo "PASS: portable AES, four NIST F.1.5 blocks, 64 byte assertions"

test-frama-aes-nist:
	$(Q)sh tests/test_frama_aes_nist.sh

test-frama-aes-nist-wrapper:
	$(Q)sh tests/test_frama_aes_nist_wrapper.sh

test-jasmin-source:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" ASFLAGS="$(ASFLAGS)" LDFLAGS="$(LDFLAGS)" \
		LDLIBS="$(LDLIBS)" sh tests/test_jasmin_source.sh

test-jasmin-source-wrapper:
	$(Q)sh tests/test_jasmin_source_wrapper.sh

test-jasmin-wipe-checker:
	$(Q)sh tests/test_jasmin_wipe_checker.sh

test-huffman-allocation: tests/test_huffman_allocation.c src/vv_huffman.c $(HEADERS)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) \
		tests/test_huffman_allocation.c -o test_huffman_allocation$(EXEEXT) \
		$(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_huffman_allocation$(EXEEXT)

test-sdk-adapter: tests/test_sdk_adapter.c src/zupt_crypto_sdk.c \
                  tests/sdk_adapter_stubs/zuptsdk.h \
                  tests/sdk_adapter_stubs/zuptsdk_easy.h include/zupt.h
	$(Q)$(CC) -Itests/sdk_adapter_stubs $(CPPFLAGS) $(PROJECT_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) -Werror -DZUPT_WITH_SDK \
		$(LDFLAGS) $(PROJECT_LDFLAGS) tests/test_sdk_adapter.c \
		-o test_sdk_adapter$(EXEEXT) $(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)./test_sdk_adapter$(EXEEXT)

test-pqbox-envelope: tests/test_pqbox_envelope.c src/zupt_crypto_pqbox.c \
                     tests/fixtures/pqbox/pqvaptvupt.h $(HEADERS)
	$(Q)$(CC) -Itests/fixtures/pqbox $(CPPFLAGS) $(PROJECT_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) -Werror -DZUPT_WITH_PQBOX \
		$(LDFLAGS) $(PROJECT_LDFLAGS) tests/test_pqbox_envelope.c \
		src/zupt_crypto_pqbox.c -o test_pqbox_envelope$(EXEEXT) \
		$(PROJECT_LDLIBS) $(LDLIBS)
	$(Q)set -eu; test_dir=$$(mktemp -d); \
		trap 'rm -rf "$$test_dir"' EXIT HUP INT TERM; \
		./test_pqbox_envelope$(EXEEXT) "$$test_dir"

.PHONY: test-fuzz-harness test-fuzz-build test-fuzz-build-wrapper test-static-analysis-harness
test-fuzz-harness:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		sh tests/test_fuzz_format_harness.sh

test-fuzz-build: $(TARGET)
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS)" CFLAGS="$(CFLAGS)" \
		LDFLAGS="$(LDFLAGS)" LDLIBS="$(LDLIBS)" MAKE="$(MAKE)" FUZZ_TEST_CLI="$(CURDIR)/$(TARGET)" \
		sh tests/test_fuzz_build.sh

test-fuzz-build-wrapper:
	$(Q)sh tests/test_fuzz_build_wrapper.sh

test-static-analysis-harness:
	$(Q)sh tests/test_static_analysis_harness.sh

.PHONY: test-disk-ioctl-abi test-disk-ioctl-abi-wrapper test-worker-start test-windows-thread-start
check: test-disk-ioctl-abi test-disk-ioctl-abi-wrapper

test-disk-ioctl-abi:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		sh tests/test_disk_ioctl_abi.sh

test-disk-ioctl-abi-wrapper:
	$(Q)sh tests/test_disk_ioctl_abi_wrapper.sh

.PHONY: test-atomic-output-probe
check: test-atomic-output-probe
test-atomic-output-probe:
	$(Q)bash tests/test_atomic_archive_output_probe.sh

.PHONY: test-legacy-disk-compiler
check: test-legacy-disk-compiler
test-legacy-disk-compiler:
	$(Q)bash tests/test_legacy_disk_5_2_1_compiler.sh

.PHONY: test-legacy-envelope-dispatch
check: test-legacy-envelope-dispatch
ifeq ($(EXEEXT),.exe)
# PE can retain unrelated archive operations from the parser translation unit.
LEGACY_ENVELOPE_OBJECTS = $(filter-out src/zupt_main.o src/zupt_format.o src/zupt_xxh.o,$(ALL_OBJS)) $(JAZZ_O)
endif
test-legacy-envelope-dispatch: $(LEGACY_ENVELOPE_OBJECTS)
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" \
		LDLIBS="$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)" \
		sh tests/test_legacy_envelope_dispatch.sh $(LEGACY_ENVELOPE_OBJECTS)

# Exercise distro PIE flags even when the caller leaves LDFLAGS empty.
test-worker-start: $(C_REFERENCE)
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS) -Wl,-pie" LDLIBS="$(LDLIBS)" \
		sh tests/test_partial_worker_start.sh "$(abspath $(C_REFERENCE))"

.PHONY: test-worker-allocation
check: test-worker-allocation
test-worker-allocation:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS)" CFLAGS="$(CFLAGS)" \
		LDFLAGS="$(LDFLAGS)" LDLIBS="$(LDLIBS)" MAKE="$(MAKE)" \
		bash tests/test_worker_allocation.sh

test-windows-thread-start:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		sh tests/test_windows_thread_start.sh

.PHONY: test-sha256-shani test-hmac-incremental test-crypto-test-wrappers
test-sha256-shani:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		SHANI_CFLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		bash tests/test_sha256_shani.sh

test-hmac-incremental:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		SHANI_CFLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		bash tests/test_hmac_incremental.sh

test-crypto-test-wrappers:
	$(Q)bash tests/test_crypto_test_wrappers.sh

.PHONY: test-installed-smoke-harness
test-installed-smoke-harness: $(TARGET) scripts/test-installed-zupt.sh tests/test_installed_smoke_harness.sh
	$(Q)bash tests/test_installed_smoke_harness.sh ./$(TARGET) $(if $(filter c,$(IMPLEMENTATION)),--c-reference)

.PHONY: test-portable-gui test-installed-docs
check: test-installed-docs
test-installed-docs: scripts/check-installed-docs.py tests/test_installed_docs.py
	$(Q)$(PYTHON) -B tests/test_installed_docs.py

test-portable-gui: $(TARGET) packaging/build-portable-gui.sh tests/test_portable_gui.py scripts/check-source-only.sh
	$(Q)PYTHONDONTWRITEBYTECODE=1 ZUPT_BIN="$(abspath $(TARGET))" \
		$(PYTHON) tests/test_portable_gui.py

test-kdf-transparency:
	$(Q)CC="$(CC)" SDK_CPPFLAGS="$(SDK_CPPFLAGS)" SDK_LDLIBS="$(SDK_LDLIBS)" \
		bash tests/test_kdf_transparency.sh

test-kdf-transparency-harness:
	+$(Q)CC="$(CC)" MAKE="$(MAKE)" \
		sh tests/test_kdf_transparency_harness.sh

.PHONY: test-ct-timing-harness test-ct-timing
test-ct-timing-harness:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		SHANI_CFLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		sh tests/test_ct_timing_harness.sh

test-ct-timing:
	$(Q)CC="$(CC)" CPPFLAGS="$(CPPFLAGS) $(PROJECT_CPPFLAGS)" \
		CFLAGS="$(CFLAGS) $(PROJECT_CFLAGS)" \
		SHANI_CFLAGS="$(CLANG_CAST_ALIGN_FLAGS)" \
		LDFLAGS="$(LDFLAGS) $(PROJECT_LDFLAGS)" LDLIBS="$(LDLIBS)" \
		bash tests/test_ct_timing.sh

ASAN_BUILD_DIR = build/asan
ASAN_CFLAGS ?= -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined
ASAN_LDFLAGS ?= -fsanitize=address,undefined
ASAN_OBJS = $(patsubst src/%.c,$(ASAN_BUILD_DIR)/%.o,$(SOURCES))
ASAN_CAST_ALIGN_OBJS = $(patsubst src/%.o,$(ASAN_BUILD_DIR)/%.o,$(CLANG_CAST_ALIGN_OBJS))

$(ASAN_BUILD_DIR):
	$(Q)mkdir -p "$@"

$(ASAN_BUILD_DIR)/zupt_sha256_shani.o: src/zupt_sha256_shani.c $(HEADERS) | $(ASAN_BUILD_DIR)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) $(SHANI_FLAGS) \
		$(CLANG_CAST_ALIGN_FLAGS) -c -o $@ $<

$(ASAN_BUILD_DIR)/vv_%.o: src/vv_%.c $(HEADERS) | $(ASAN_BUILD_DIR)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) \
		$(if $(filter $@,$(ASAN_CAST_ALIGN_OBJS)),$(CLANG_CAST_ALIGN_FLAGS)) -c -o $@ $<

$(ASAN_BUILD_DIR)/vaptvupt_api.o: src/vaptvupt_api.c $(HEADERS) | $(ASAN_BUILD_DIR)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) -c -o $@ $<

$(ASAN_BUILD_DIR)/%.o: src/%.c $(HEADERS) | $(ASAN_BUILD_DIR)
	$(Q)$(CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) -c -o $@ $<

test-asan: $(ASAN_OBJS) $(JAZZ_O)
	$(Q)$(CC) $(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) $(ASAN_LDFLAGS) \
		$(ASAN_OBJS) $(JAZZ_O) -o zupt_asan \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)
	@echo "ASAN build: ./zupt_asan"

# Build the format-parser fuzz harness. Runs against ./zupt_asan to catch
# memory errors AND crashes in mutation-fuzz of the listing/extract path.
fuzz-format: tests/fuzz_format

tests/fuzz_format: tests/fuzz_format.c
	$(Q)$(CC) $(CPPFLAGS) $(CFLAGS) $(PROJECT_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) tests/fuzz_format.c \
		-o tests/fuzz_format $(PROJECT_LDLIBS) $(LDLIBS)
	@echo "Format fuzz harness: ./tests/fuzz_format"

# Run 5000 iterations of mutation fuzz against the ASAN binary.
# Any crash or sanitizer error fails CI.
fuzz-format-run: tests/fuzz_format test-asan $(TARGET)
	$(Q)set -eu; \
	tmp=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-fuzz.XXXXXXXX"); \
	trap 'rm -rf -- "$$tmp"' EXIT HUP INT TERM; \
	printf '%s\n' 'fuzz seed file' > "$$tmp/input.txt"; \
	./$(TARGET) c "$$tmp/seed.zupt" "$$tmp/input.txt" >/dev/null; \
	ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
		./tests/fuzz_format 1000 ./zupt_asan "$$tmp/seed.zupt"
	@echo "  Format fuzz: 1000 iterations under ASAN/UBSAN — no crashes."

# Runs a round-trip smoke test against the ASAN/UBSAN/LSAN-instrumented binary.
# The exhaustive codec exact-size sanitizer loop remains part of test-all.
test-asan-run: test-asan
	$(Q)set -eu; \
	tmp=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-asan.XXXXXXXX"); \
	trap 'rm -rf -- "$$tmp"' EXIT HUP INT TERM; \
	export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1; \
	export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1; \
	printf '%s\n' 'sanitizer round-trip' > "$$tmp/input.txt"; \
	./zupt_asan c "$$tmp/archive.zupt" "$$tmp/input.txt" >/dev/null; \
	./zupt_asan t "$$tmp/archive.zupt" >/dev/null; \
	mkdir "$$tmp/out"; \
	(cd "$$tmp/out" && "$(CURDIR)/zupt_asan" x "$$tmp/archive.zupt" >/dev/null); \
	extracted=$$(find "$$tmp/out" -type f -print -quit); \
	test -n "$$extracted"; \
	cmp "$$tmp/input.txt" "$$extracted"; \
	dd if=/dev/urandom of="$$tmp/block" bs=65536 count=1 2>/dev/null; \
	cp "$$tmp/block" "$$tmp/disk.img"; \
	dd if="$$tmp/block" of="$$tmp/disk.img" bs=65536 seek=1 conv=notrunc 2>/dev/null; \
	printf '%s\n' 'sanitizer-disk-password' > "$$tmp/password"; \
	./zupt_asan disk backup --dedup -b 65536 --pass-file "$$tmp/password" -s \
		"$$tmp/disk.zupt" "$$tmp/disk.img" >/dev/null; \
	./zupt_asan t --pass-file "$$tmp/password" "$$tmp/disk.zupt" >/dev/null; \
	./zupt_asan disk restore --pass-file "$$tmp/password" \
		"$$tmp/disk.zupt" "$$tmp/restored.img" >/dev/null; \
	cmp "$$tmp/disk.img" "$$tmp/restored.img"; \
	./zupt_asan --help >/dev/null; \
	./zupt_asan --version >/dev/null
	@echo "  ASAN/UBSAN: source-only smoke test passed."

# AFL++ fuzzing harnesses (requires afl-clang-fast). Compile every source with
# instrumentation while retaining translation-unit-local ISA flags.
AFL_CC ?= afl-clang-fast
AFL_CLANG_CAST_ALIGN_FLAGS :=
ifneq ($(findstring clang,$(shell $(AFL_CC) --version 2>/dev/null | head -n 1)),)
  AFL_CLANG_CAST_ALIGN_FLAGS := -Wno-cast-align
endif
FUZZ_BUILD_DIR = build/fuzz
FUZZ_SOURCES = $(filter-out src/zupt_main.c,$(SOURCES))
FUZZ_OBJS = $(patsubst src/%.c,$(FUZZ_BUILD_DIR)/%.o,$(FUZZ_SOURCES))
FUZZ_VV_OBJS = $(patsubst src/%.c,$(FUZZ_BUILD_DIR)/%.o,$(VV_SOURCES))
FUZZ_CAST_ALIGN_OBJS = $(patsubst src/%.o,$(FUZZ_BUILD_DIR)/%.o,$(CLANG_CAST_ALIGN_OBJS))

$(FUZZ_BUILD_DIR):
	$(Q)mkdir -p "$@"

$(FUZZ_BUILD_DIR)/zupt_sha256_shani.o: src/zupt_sha256_shani.c $(HEADERS) | $(FUZZ_BUILD_DIR)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) $(SHANI_FLAGS) \
		$(AFL_CLANG_CAST_ALIGN_FLAGS) -c -o $@ $<

$(FUZZ_BUILD_DIR)/vv_%.o: src/vv_%.c $(HEADERS) | $(FUZZ_BUILD_DIR)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) $(VV_WARNING_FLAGS) \
		$(if $(filter $@,$(FUZZ_CAST_ALIGN_OBJS)),$(AFL_CLANG_CAST_ALIGN_FLAGS)) \
		$(if $(filter $(FUZZ_BUILD_DIR)/vv_decoder.o,$@),$(VV_DECODER_WARNING_FLAGS)) -c -o $@ $<

$(FUZZ_BUILD_DIR)/vaptvupt_api.o: src/vaptvupt_api.c $(HEADERS) | $(FUZZ_BUILD_DIR)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) $(VV_WARNING_FLAGS) -c -o $@ $<

$(FUZZ_BUILD_DIR)/%.o: src/%.c $(HEADERS) | $(FUZZ_BUILD_DIR)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) -c -o $@ $<

fuzz_decompress: tests/fuzz_decompress.c $(FUZZ_OBJS)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) $(FEATURE_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) $(ASAN_LDFLAGS) \
		tests/fuzz_decompress.c $(FUZZ_OBJS) -o $@ \
		$(FEATURE_LDLIBS) $(PROJECT_LDLIBS) $(LDLIBS)

fuzz_vv_decompress: tests/fuzz_vv_decompress.c $(FUZZ_VV_OBJS)
	$(Q)$(AFL_CC) $(CPPFLAGS) $(PROJECT_CPPFLAGS) \
		$(CFLAGS) $(PROJECT_CFLAGS) $(ASAN_CFLAGS) \
		$(LDFLAGS) $(PROJECT_LDFLAGS) $(ASAN_LDFLAGS) \
		tests/fuzz_vv_decompress.c $(FUZZ_VV_OBJS) -o $@ \
		$(PROJECT_LDLIBS) $(LDLIBS)

fuzz-build: fuzz_decompress fuzz_vv_decompress
	@echo "Fuzz harnesses built. Run:"
	@echo "  afl-fuzz -i corpus -o findings -- ./fuzz_decompress"
	@echo "  afl-fuzz -i corpus_vv -o findings_vv -- ./fuzz_vv_decompress"

help:
	@echo "ZUPT v$(DIST_VERSION) build targets:"
	@echo "  make              Build Rust zupt on Linux and macOS"
	@echo "  make IMPLEMENTATION=c Build and select C for CLI and SDK"
	@echo "  make c-reference  Build the isolated C compatibility CLI"
	@echo "  make check-cli    Run original public CLI checks against the selected binary"
	@echo "  make rust         Build standalone Rust CLI (Rust 1.93+, offline)"
	@echo "  make test-rust-format  Rust unit and C/Rust archive compatibility tests"
	@echo "  make audit-rust-format Rust formatting and Clippy checks"
	@echo "  make rust-sdk     Build the Rust static C-ABI SDK (offline)"
	@echo "  make rust-sdk-shared Build the versioned Rust SDK shared library"
	@echo "  make test-rust-sdk Check Rust SDK against the public C ABI"
	@echo "  make audit-rust-sdk Rust SDK formatting and Clippy checks"
	@echo "  make V=1          Build with verbose output"
	@echo "  make check        Distro-safe source-only test suite"
	@echo "  make test-ci-credentials  CI credential gate failure-path regressions (Git/Bash/Python)"
	@echo "  make gui               Build the native Rust Qt GUI"
	@echo "  make install-gui       Install the GUI and dependency notices"
	@echo "  make check-gui         Qt interaction and real CLI workflow tests"
	@echo "  make test-portable-gui  Portable GUI .zupt packaging regressions (no Qt)"
	@echo "  make test-packaging-failures  DEB/RPM tool-failure regressions (no native build)"
	@echo "  make test-all     Complete runtime suite; unavailable integrations SKIP"
	@echo "  make release-check Runtime, static, packaging, source and dist gates"
	@echo "  make test-vv      VaptVupt codec unit tests"
	@echo "  make test-rust-varint  Optional C/Rust scalar compatibility tests (Rust 1.93+)"
	@echo "  make audit-rust-varint Optional Rust formatting and Clippy checks"
	@echo "  make test-asan    Build with AddressSanitizer"
	@echo "  make fuzz-build   Build AFL++ fuzzing harnesses"
	@echo "  make dist         Reproducible, audited source archive"
	@echo "  make source-audit Audit tracked, worktree and HEAD archive content"
	@echo "  make install      Install to $(PREFIX)"
	@echo "  make uninstall    Remove from $(PREFIX)"
	@echo "  make clean        Remove build artifacts"
	@echo ""
	@echo "Compiler target: $(TARGET_MACHINE)"
	@echo "Optional C integrations (IMPLEMENTATION=c):"
	@echo "  WITH_SDK=1       system libvuptsdk via pkg-config/overrides"
	@echo "  WITH_PQBOX=1     system libpqvaptvupt via pkg-config/overrides"
	@echo "  WITH_JASMIN=1    optional textual assembly on x86_64"
	@echo "  INSTALL_LEGACY_ALIAS=1 installs opt-in 'vaptvupt' compatibility links"

# ─────────────────────────────────────────────────────────────────────
#  SDK targets — see sdk/Makefile.sdk
# ─────────────────────────────────────────────────────────────────────
include sdk/Makefile.sdk
