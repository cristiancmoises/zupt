# SPDX-License-Identifier: AGPL-3.0-or-later
# ZUPT — backup compression with hybrid post-quantum encryption
# Build system. Pure GNU make over Cargo; no autotools or cmake.
#
# Targets:
#   make                Build the Rust zupt binary on Linux and macOS
#   make V=1            Verbose: show every command line
#   make install        Install to /usr/local (override with PREFIX=/usr)
#   make check          Run the offline distribution test suite
#   make gui            Build the Rust Qt GUI and CLI
#   make install-gui    Install the native GUI, desktop entry, and notices
#   make check-gui      Run Qt archive workflows with the built CLI
#   make reference      Fetch the pinned ZUPT 5.2.10 executable (network)
#   make test-rust-format  Differential checks against that reference
#   make test-all       Run the extended upstream test suite
#   make clean          Remove build artifacts
#
# Build profiles (all controllable via standard env vars):
#   CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu make   Select a Rust target
#   make PREFIX=/usr DESTDIR=/tmp/stage                Staged install for packagers
#
# CC is used only as the linker driver for the versioned SDK shared library
# and to confirm that it targets the same ABI as rustc.
CC             ?= cc
LDFLAGS        ?=
LDLIBS         ?=
PYTHON         ?= python3

CARGO          ?= cargo
RUSTC          ?= rustc
RUST_TARGET    ?= $(CARGO_BUILD_TARGET)
RUST_TARGET_FLAG = $(if $(RUST_TARGET),--target "$(RUST_TARGET)")
RUST_RELEASE_DIR = $(RUST_TARGET_DIR)/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
RUST_TARGET_DIR ?= build/rust
RUST_BUILD_JOBS ?= 2
RUST_GUI_BINARY = $(RUST_RELEASE_DIR)/zupt-gui
QMLTESTRUNNER  ?= qmltestrunner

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

TARGET_MACHINE ?= $(shell $(CC) -dumpmachine 2>/dev/null)
TARGET_CPU     := $(firstword $(subst -, ,$(TARGET_MACHINE)))
ifeq ($(strip $(TARGET_CPU)),)
  TARGET_CPU := unknown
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

# The [package] version of the CLI crate is the product version.
VERSION := $(shell awk -F'"' '/^\[/ { package = ($$0 == "[package]") } package && /^version = "/ { print $$2; exit }' rust/format/Cargo.toml)

PROGRAM     = zupt
TARGET      = $(PROGRAM)
LEGACY_PROGRAM = vaptvupt
MANPAGE    = doc/zupt.1
MANPAGE_GZ = $(PROGRAM).1.gz
REFERENCE  ?= build/reference/zupt-5.2.10
ZUPT_REFERENCE ?=

.DELETE_ON_ERROR:
.PHONY: all clean install uninstall test test-all release-check check check-gui check-vault check-vault-documents vault-screenshots vault-document-screenshots bench-gui \
        help audit-licenses audit-vendor source-audit dist test-dist-source-state test-quick-harness \
        test-packaging-failures rust rust-platform force-selection audit-rust-format \
        gui install-gui audit-rust-gui test-rust-gui-install reference \
        rust-sdk rust-sdk-shared test-rust-sdk audit-rust-sdk \
        test-rust-units test-rust-format test-rust-varint audit-rust-varint \
        test-rust-jasmin audit-rust-jasmin test-jasmin test-rust-android audit-rust-android \
        check-cli test-threaded-harness test-ci-credentials test-installed-docs \
        test-installed-smoke-harness test-portable-gui test-mutation-smoke

all: $(TARGET)

# Check both toolchains before building or publishing a native Rust product.
# GCC and rustc may spell the vendor component differently (or omit it).
# Fedora and openSUSE x86_64 GCC triples can omit the GNU ABI suffix.
rust-platform:
	$(Q)set -eu; target="$(RUST_TARGET)"; \
		if [ -z "$$target" ]; then target=$$($(RUSTC) -vV | sed -n 's/^host: //p'); fi; \
		case "$$target" in *-linux-gnu*|*-linux-musl*|*-apple-darwin) ;; \
		  *) echo "make supports Linux and macOS targets; use scripts/build-rust-windows.ps1 on Windows (got '$$target')" >&2; exit 2 ;; esac; \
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

gui: rust-platform $(TARGET)
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop --bin zupt-gui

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

rust-sdk: rust-platform
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)"

# Versioned C ABI, implemented entirely by the Rust static library.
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

# Rust API tests; the exported ABI is also exercised by the Python callers
# (sdk/tests/test_python.py, which needs cffi) and the ctypes checks below.
test-rust-sdk: rust-sdk-shared
	$(PYTHON) -B tests/test_sdk_secure_storage.py "$(RUST_RELEASE_DIR)/$(SDK_SHARED_NAME)"
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --all-targets
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/sdk/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features libvuptsdk-base --all-targets

# Isolated preview of the historical full-SDK exports. No default install.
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
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) --manifest-path rust/sdk/Cargo.toml \
		--all-features --lib --target-dir "$(RUST_FIELDS_DIR)"
	$(PYTHON) -B tests/test_rust_base_sdk.py --fields "$(RUST_FIELDS_LIB)"
	$(PYTHON) -B tests/test_sdk_secure_storage.py --preview "$(RUST_FIELDS_LIB)"
	$(PYTHON) -B tests/test_native_sdk_preview.py --library "$(RUST_FIELDS_LIB)"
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
	$(PYTHON) -B tests/test_rust_base_sdk.py "$(RUST_BASE_RELEASE_DIR)/libvuptsdk-base.so.2" rust/sdk/tests/base/zuptsdk.map
	$(PYTHON) -B tests/test_sdk_secure_storage.py "$(RUST_BASE_RELEASE_DIR)/libvuptsdk-base.so.2"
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
# AGPL-3.0-or-later for the application, GPL-3.0-or-later for the VaptVupt
# codec modules and BSD-2-Clause for the xxHash-derived checksum routines.
# See THIRD-PARTY-NOTICES.md.
# ═══════════════════════════════════════════════════════════════════
audit-licenses:
	@MISSING=0; WRONG=0; \
	for f in $$(find . \( -path './.serena' -o -path './rust/vendor' -o -path './rust/gui/vendor' -o -path './rust/*/target' \) -prune -o \
	             -type f \( -name '*.rs' -o -name '*.qml' -o -name '*.h' \
	             -o -name '*.py' -o -name '*.sh' -o -name '*.yml' -o -name '*.yaml' \
	             -o -name '*.jazz' -o -name '*.s' -o -name '*.ec' \
	             -o -name 'Makefile' -o -name '*.map' -o -name '*.bat' -o -name '*.command' \
	             -o -name '*.desktop' -o -name '*.nemo_action' -o -name '*.spec' \
	             -o -name '*.rb' -o -name '*.scm' -o -name '*.nix' \
	             -o -name '*.iss' -o -name '*.nsi' -o -name '*.fish' -o -name '*.ps1' \
	             -o -name 'PKGBUILD' -o -name '_service' -o -name 'rules' \) \
	             -not -path './build/*' -print); do \
	    case "$$f" in \
	        ./rust/sdk/tests/base/zuptsdk.map) \
	            EXPECTED_ID="Apache-2.0" ;; \
	        ./rust/format/src/checksum.rs) \
	            EXPECTED_ID="AGPL-3.0-or-later AND BSD-2-Clause" ;; \
	        ./rust/format/src/vv*.rs) \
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
	    echo "    (AGPL application; GPL codec; BSD-2 XXH64)"; \
	else \
	    echo ""; \
	    echo "  $$MISSING missing, $$WRONG with wrong SPDX. Aborting."; \
	    exit 1; \
	fi

# Select each time make runs: a timestamp alone cannot identify the
# Cargo output that a pre-existing conventional output came from.
define publish_artifact
set -eu; if [ -d "$@" ]; then echo "Build output is a directory: $@" >&2; exit 1; fi; \
	temp=$$(mktemp "$@.XXXXXXXX"); trap 'rm -f -- "$$temp"' EXIT; \
	install -m $(2) "$(1)" "$$temp"; mv -f -- "$$temp" "$@"
endef

force-selection:

$(TARGET): rust force-selection
	$(Q)$(call publish_artifact,$(RUST_RELEASE_DIR)/zupt,0755)
	@echo "Build complete: ./$(TARGET) [$(TARGET_MACHINE)]"

# ═══════════════════════════════════════════════════════════════════
# INSTALL / UNINSTALL
# ═══════════════════════════════════════════════════════════════════

install: $(TARGET)
	$(Q)mkdir -p "$(DESTDIR)$(BINDIR)"
	$(Q)install -m 0755 "$(TARGET)" "$(DESTDIR)$(BINDIR)/$(TARGET)"
	$(Q)set -e; if [ "$(INSTALL_LICENSES)" = 1 ]; then \
		mkdir -p "$(DESTDIR)$(LICENSEDIR)"; \
		install -m 0644 $(LICENSE_FILES) "$(DESTDIR)$(LICENSEDIR)/"; \
		bash scripts/install-rust-licenses.sh "$(DESTDIR)$(LICENSEDIR)/rust"; \
	fi
	$(Q)set -e; if [ "$(INSTALL_LEGACY_ALIAS)" = 1 ]; then \
		ln -sf "$(TARGET)" "$(DESTDIR)$(BINDIR)/$(LEGACY_PROGRAM)"; \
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

	# Shell completions. Honour distro path conventions where possible;
	# downstream packagers can override DESTDIR + the specific dirs as needed.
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
	$(Q)bash scripts/install-rust-licenses.sh --uninstall "$(DESTDIR)$(LICENSEDIR)/rust"
	$(Q)rm -f "$(DESTDIR)$(BINDIR)/$(TARGET)"
	$(Q)rm -f "$(DESTDIR)$(MAN1DIR)/$(MANPAGE_GZ)"
	$(Q)rm -f "$(DESTDIR)$(BASHCOMPDIR)/$(PROGRAM)"
	$(Q)rm -f "$(DESTDIR)$(ZSHCOMPDIR)/_$(PROGRAM)"
	$(Q)rm -f "$(DESTDIR)$(FISHCOMPDIR)/$(PROGRAM).fish"
	$(Q)set -eu; for license_file in $(LICENSE_FILES); do \
		rm -f "$(DESTDIR)$(LICENSEDIR)/$${license_file##*/}"; \
	done
	$(Q)for item in \
		"$(DESTDIR)$(BINDIR)/$(LEGACY_PROGRAM):$(TARGET)" \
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
#   - No binaries or build output. Source and vendored Rust crates only.
#
# The archive always represents the tree of committed HEAD, never ignored build
# output or uncommitted files.  Archiving the tree object also avoids Git's
# commit-ID PAX header, so an export-ignored-only commit cannot change its bytes.
# Override DIST_TARBALL for a packaging work directory.
DIST_VERSION = $(VERSION)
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

test-threaded-harness: tests/test_threaded.sh tests/test_threaded_harness.sh
	$(Q)bash tests/test_threaded_harness.sh

test-packaging-failures:
	$(Q)$(PYTHON) -B tests/test_package_publication.py
	$(Q)bash tests/test_deb_packaging_failures.sh
	$(Q)bash tests/test_rpm_packaging_failures.sh

test-ci-credentials: tests/test_ci_credentials.py .github/workflows/ci.yml
	$(Q)$(PYTHON) -B tests/test_ci_credentials.py

# ═══════════════════════════════════════════════════════════════════
# RUST TESTS
# ═══════════════════════════════════════════════════════════════════

# Unit, integration and reference-free CLI checks; no network access.
test-rust-units:
	$(Q)CARGO="$(CARGO)" $(PYTHON) -B tests/test_rust_format.py

# Differential checks need the published 5.2.10 executable as an oracle.
reference:
	$(Q)bash tests/fetch_reference.sh "$(REFERENCE)"

test-rust-format:
	$(Q)reference="$(ZUPT_REFERENCE)"; \
		if [ -z "$$reference" ]; then reference="$(abspath $(REFERENCE))"; fi; \
		test -x "$$reference" || { \
			echo "Differential checks need ZUPT_REFERENCE or 'make reference'" >&2; exit 2; }; \
		ZUPT_REFERENCE="$$reference" CARGO="$(CARGO)" $(PYTHON) -B tests/test_rust_format.py

test-rust-varint:
	$(Q)CARGO="$(CARGO)" bash tests/test_rust_varint.sh

# Jasmin routines: portable/assembly equivalence and the FIPS 197 AES vector.
test-rust-jasmin:
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/jasmin/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features std

audit-rust-jasmin:
	$(CARGO) fmt --manifest-path rust/jasmin/Cargo.toml --check
	$(CARGO) clippy --locked --offline --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/jasmin/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features std --all-targets -- -D warnings

# Desktop archive reader for the Android app (rust/android). Its JNI layer
# needs bindgen output for the target's jni.h and is built by the Android project.
test-rust-android:
	$(CARGO) test --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/android/Cargo.toml --target-dir "$(RUST_TARGET_DIR)"

audit-rust-android:
	$(CARGO) fmt --manifest-path rust/android/Cargo.toml --check
	$(CARGO) clippy --locked --offline --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/android/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --all-targets -- -D warnings

# Formal gate: needs Jasmin 2026.09.0 (JASMINC, JASMIN_CT, JASMIN_SAFETY) and
# EasyCrypt with the Jasmin library for the functional-correctness proofs.
test-jasmin: $(TARGET)
	$(Q)CARGO_TARGET_DIR="$(abspath $(RUST_TARGET_DIR))" bash tests/test_jasmin_source.sh ./$(TARGET)

audit-rust-varint:
	$(Q)CARGO="$(CARGO)" bash tests/test_rust_varint.sh --audit

# ═══════════════════════════════════════════════════════════════════
# CLEAN
# ═══════════════════════════════════════════════════════════════════

clean:
	$(Q)rm -f $(PROGRAM) $(MANPAGE_GZ) *.profraw *.profdata
	$(Q)rm -rf sdk/build build coverage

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
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-gui-workflows.XXXXXXXX"); \
		QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_BIN="$(CURDIR)/$(TARGET)" ZUPT_WORKFLOW_DIR="$$work/run" \
		$(CARGO) run --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--example gui_workflows; \
		rm -rf -- "$$work"

# Reuse one encrypted fixture across fresh processes and report distributions.
GUI_BENCH_RUNS ?= 5
bench-gui: gui
	$(Q)$(PYTHON) -B rust/gui/tests/test_bench_gui.py
	$(CARGO) build --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --example vault_playback
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-gui-bench.XXXXXXXX"); \
		printf 'GUI benchmark workspace %s\n' "$$work"; \
		export ZUPT_BIN="$(CURDIR)/$(TARGET)"; \
		sh rust/gui/tests/media-fixture.sh "$$work/demo"; \
		set --; if [ -n "$${ZUPT_GUI_LIMITS:-}" ]; then set -- --limits "$$ZUPT_GUI_LIMITS"; fi; \
		$(PYTHON) -B rust/gui/tests/bench_gui.py \
			--runner "$(RUST_RELEASE_DIR)/examples/vault_playback" --runs "$(GUI_BENCH_RUNS)" \
			--archive "$$work/demo/demo.zupt" --output "$$work/measurements" "$$@"

# Exercise real decoders in a separate process. Keep the captures for review.
check-vault: gui
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-vault.XXXXXXXX"); \
		printf 'Vault playback workspace %s\n' "$$work"; \
		export ZUPT_BIN="$(CURDIR)/$(TARGET)"; \
		sh rust/gui/tests/media-fixture.sh "$$work/demo"; \
		QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_DEMO_ARCHIVE="$$work/demo/demo.zupt" ZUPT_DEMO_OUTPUT="$$work/captures" \
		$(CARGO) run --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--example vault_playback

# Open encrypted PDF, UTF-8 text and audio members in the vault (synthetic fixture).
check-vault-documents: gui
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-documents.XXXXXXXX"); \
		trap 'rm -rf -- "$$work"' EXIT HUP INT TERM; \
		export ZUPT_BIN="$(CURDIR)/$(TARGET)"; \
		$(PYTHON) -B rust/gui/tests/document-fixture.py "$$work/fixture" --cli "$$ZUPT_BIN"; \
		QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_DOCUMENT_FIXTURE="$$work/fixture" ZUPT_DOCUMENT_OUTPUT="$$work/result" \
		$(CARGO) run --locked --offline $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--example vault_documents

# Capture documents, audio and a mixed gallery for the documentation.
VAULT_DOCUMENT_FORMATS := gallery,pdf,docx,xlsx,pptx,txt,wav,doc,xls,ppt,odt,rtf,ods
vault-document-screenshots: gui
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-vault-docs.XXXXXXXX"); \
		printf 'Vault document screenshot workspace %s\n' "$$work"; \
		export ZUPT_BIN="$(CURDIR)/$(TARGET)" PYTHON="$(PYTHON)"; \
		sh rust/gui/tests/media-fixture.sh "$$work/demo" documents; \
		QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_DEMO_ARCHIVE="$$work/demo/demo.zupt" ZUPT_DEMO_OUTPUT="$$work/captures" \
		ZUPT_DEMO_FORMATS="$(VAULT_DOCUMENT_FORMATS)" ZUPT_DEMO_THUMBNAILS=2 \
		$(CARGO) run --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--example vault_playback

# Capture one view of every supported vault format for the documentation.
VAULT_FORMATS := gallery,jpg,png,bmp,gif,webp,mp4,mov,m4v,mkv,webm,avi,ogv,mpeg
vault-screenshots: gui
	$(Q)set -eu; work=$$(mktemp -d "$${TMPDIR:-/tmp}/zupt-vault-shots.XXXXXXXX"); \
		printf 'Vault screenshot workspace %s\n' "$$work"; \
		export ZUPT_BIN="$(CURDIR)/$(TARGET)"; \
		sh rust/gui/tests/media-fixture.sh "$$work/demo" formats; \
		QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
		ZUPT_DEMO_ARCHIVE="$$work/demo/demo.zupt" ZUPT_DEMO_OUTPUT="$$work/captures" \
		ZUPT_DEMO_FORMATS="$(VAULT_FORMATS)" ZUPT_DEMO_THUMBNAILS=7 \
		$(CARGO) run --locked --offline --release $(RUST_TARGET_FLAG) --jobs $(RUST_BUILD_JOBS) \
		--manifest-path rust/gui/Cargo.toml --target-dir "$(RUST_TARGET_DIR)" --features desktop \
		--example vault_playback

test-all: check test-mutation-smoke
	$(Q)bash tests/regression.sh ./$(TARGET)
	$(Q)sh tests/test_threaded.sh ./$(TARGET)
	$(Q)sh tests/test_pq.sh ./$(TARGET)
	$(Q)bash tests/test_dedup_props.sh ./$(TARGET)
	$(Q)bash tests/test_audit.sh

# Bounded mutation smoke of archive readers: every outcome must be a clean
# exit, never a signal, hang or partial output.
test-mutation-smoke: $(TARGET)
	$(Q)$(PYTHON) -B tests/test_mutation_smoke.py ./$(TARGET)

audit-vendor: tests/test_vendor_sources.py
	$(Q)$(PYTHON) -B tests/test_vendor_sources.py

# Release-only gates need a committed Git checkout and packaging metadata.
# Keep them out of downstream %check, which intentionally has no dist rebuild.
release-check: audit-vendor test-all audit-licenses audit-rust-format audit-rust-sdk audit-rust-varint \
		audit-rust-jasmin audit-rust-android test-jasmin test-dist-source-state test-quick-harness \
		test-packaging-failures test-portable-gui
	$(Q)bash tests/test_packaging_syntax.sh
	$(Q)bash scripts/test-installed-zupt.sh ./$(TARGET)
	$(Q)$(MAKE) clean
	$(Q)bash "$(SOURCE_AUDIT)"
	$(Q)bash tests/test_dist_reproducible.sh

# ═══════════════════════════════════════════════════════════════════
# CHECK — distro-friendly offline subset
# ═══════════════════════════════════════════════════════════════════
#
# Targeted at downstream packagers (openSUSE OBS, Debian, Fedora) who
# need a `%check` / `override_dh_auto_test` target that:
#
#   - Runs in a few minutes (not the full byte-sweep arc)
#   - Doesn't call `make clean` mid-stream (rules out test_dist_reproducible.sh)
#   - Needs no network access and no reference executable
#   - Doesn't depend on multi-threading that's flaky under emulation
#     (skips real test_threaded.sh codec work and test_pq.sh's MT subset;
#      the synthetic threaded-harness process controls still run)
#   - Covers the CLI, archive safety, HMAC/integrity regressions, codec
#     checks and cryptographic primitive vectors through the Rust test suites
#
# This is the recommended target for OBS %check sections.

check: check-cli test-rust-units test-rust-varint test-rust-jasmin test-rust-android test-rust-sdk test-threaded-harness \
		test-ci-credentials test-installed-docs test-installed-smoke-harness
	@echo ""
	@echo "  ═════════════════════════════════════════"
	@echo "  All executed distro-safe checks passed (see SKIP lines above)."
	@echo "  ═════════════════════════════════════════"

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
	$(Q)bash tests/test_help_consistency.sh ./$(TARGET)
	$(Q)sh tests/test_suite_reporting.sh
	$(Q)bash tests/test_benchmark_temp_safety.sh ./$(TARGET)
	$(Q)bash tests/test_completions_manpage.sh
	$(Q)bash tests/test_source_only.sh

test-installed-smoke-harness: $(TARGET) scripts/test-installed-zupt.sh tests/test_installed_smoke_harness.sh
	$(Q)bash tests/test_installed_smoke_harness.sh ./$(TARGET)

test-installed-docs: scripts/check-installed-docs.py tests/test_installed_docs.py
	$(Q)$(PYTHON) -B tests/test_installed_docs.py

test-portable-gui: $(TARGET) packaging/build-portable-gui.sh tests/test_portable_gui.py scripts/check-source-only.sh
	$(Q)PYTHONDONTWRITEBYTECODE=1 ZUPT_BIN="$(abspath $(TARGET))" \
		$(PYTHON) tests/test_portable_gui.py

help:
	@echo "ZUPT v$(VERSION) build targets:"
	@echo "  make              Build Rust zupt on Linux and macOS (Rust 1.93+, offline)"
	@echo "  make check        Offline distribution test suite"
	@echo "  make check-cli    Public CLI checks against the built binary"
	@echo "  make test-rust-units  Rust unit, integration and reference-free CLI tests"
	@echo "  make reference    Fetch the pinned ZUPT 5.2.10 executable (network)"
	@echo "  make test-rust-format Differential archive checks against that reference"
	@echo "  make audit-rust-format Rust formatting and Clippy checks"
	@echo "  make audit-vendor Verify all bundled Rust source hashes and inventory coverage"
	@echo "  make rust-sdk     Build the Rust static C-ABI SDK (offline)"
	@echo "  make rust-sdk-shared Build the versioned Rust SDK shared library"
	@echo "  make test-rust-sdk Check the Rust SDK and its exported ABI"
	@echo "  make audit-rust-sdk Rust SDK formatting and Clippy checks"
	@echo "  make V=1          Build with verbose output"
	@echo "  make test-ci-credentials  CI credential gate failure-path regressions (Git/Bash/Python)"
	@echo "  make gui               Build the native Rust Qt GUI"
	@echo "  make install-gui       Install the GUI and dependency notices"
	@echo "  make check-gui         Qt interaction and real CLI workflow tests"
	@echo "  make check-vault       Qt vault playback and captures with synthetic media"
	@echo "  make check-vault-documents  Encrypted PDF, text and audio workflows (requires Qt PDF/Multimedia)"
	@echo "  make vault-screenshots Vault captures of every supported format"
	@echo "  make bench-gui         Native Qt latency, memory and vault regression checks"
	@echo "  make test-portable-gui  Portable GUI .zupt packaging regressions (no Qt)"
	@echo "  make test-packaging-failures  DEB/RPM tool-failure regressions (no native build)"
	@echo "  make test-all     Complete runtime suite; unavailable integrations SKIP"
	@echo "  make release-check Runtime, static, packaging, source and dist gates"
	@echo "  make test-rust-jasmin  Jasmin routines against their portable versions"
	@echo "  make test-jasmin  Formal Jasmin gate (safety, constant time, proofs, linked bytes)"
	@echo "  make test-rust-varint  Rust varint tests in debug and release"
	@echo "  make audit-rust-varint Rust varint formatting and Clippy checks"
	@echo "  make dist         Reproducible, audited source archive"
	@echo "  make source-audit Audit tracked, worktree and HEAD archive content"
	@echo "  make install      Install to $(PREFIX)"
	@echo "  make uninstall    Remove from $(PREFIX)"
	@echo "  make clean        Remove build artifacts"
	@echo ""
	@echo "Compiler target: $(TARGET_MACHINE)"
	@echo "  INSTALL_LEGACY_ALIAS=1 installs opt-in 'vaptvupt' compatibility links"

# ─────────────────────────────────────────────────────────────────────
#  SDK targets — see sdk/Makefile.sdk
# ─────────────────────────────────────────────────────────────────────
include sdk/Makefile.sdk
