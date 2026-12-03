# SPDX-License-Identifier: AGPL-3.0-or-later
# From this directory: nix build .#zupt or nix build .#zupt-gui.
# Both development packages use the reviewed migration source below. The
# signed 5.2.10 release predates the Rust implementation.
{
  description = "ZUPT Rust CLI and Qt desktop development packages";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/02c2b5b48355961ddce5bb2b7d5dd1a56449ed65";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      version = "5.2.10";
      revision = "c3bc7d66ce017c7959db69600e895eb0b15b569b";
      src = pkgs.fetchurl {
        name = "zupt-${revision}.tar.gz";
        url = "https://codeload.github.com/cristiancmoises/zupt/tar.gz/${revision}";
        hash = "sha256-3+7i+lwwZtbLnFvKzR/TjUCy4kpLbhCcrvDGIiM2Bi0=";
      };
      tools = with pkgs; [ rustc cargo gnumake python3 ];
      meta = {
        homepage = "https://github.com/cristiancmoises/zupt";
        platforms = [ system ];
        license = with pkgs.lib.licenses; [ agpl3Plus gpl3Plus bsd1 bsd2 bsd3 cc0 mit asl20 unicode-30 unlicense ];
      };
      zupt = pkgs.stdenv.mkDerivation {
        pname = "zupt";
        inherit version src;
        # Backport fixes for the full check suite to this source pin.
        patches = [
          ./benchmark-temp-parent.patch
          ./source-audit-classifier.patch
          ./sdk-symbol-recipe-shell.patch
          ./cross-mount-test-temp.patch
        ];
        nativeBuildInputs = tools ++ (with pkgs; [ git file gnutar rustfmt clippy ]);
        dontConfigure = true;
        doCheck = true;
        postPatch = ''
          patchShebangs scripts tests sdk/tests
          # These executable test doubles are generated after patchShebangs.
          for fixture in tests/test_{source_only,static_analysis_harness,completions_manpage,crypto_test_wrappers,ct_timing_harness,kdf_transparency_harness,fuzz_build_wrapper,disk_ioctl_abi_wrapper,atomic_archive_output_probe,legacy_disk_5_2_1_compiler,deb_packaging_failures,rpm_packaging_failures,codec_exact_size_wrapper,threaded_harness,vv_decode_slack_harness,installed_smoke_harness,frama_ans_reader_wrapper,frama_ans_log_bounds_wrapper}.sh; do
            substituteInPlace "$fixture" \
              --replace-quiet '#!/usr/bin/env bash' '#!${pkgs.bash}/bin/bash' \
              --replace-quiet '#!/bin/sh' '#!${pkgs.runtimeShell}'
          done
        '';
        preBuild = ''
          export HOME="$TMPDIR/home" CARGO_HOME="$TMPDIR/cargo"
          mkdir -p "$HOME" "$CARGO_HOME"
        '';
        makeFlags = [ "IMPLEMENTATION=rust" "WITH_SDK=0" "WITH_PQBOX=0" "INSTALL_LEGACY_ALIAS=0" ];
        checkTarget = "check";
        installFlags = [ "PREFIX=$(out)" ];
        postInstall = ''
          mkdir -p "$out/share/doc/zupt"
          cp README.md README.pt-BR.md DOCUMENTACAO.pt-BR.md SECURITY.md CHANGELOG.md "$out/share/doc/zupt/"
          "$out/bin/zupt" --version | grep -F 'Implementation: Rust'
          test -f "$out/share/licenses/zupt/LICENSE-BSD-3-Clause"
          test -f "$out/share/licenses/zupt/LICENSE-CC0-1.0"
          test -d "$out/share/licenses/zupt/rust"
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          bash scripts/test-installed-zupt.sh "$out/bin/zupt"
          runHook postInstallCheck
        '';
        meta = meta // { mainProgram = "zupt"; description = "ZUPT post-quantum archive and disk image utility"; };
      };
      qt = pkgs.qt6.env "zupt-gui-qt" [ pkgs.qt6.qtdeclarative pkgs.qt6.qtwayland ];
      gui = pkgs.stdenv.mkDerivation {
        pname = "zupt-gui";
        inherit version src;
        nativeBuildInputs = tools ++ [ qt pkgs.qt6.wrapQtAppsHook ];
        buildInputs = [ pkgs.qt6.qtbase pkgs.qt6.qtdeclarative pkgs.qt6.qtwayland ];
        dontConfigure = true;
        doCheck = true;
        QMAKE = "${qt}/bin/qmake6";
        postPatch = ''
          patchShebangs gui/install.sh scripts/install-rust-licenses.sh
        '';
        buildPhase = ''
          runHook preBuild
          export HOME="$TMPDIR/home" CARGO_HOME="$TMPDIR/cargo"
          mkdir -p "$HOME" "$CARGO_HOME"
          cargo build --release --locked --offline --features desktop --manifest-path rust/gui/Cargo.toml --target-dir build/rust
          runHook postBuild
        '';
        checkPhase = ''
          runHook preCheck
          export QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= ZUPT_BIN="${zupt}/bin/zupt"
          export QT_PLUGIN_PATH="$("$QMAKE" -query QT_INSTALL_PLUGINS)" QML_IMPORT_PATH="$("$QMAKE" -query QT_INSTALL_QML)"
          cargo test --release --locked --offline --features desktop --manifest-path rust/gui/Cargo.toml --target-dir build/rust --all-targets
          cargo test --release --locked --offline --features desktop --manifest-path rust/gui/Cargo.toml --target-dir build/rust --test cli_workflows -- --ignored --test-threads=1
          "$("$QMAKE" -query QT_INSTALL_BINS)/qmltestrunner" -input rust/gui/tests/qml
          build/rust/release/zupt-gui --selftest
          runHook postCheck
        '';
        installPhase = ''
          runHook preInstall
          bash gui/install.sh --prefix "$out"
          runHook postInstall
        '';
        preFixup = ''
          qtWrapperArgs+=(--prefix PATH : "${zupt}/bin")
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          env -u ZUPT_BIN -u VAPTVUPT_BIN -u QT_PLUGIN_PATH -u QML_IMPORT_PATH \
            QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_QPA_PLATFORMTHEME= \
            "$out/bin/zupt-gui" --selftest
          runHook postInstallCheck
        '';
        meta = meta // { mainProgram = "zupt-gui"; description = "ZUPT Qt desktop application"; };
      };
    in {
      packages.${system} = { inherit zupt; zupt-gui = gui; default = zupt; };
      checks.${system} = { inherit zupt; zupt-gui = gui; };
      apps.${system}.default = { type = "app"; program = "${zupt}/bin/zupt"; };
      devShells.${system}.default = pkgs.mkShell {
        packages = tools ++ (with pkgs; [ qt gcc rustfmt clippy valgrind gdb ]);
        QMAKE = "${qt}/bin/qmake6";
      };
    };
}
