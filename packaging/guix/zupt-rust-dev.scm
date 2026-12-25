;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright (c) 2026 Cristian Cezar Moisés
;;;
;;; Rust packages loaded by packaging/guix/zupt.scm. They deliberately share
;;; that file's long-standing C package checks and source-only test setup.

(use-modules (guix packages)
             (guix download)
             (guix gexp)
             (guix utils)
             (guix build-system gnu)
             ((guix licenses) #:prefix license:)
             (gnu packages rust)
             (gnu packages commencement) ; gcc-toolchain for C/C++ tests and Qt
             (gnu packages pkg-config)
             (gnu packages qt))

(define %zupt-rust-version "5.2.10")
(define %zupt-rust-revision "f63172cb1bc63607e8770dee4ef483e1747d97dd")
(define %zupt-rust-origin
  (origin
    (method url-fetch)
    (uri (string-append
          "https://codeload.github.com/cristiancmoises/zupt/tar.gz/"
          %zupt-rust-revision))
    (file-name (string-append "zupt-" %zupt-rust-revision ".tar.gz"))
    (sha256
     (base32 "1r7n47n24bz1x4g5cxp74v0rb6v0xpfy5y5z0q674pvv86k9mb2k"))))

(define %rust-toolchain-inputs
  (list (list "rust" rust)
        (list "cargo" rust "cargo")
        (list "gcc-toolchain" gcc-toolchain)))

(define-public zupt-rust
  (package
    (inherit zupt)
    (name "zupt-rust")
    (version %zupt-rust-version)
    (source %zupt-rust-origin)
    (native-inputs (append %rust-toolchain-inputs
                           (package-native-inputs zupt)))
    (arguments
     (substitute-keyword-arguments (package-arguments zupt)
       ((#:make-flags flags)
        #~(append #$flags
                  (list "IMPLEMENTATION=rust"
                        "RUST_TARGET_DIR=build/rust"
                        "RUST_BUILD_JOBS=1")))
       ((#:phases phases)
        #~(modify-phases #$phases
            (add-after 'patch-test-fixture-interpreters 'patch-rust-audit-interpreters
              (lambda* (#:key tests? inputs native-inputs #:allow-other-keys)
                (when tests?
                  (let ((bash (search-input-file
                               (append (or native-inputs '()) (or inputs '()))
                               "/bin/bash")))
                    ;; The test generates file(1) classifiers after unpacking.
                    (substitute* "tests/test_source_only.sh"
                      (("#!/usr/bin/env bash") (string-append "#!" bash)))))))
            (add-before 'build 'set-rust-toolchain-environment
              (lambda* (#:key inputs native-inputs #:allow-other-keys)
                (let* ((tools (or native-inputs inputs))
                       (temporary (or (getenv "TMPDIR") "/tmp"))
                       (cargo-home (string-append temporary "/zupt-cargo-home")))
                  (setenv "CARGO" (search-input-file tools "/bin/cargo"))
                  (setenv "RUSTC" (search-input-file tools "/bin/rustc"))
                  (setenv "CARGO_NET_OFFLINE" "true")
                  (mkdir-p cargo-home)
                  (chmod cargo-home #o700)
                  (setenv "CARGO_HOME" cargo-home))))
            (replace 'check
              (lambda* (#:key tests? #:allow-other-keys)
                (when tests?
                  ;; Run the original complete C/Rust/Python source gate. Its
                  ;; inherited fixture-interpreter patch remains enabled.
                  (invoke "make" "IMPLEMENTATION=rust"
                          "RUST_TARGET_DIR=build/rust" "RUST_BUILD_JOBS=1"
                          "WITH_SDK=0" "WITH_PQBOX=0"
                          (string-append "CC=" #$(cc-for-target))
                          "check"))))))))
    (home-page "https://github.com/cristiancmoises/zupt")
    (synopsis "Rust implementation of the ZUPT archive utility")
    (description
     "Builds the Rust CLI from a fixed, source-only public revision using its
locked, in-tree Cargo dependencies offline. The existing signed C v5.2.10
package and full reference checks remain available separately.")
    ;; The Rust build also bundles MIT/Apache-2.0 crates, the Apache-2.0
    ;; VaptVupt Codec encoder and unicode-ident's Unicode-3.0 data.
    (license (list license:agpl3+ license:gpl3+ license:asl2.0 license:bsd-2
                   license:bsd-3 license:cc0 license:expat license:unicode))))

(define-public zupt-rust-gui
  (package
    (name "zupt-rust-gui")
    (version %zupt-rust-version)
    (source %zupt-rust-origin)
    (build-system gnu-build-system)
    (native-inputs
     (append (package-native-inputs zupt-rust)
             (list (list "pkg-config" pkg-config)
                   (list "qtbase" qtbase)
                   (list "qtdeclarative" qtdeclarative))))
    (inputs (list zupt-rust qtbase qtdeclarative qtwayland))
    (arguments
     (list
      #:make-flags
      #~(list (string-append "PREFIX=" #$output)
              "IMPLEMENTATION=rust"
              "WITH_SDK=0"
              "WITH_PQBOX=0"
              "RUST_TARGET_DIR=build/rust"
              "RUST_BUILD_JOBS=1"
              (string-append "CC=" #$(cc-for-target)))
      #:phases
      #~(modify-phases %standard-phases
          (delete 'configure)
          (add-after 'patch-source-shebangs 'patch-gui-test-interpreter
            (lambda* (#:key tests? inputs native-inputs #:allow-other-keys)
              (when tests?
                (let ((sh (search-input-file
                           (append (or native-inputs '()) (or inputs '()))
                           "/bin/sh")))
                  ;; Both tests create executable shell fixtures after unpacking.
                  (substitute* '("tests/test_rust_gui_install.sh" "rust/gui/src/discovery.rs")
                    (("#!/bin/sh") (string-append "#!" sh)))))))
          (add-before 'build 'set-native-rust-qt-environment
            (lambda* (#:key inputs native-inputs #:allow-other-keys)
              (let* ((tools (or native-inputs inputs))
                     (qtdeclarative (assoc-ref tools "qtdeclarative"))
                     (qt-include (string-append qtdeclarative "/include/qt6"))
                     (qt-library (string-append qtdeclarative "/lib"))
                     (temporary (or (getenv "TMPDIR") "/tmp"))
                     (cargo-home (string-append temporary "/zupt-gui-cargo-home")))
                (setenv "CARGO" (search-input-file tools "/bin/cargo"))
                (setenv "RUSTC" (search-input-file tools "/bin/rustc"))
                (setenv "QMAKE" (search-input-file tools "/bin/qmake"))
                (setenv "CARGO_NET_OFFLINE" "true")
                ;; qmake6 reports QtBase's prefix. QtQml headers and libraries
                ;; live in QtDeclarative's separate Guix input prefix.
                (for-each
                 (lambda (entry)
                   (let ((existing (getenv (car entry))))
                     (setenv (car entry)
                             (if (and existing (not (string=? existing "")))
                                 (string-append (cdr entry) ":" existing)
                                 (cdr entry)))))
                 (list (cons "CPLUS_INCLUDE_PATH" qt-include)
                       (cons "LIBRARY_PATH" qt-library)))
                (mkdir-p cargo-home)
                (chmod cargo-home #o700)
                (setenv "CARGO_HOME" cargo-home))))
          (replace 'build
            (lambda* (#:key make-flags #:allow-other-keys)
              (apply invoke "make" (append make-flags (list "gui")))) )
          (replace 'check
            (lambda* (#:key inputs native-inputs make-flags tests?
                      #:allow-other-keys)
              (when tests?
                ;; Tool dependencies are native inputs, while QtWayland is a
                ;; runtime input. Keep both sets available to this check.
                (let* ((tools (append (or native-inputs '())
                                      (or inputs '())))
                       (temporary (or (getenv "TMPDIR") "/tmp"))
                       (home (string-append temporary "/zupt-gui-check-home"))
                       (private-tmp (string-append temporary "/zupt-gui-check-tmp"))
                       (qtbase (assoc-ref tools "qtbase"))
                       (qtdeclarative (assoc-ref tools "qtdeclarative"))
                       (qtwayland (assoc-ref tools "qtwayland")))
                  (for-each
                   (lambda (entry)
                     (let ((existing (getenv (car entry))))
                       (setenv (car entry)
                               (if (and existing (not (string=? existing "")))
                                   (string-append (cdr entry) ":" existing)
                                   (cdr entry)))))
                   (list (cons "CPLUS_INCLUDE_PATH"
                               (string-append qtdeclarative "/include/qt6"))
                         (cons "LIBRARY_PATH"
                               (string-append qtdeclarative "/lib"))))
                  (mkdir-p home)
                  (mkdir-p private-tmp)
                  (chmod home #o700)
                  (chmod private-tmp #o700)
                  (setenv "HOME" home)
                  (setenv "XDG_CACHE_HOME" (string-append home "/cache"))
                  (mkdir-p (getenv "XDG_CACHE_HOME"))
                  (setenv "TMPDIR" private-tmp)
                  (setenv "CARGO" (search-input-file tools "/bin/cargo"))
                  (setenv "RUSTC" (search-input-file tools "/bin/rustc"))
                  (setenv "QMAKE" (search-input-file tools "/bin/qmake"))
                  (setenv "CARGO_NET_OFFLINE" "true")
                  (setenv "QT_QPA_PLATFORM" "offscreen")
                  (setenv "QT_QUICK_BACKEND" "software")
                  (setenv "QT_QPA_PLATFORMTHEME" "")
                  (setenv "QMLTESTRUNNER"
                          (search-input-file tools "/bin/qmltestrunner"))
                  (setenv "QML_IMPORT_PATH"
                          (string-append qtdeclarative "/lib/qt6/qml"))
                  (setenv "QT_PLUGIN_PATH"
                          (string-append qtbase "/lib/qt6/plugins:"
                                         qtwayland "/lib/qt6/plugins"))
                  (setenv "LD_LIBRARY_PATH"
                          (string-join
                           (list (string-append qtbase "/lib")
                                 (string-append qtdeclarative "/lib")
                                 (string-append qtwayland "/lib")) ":"))
                  (unsetenv "QT_QPA_PLATFORM_PLUGIN_PATH")
                  (apply invoke "make"
                         (append make-flags
                                 (list "check-gui" "test-rust-gui-install")))))))
          (replace 'install
            (lambda* (#:key inputs outputs make-flags #:allow-other-keys)
              (apply invoke "make" (append make-flags (list "install-gui")))
              (let* ((out (assoc-ref outputs "out"))
                     (binary (string-append out "/bin/zupt-gui"))
                     (cli (search-input-file inputs "/bin/zupt"))
                     (cli-bin (dirname cli))
                     (qtbase (assoc-ref inputs "qtbase"))
                     (qtdeclarative (assoc-ref inputs "qtdeclarative"))
                     (qtwayland (assoc-ref inputs "qtwayland")))
                ;; PATH supplies the packaged CLI only as discovery fallback;
                ;; an explicit ZUPT_BIN remains under the user's control.
                (wrap-program binary
                  (list "PATH" ":" 'prefix (list cli-bin))
                  (list "QML_IMPORT_PATH" ":" 'prefix
                        (list (string-append qtdeclarative "/lib/qt6/qml")))
                  (list "QT_PLUGIN_PATH" ":" 'prefix
                        (list (string-append qtbase "/lib/qt6/plugins")
                              (string-append qtwayland "/lib/qt6/plugins")))
                  (list "LD_LIBRARY_PATH" ":" 'prefix
                        (list (string-append qtbase "/lib")
                              (string-append qtdeclarative "/lib")
                              (string-append qtwayland "/lib")))))))))
    )
    (home-page "https://github.com/cristiancmoises/zupt")
    (synopsis "Qt Quick desktop frontend for the Rust ZUPT utility")
    (description
     "Builds the Rust Qt Quick application from the same fixed source as
zupt-rust. It uses gui/install.sh for the complete native GUI payload, then
wraps Qt's runtime paths and the matching CLI discovery fallback.")
    (license license:agpl3+)))

;; `zupt.scm` loads this file after defining the historical signed C package.
zupt-rust-gui
