;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright (c) 2026 Cristian Cezar Moisés
;;;
;;; ZUPT Rust CLI and Qt Quick desktop packages.
;;; Source: signed v5.2.12 at b126974e9cd22b267d26eb4ec4aa98b77a038667.
;;; Pin the forge-generated source archive; portable release bundles use .zupt.
;;;
;;; Install the desktop interface, which pins its matching CLI:
;;;     guix package -f packaging/guix/zupt.scm
;;; To expose `zupt` in the profile, install the CLI too:
;;;     guix package --install-from-expression='(begin (load "packaging/guix/zupt.scm") zupt)'

(use-modules (guix packages)
             (guix download)
             (guix gexp)
             (guix utils)
             (guix build-system gnu)
             ((guix licenses) #:prefix license:)
             (gnu packages rust)
             (gnu packages commencement)
             (gnu packages base)
             (gnu packages bash)
             (gnu packages compression)
             (gnu packages backup)
             (gnu packages file)
             (gnu packages tls)
             (gnu packages python)
             (gnu packages version-control)
             (gnu packages linux)
             (gnu packages admin)
             (gnu packages pkg-config)
             (gnu packages qt))

(define %zupt-version "5.2.12")

(define %zupt-source
  (origin
    (method url-fetch)
    (uri (string-append
          "https://github.com/cristiancmoises/zupt"
          "/archive/refs/tags/v" %zupt-version ".tar.gz"))
    (sha256
     (base32 "0knlwzn6a98pfdsbj2ggc4mqb6z9px7cd9xj44xvdf3kfnxf0mdk"))))

(define %rust-native-inputs
  (list rust (list rust "cargo") gcc-toolchain))

(define set-cargo-environment
  #~(lambda* (#:key inputs native-inputs #:allow-other-keys)
      (let* ((tools (or native-inputs inputs))
             (home (string-append (or (getenv "TMPDIR") "/tmp") "/zupt-cargo-home")))
        (setenv "CARGO" (search-input-file tools "/bin/cargo"))
        (setenv "RUSTC" (search-input-file tools "/bin/rustc"))
        (setenv "CARGO_NET_OFFLINE" "true")
        (mkdir-p home)
        (chmod home #o700)
        (setenv "CARGO_HOME" home))))

(define-public zupt
  (package
    (name "zupt")
    (version %zupt-version)
    (source %zupt-source)
    (build-system gnu-build-system)
    (native-inputs
     (append %rust-native-inputs
             (list python git-minimal openssl file libarchive procps
                   util-linux xz unzip which)))
    (arguments
     (list
      #:make-flags
      #~(list (string-append "PREFIX=" #$output)
              "RUST_TARGET_DIR=build/rust"
              "RUST_BUILD_JOBS=2"
              (string-append "CC=" #$(cc-for-target)))
      #:test-target "check"
      #:phases
      #~(modify-phases %standard-phases
          (delete 'configure)
          (add-after 'patch-source-shebangs 'patch-generated-fixture-interpreters
            (lambda* (#:key inputs native-inputs tests? #:allow-other-keys)
              (when tests?
                (let* ((tools (append (or native-inputs '()) (or inputs '())))
                       (sh (search-input-file tools "/bin/sh"))
                       (bash (search-input-file tools "/bin/bash")))
                  ;; Tests write executable fixtures after unpacking.
                  (substitute* (append (find-files "tests" "\\.(sh|py)$")
                                       (find-files "rust/format/tests" "\\.py$"))
                    (("#!/bin/sh") (string-append "#!" sh))
                    (("#!/usr/bin/env bash") (string-append "#!" bash))
                    (("#!/usr/bin/env sh") (string-append "#!" sh)))))))
          (add-before 'build 'set-cargo-environment #$set-cargo-environment)
          (add-after 'install 'install-documentation
            (lambda _
              (let ((doc (string-append #$output "/share/doc/zupt")))
                (for-each (lambda (file) (install-file file doc))
                          '("README.md" "README.pt-BR.md" "DOCUMENTACAO.pt-BR.md"
                            "SECURITY.md" "CHANGELOG.md" "DISTRIBUTION.md"
                            "AUDIT.md" "INSTALL.md" "THREAT_MODEL.md"))
                (for-each (lambda (file) (install-file file (string-append doc "/docs")))
                          '("docs/USER_GUIDE.md" "docs/GUIA_USUARIO.pt-BR.md")))))
          (add-after 'validate-runpath 'check-installed
            (lambda* (#:key tests? #:allow-other-keys)
              (when tests?
                (invoke "bash" "scripts/test-installed-zupt.sh"
                        (string-append #$output "/bin/zupt"))))))))
    (supported-systems '("x86_64-linux"))
    (home-page "https://github.com/cristiancmoises/zupt")
    (synopsis "Backup compression with hybrid post-quantum encryption")
    (description
     "ZUPT compresses backups with the VaptVupt, LZH and STORE codecs and
protects them with password or hybrid ML-KEM/X25519 recipient encryption.  This
release is implemented entirely in Rust.")
    (license (list license:agpl3+ license:gpl3+ license:bsd-2 license:bsd-3
                   license:cc0 license:unicode license:asl2.0 license:expat))))

(define-public zupt-gui
  (package
    (name "zupt-gui")
    (version %zupt-version)
    (source %zupt-source)
    (build-system gnu-build-system)
    (native-inputs
     (modify-inputs (package-native-inputs zupt)
       (append pkg-config qtbase qtdeclarative)))
    ;; Qt Multimedia plays vault audio and video, Qt Image Formats decodes WebP,
    ;; and Qt PDF (part of QtWebEngine in Guix) renders vault PDF pages.
    (inputs (list zupt qtbase qtdeclarative qtwayland qtmultimedia
                  qtimageformats qtwebengine))
    (arguments
     (list
      #:make-flags
      #~(list (string-append "PREFIX=" #$output)
              "RUST_TARGET_DIR=build/rust"
              "RUST_BUILD_JOBS=2"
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
                (let ((media (search-input-directory
                              (append (or native-inputs '()) (or inputs '()))
                              "include/qt6/QtMultimedia"))
                      (pdf (search-input-directory
                            (append (or native-inputs '()) (or inputs '()))
                            "include/qt6/QtPdf")))
                  (setenv "ZUPT_QT_MULTIMEDIA_INCLUDE" (dirname media))
                  (setenv "ZUPT_QT_PDF_INCLUDE" (dirname pdf))
                  (setenv "ZUPT_QT_PDF_LIBRARY"
                          (string-append (dirname (dirname (dirname pdf))) "/lib"))
                  (setenv "LIBRARY_PATH"
                          (string-append
                           (dirname (dirname (dirname media))) "/lib:"
                           (dirname (dirname (dirname pdf))) "/lib:"
                           (or (getenv "LIBRARY_PATH") ""))))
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
              (apply invoke "make" (append make-flags (list "gui")))))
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
                       (qtwayland (assoc-ref tools "qtwayland"))
                       (qtmultimedia (assoc-ref tools "qtmultimedia"))
                       (qtimageformats (assoc-ref tools "qtimageformats"))
                       (qtwebengine (assoc-ref tools "qtwebengine")))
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
                          (string-append qtdeclarative "/lib/qt6/qml:"
                                         qtmultimedia "/lib/qt6/qml"))
                  (setenv "QT_PLUGIN_PATH"
                          (string-join
                           (list (string-append qtbase "/lib/qt6/plugins")
                                 (string-append qtimageformats "/lib/qt6/plugins")
                                 (string-append qtmultimedia "/lib/qt6/plugins")
                                 (string-append qtwayland "/lib/qt6/plugins")) ":"))
                  (setenv "LD_LIBRARY_PATH"
                          (string-join
                           (list (string-append qtbase "/lib")
                                 (string-append qtdeclarative "/lib")
                                 (string-append qtmultimedia "/lib")
                                 (string-append qtwebengine "/lib")
                                 (string-append qtwayland "/lib")) ":"))
                  (unsetenv "QT_QPA_PLATFORM_PLUGIN_PATH")
                  (apply invoke "make"
                         (append make-flags
                                 (list "check-gui" "test-rust-gui-install"
                                       "check-vault-documents")))))))
          (replace 'install
            (lambda* (#:key inputs outputs make-flags #:allow-other-keys)
              (apply invoke "make" (append make-flags (list "install-gui")))
              (let* ((out (assoc-ref outputs "out"))
                     (binary (string-append out "/bin/zupt-gui"))
                     (cli (search-input-file inputs "/bin/zupt"))
                     (cli-bin (dirname cli))
                     (qtbase (assoc-ref inputs "qtbase"))
                     (qtdeclarative (assoc-ref inputs "qtdeclarative"))
                     (qtwayland (assoc-ref inputs "qtwayland"))
                     (qtmultimedia (assoc-ref inputs "qtmultimedia"))
                     (qtimageformats (assoc-ref inputs "qtimageformats"))
                     (qtwebengine (assoc-ref inputs "qtwebengine")))
                ;; PATH supplies the packaged CLI only as discovery fallback;
                ;; an explicit ZUPT_BIN remains under the user's control.
                (wrap-program binary
                  (list "PATH" ":" 'prefix (list cli-bin))
                  (list "QML_IMPORT_PATH" ":" 'prefix
                        (list (string-append qtdeclarative "/lib/qt6/qml")
                              (string-append qtmultimedia "/lib/qt6/qml")))
                  (list "QT_PLUGIN_PATH" ":" 'prefix
                        (list (string-append qtbase "/lib/qt6/plugins")
                              (string-append qtimageformats "/lib/qt6/plugins")
                              (string-append qtmultimedia "/lib/qt6/plugins")
                              (string-append qtwayland "/lib/qt6/plugins")))
                  (list "LD_LIBRARY_PATH" ":" 'prefix
                        (list (string-append qtbase "/lib")
                              (string-append qtdeclarative "/lib")
                              (string-append qtmultimedia "/lib")
                              (string-append qtwebengine "/lib")
                              (string-append qtwayland "/lib")))))))))
    )
    (supported-systems '("x86_64-linux"))
    (home-page "https://github.com/cristiancmoises/zupt")
    (synopsis "Qt desktop interface for ZUPT")
    (description
     "Rust and Qt Quick desktop interface for the ZUPT archive tool.  Its
read-only vault previews images, video, audio, PDF pages, text and Office
documents from encrypted archives without extracting them.")
    (license (list license:agpl3+ license:asl2.0 license:expat))))

zupt-gui
