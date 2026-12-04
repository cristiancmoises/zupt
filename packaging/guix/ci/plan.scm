;; SPDX-License-Identifier: AGPL-3.0-or-later
;; Print numeric bounds on stdout. Collect the named, signed substitutes before
;; enabling local jobs, then repeat planning with substitutes disabled.
(use-modules (guix derivations) (guix store) (ice-9 match)
             (srfi srfi-1) (srfi srfi-11))
(match (cdr (command-line))
  ((scope mode target dependency-list)
   (unless (member mode '("prepare" "check")) (error "invalid planning mode" mode))
   (unless (member scope '("probe" "channel" "product")) (error "invalid target scope" scope))
   (let* ((target-drv (read-derivation-from-file target))
          (source "zupt-f63172cb1bc63607e8770dee4ef483e1747d97dd")
          (allowed (list "module-import.drv" "module-import-compiled.drv"
                         "zupt-rust-5.2.10.drv" "zupt-rust-gui-5.2.10.drv"
                         (string-append source ".tar.gz.drv")
                         (string-append source ".tar.zst.drv"))))
     (with-store store
       (set-build-options store #:offload? #f #:max-build-jobs 0
                          #:use-substitutes? (string=? mode "prepare")
                          #:substitute-urls '("https://bordeaux.guix.gnu.org"
                                              "https://ci.guix.gnu.org"))
       (let-values (((build download)
                     (if (string=? mode "check")
                         (derivation-build-plan store (list (derivation-input target-drv))
                                                #:substitutable-info (const #f))
                         (derivation-build-plan store (list (derivation-input target-drv))))))
         (let ((rejected '()))
           (for-each
            (lambda (drv)
              (let ((name (basename (derivation-file-name drv))))
                ;; Strip only the store hash. Never allow a dependency build
                ;; because its name merely contains an approved substring.
                (let ((item (string-drop name 33)))
                  (unless (cond
                           ((string=? scope "probe")
                            (member item '("zupt-guix-sandbox-proof.drv" "module-import.drv"
                                           "module-import-compiled.drv")))
                           ((string=? scope "product") (member item allowed))
                           (else
                              ;; guix/self.scm assembles the authenticated
                              ;; Guile module sets and executable. Unrelated
                              ;; tools and libraries must arrive as substitutes.
                              ;; emacs-subdirs writes the profile load-path file;
                              ;; inferior-script.scm writes the evaluation script.
                              ;; fonts-dir uses substituted tools to index profile fonts.
                              ;; Bind the two generated configs to this channel/bootstrap.
                              (or (member name
                                          '("cbpfcqnk52j5wxabkdxd7c1q0cv74jn6-config.scm.drv"
                                            "0bjb917mgcggqymmz2f968g679piix27-config.scm.drv"))
                                  (member item '("profile.drv" "module-import.drv"
                                                 "module-import-compiled.drv" "guile-wrapper.drv"
                                                 "info-dir.drv" "emacs-subdirs.drv" "fonts-dir.drv"
                                                 "guix-package-cache.drv" "inferior-script.scm.drv"
                                                 "ca-certificate-bundle.drv"))
                                  (member item '("guix-command.drv" "guix-ecbebf72c.drv"
                                                 "guix-ecbebf72c-modules.drv" "guix-core-source.drv"
                                                 "guix-config-source.drv" "guix-module-union.drv"
                                                 "guix-manual.drv" "guix-misc.drv" "guix-daemon.drv"
                                                 "guix-translated-texinfo.drv" "guix-locale-guix.drv"
                                                 "guix-locale-guix-packages.drv" "guix-daemon.cil.drv"
                                                 "guix-daemon.service.drv" "guix-gc.service.drv"
                                                 "guix-gc.timer.drv" "guix-publish.service.drv"))
                                  (any (lambda (node)
                                         (member item (list (string-append node ".drv")
                                                            (string-append node "-modules.drv"))))
                                       '("guix-core" "guix-extra" "guix-packages-base"
                                         "guix-packages" "guix-system" "guix-home"
                                         "guix-cli-core" "guix-cli" "guix-system-tests"
                                         "guix-config")))))
                    (set! rejected (cons name rejected))))))
            build)
           (unless (null? rejected)
             (error "missing binary dependency would require a source build"
                    (reverse rejected))))
         (when (string=? mode "prepare")
           (call-with-output-file dependency-list
             (lambda (port)
               (for-each (lambda (item)
                           (unless (and (> (substitutable-nar-size item) 0)
                                        (> (substitutable-download-size item) 0))
                             (error "unknown dependency size" (substitutable-path item)))
                           (display (substitutable-path item) port) (newline port))
                         download))))
         (format #t "~a ~a ~a~%"
                 (length download)
                 (apply + (map substitutable-nar-size download))
                 (apply + (map substitutable-download-size download)))))))
  (_ (error "expected scope, prepare/check, derivation, and an output list")))
