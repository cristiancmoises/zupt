;; SPDX-License-Identifier: AGPL-3.0-or-later
(use-modules (guix channels) (guix derivations) (guix store) (ice-9 match))
(define revision "ecbebf72c5f59f96aed8d18cfdd0097d7230a1e2")
(define upstream
  (channel (name 'guix) (url "https://codeberg.org/guix/guix.git")
           (commit revision)
           (introduction
            (make-channel-introduction
             "9edb3f66fd807b096b48283debdcddccfea34bad"
             (openpgp-fingerprint
              "BBB0 2DDF 2CEA F6A8 0D1D E643 A2A0 6DF2 A33A 54FA")))))
(with-store store
  ;; Resolving the channel may realize bootstrap dependencies. Permit signed
  ;; substitutes, and prohibit local or offloaded compilation before planning.
  (set-build-options store #:max-build-jobs 0 #:offload? #f
                     #:substitute-urls '("https://bordeaux.guix.gnu.org"
                                          "https://ci.guix.gnu.org"))
  (let ((instances (latest-channel-instances store (list upstream) #:authenticate? #t)))
    (match instances
      ((instance)
       (unless (and (eq? 'guix (channel-name (channel-instance-channel instance)))
                    (string=? revision (channel-instance-commit instance)))
         (error "unexpected authenticated Guix channel"))
       (display (derivation-file-name
                 (run-with-store store (channel-instances->derivation instances))))
       (newline))
      (_ (error "expected exactly one official Guix channel")))))
