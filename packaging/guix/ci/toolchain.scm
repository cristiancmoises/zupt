;; SPDX-License-Identifier: AGPL-3.0-or-later
;; Resolve the pinned toolchain outputs without realizing additional packages.
(use-modules (guix packages) (guix derivations) (guix store)
             (gnu packages rust) (gnu packages qt) (ice-9 match))
(with-store store
  (for-each
   (match-lambda
     ((package output)
      (display (derivation->output-path (package-derivation store package) output))
      (newline)))
   (list (list rust "out") (list rust "cargo") (list qtbase "out"))))
