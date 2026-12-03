;; SPDX-License-Identifier: AGPL-3.0-or-later
(use-modules (guix channels) (guix derivations) (guix store)
             ((guix git) #:select (url-cache-directory))
             ((guix build utils) #:select (invoke mkdir-p))
             (ice-9 format) (ice-9 match))
(define revision "ecbebf72c5f59f96aed8d18cfdd0097d7230a1e2")
(define upstream
  (channel (name 'guix) (url "https://codeberg.org/guix/guix.git")
           (commit revision)
           (introduction
            (make-channel-introduction
             "9edb3f66fd807b096b48283debdcddccfea34bad"
             (openpgp-fingerprint
              "BBB0 2DDF 2CEA F6A8 0D1D E643 A2A0 6DF2 A33A 54FA")))))
;; Guix 1.4 clones every advertised branch on a cold cache. Fetch only the
;; two complete histories needed for this revision and its signing keys.
;; The resulting checkout still goes through Guix's channel authentication.
(define (seed-channel-cache channel mirror keyring)
  (let* ((url (channel-url channel))
         (checkout (url-cache-directory url))
         (introduction (channel-introduction-first-signed-commit
                        (channel-introduction channel))))
    (unless (string=? (dirname (dirname checkout))
                      (string-append (getenv "XDG_CACHE_HOME") "/guix"))
      (error "expected a checkout in the isolated Guix cache"))
    (mkdir-p (dirname checkout))
    (mkdir checkout #o700)
    (format (current-error-port) "Fetching pinned channel and keyring from ~a~%" mirror)
    (invoke "git" "-C" checkout "init" "--quiet")
    (invoke "git" "-C" checkout "remote" "add" "origin" url)
    (invoke "git" "-C" checkout "-c" "pack.threads=2" "fetch"
            "--no-tags" "--no-recurse-submodules" "--no-auto-maintenance" "--progress"
            mirror
            "refs/heads/master:refs/remotes/origin/master"
            "refs/heads/keyring:refs/remotes/origin/keyring")
    (invoke "git" "-C" checkout "merge-base" "--is-ancestor"
            introduction (channel-commit channel))
    ;; Fetch advertised branches, then bind both local references to the
    ;; selected ancestors before Guix sees them. The mirror's tips may advance.
    (for-each
     (lambda (commit ref)
       (invoke "git" "-C" checkout "merge-base" "--is-ancestor" commit ref)
       (invoke "git" "-C" checkout "update-ref" ref commit))
     (list (channel-commit channel) keyring)
     '("refs/remotes/origin/master" "refs/remotes/origin/keyring"))
    (format (current-error-port) "Channel history fetched; starting Guix authentication.~%")))

(seed-channel-cache upstream
                    "https://https.git.savannah.gnu.org/git/guix.git"
                    "a3a7f6008bf681f2a5ea0f4d4ab1d4914171e19b")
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
