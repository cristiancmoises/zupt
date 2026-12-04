;; SPDX-License-Identifier: AGPL-3.0-or-later
(use-modules (guix gexp) (guix derivations) (guix store) (ice-9 match) (srfi srfi-1))
(match (cdr (command-line))
  ((host-path gid users ...)
   (let ((group (string->number gid)) (uids (map string->number users)))
     (unless (and (pair? uids) (every (lambda (x) (and (integer? x) (positive? x)))
                                      (cons group uids)))
       (error "missing or invalid Guix build-user identity"))
     (with-store store
       (set-build-options store #:max-build-jobs 0 #:offload? #f)
       (let ((probe
              (computed-file
               "zupt-guix-sandbox-proof"
               #~(begin
                   (unless (and (memv (getuid) '#$uids)
                                (or (= (getgid) #$group)
                                    (memv #$group (vector->list (getgroups)))))
                     (error "probe did not run as a Guix build user"))
                   (catch 'system-error
                     (lambda () (lstat #$host-path)
                       (error "host witness is visible inside the build"))
                     (lambda args
                       (unless (= (system-error-errno args) ENOENT)
                         (apply throw 'system-error args))))
                   (call-with-output-file #$output
                     (lambda (port)
                       (format port "sandbox-ok uid=~a group=~a witness=ENOENT~%"
                               (getuid) #$group)))))))
         (display (derivation-file-name (run-with-store store (lower-object probe))))
         (newline)))))
  (_ (error "expected host witness, build group, and build users")))
