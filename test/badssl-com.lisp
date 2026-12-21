;;;; -*- Mode: LISP; Syntax: COMMON-LISP; indent-tabs-mode: nil; coding: utf-8; show-trailing-whitespace: t -*-
;;;
;;; Copyright (C) contributors as per cl+ssl git history
;;;
;;; See LICENSE for details.

(in-package :cl+ssl.test)

(def-suite :cl+ssl.badssl-com :in :cl+ssl
  :description "Tests using badssl.com")

(in-suite :cl+ssl.badssl-com)


(defun test-connect (host &key (verify :required))
  (let* ((ip-v4 (first (usocket:get-hosts-by-name host)))
         (sock (usocket:socket-connect ip-v4 443
                                       :element-type '(unsigned-byte 8))))
    (unwind-protect
         (cl+ssl:make-ssl-client-stream (usocket:socket-stream sock)
                                        :hostname host
                                        :verify verify)
      (usocket:socket-close sock))))


(defconstant +ssl-ctrl-set-groups-list+ 92)

(defun restrict-badssl-groups (ctx)
  "The https://badssl.com/ servers run on an old stack and
when nodern OpenSSL version (sinse 3.5) sends too big ClientHello message,
badssl.com sometimes just terminates the TCP connection. In order
to reduce the ClientHello size, lets list a limited set of key exchange
mechanisms (so called 'groups'). Note, on old OpenSSL this call
is just ignored, because +ssl-ctrl-set-groups-list+ control code
is not supported by the old versions."
  (cffi:with-foreign-string (c-groups "X25519:P-256")
    (cl+ssl::ssl-ctx-ctrl ctx +ssl-ctrl-set-groups-list+ 0 c-groups)))

(defun badssl-make-context (&rest args)
  (let ((ctx (apply #'cl+ssl:make-context
                    (append args
                            ;; unless overriden in the ARGS,
                            ;; the default no verify behaviour as
                            ;; the cl+ssl global context has
                            (list :verify-mode cl+ssl:+ssl-verify-none+)))))
    (restrict-badssl-groups ctx)
    ctx))

(defmacro badssl-test (name &body body)
  `(test ,name
     (if (not (uiop:getenv "TEST_BADSSL"))
         (skip "Skipping badssl.com tests because the server often causes test timeouts. Set environment variable TEST_BADSSL to enable it.")
         (progn
           ,@body))))

(defmacro modal-test (name &body body)
  `(progn
     (badssl-test ,(read-from-string (format nil "~A.file-descriptor-bio" name))
       (let ((cl+ssl::*default-unwrap-stream-p* t))
         (cl+ssl:with-global-context ((badssl-make-context)
                                      :auto-free-p t)
           ,@body)))
     (badssl-test ,(read-from-string (format nil "~A.lisp-bio" name))
       (let ((cl+ssl::*default-unwrap-stream-p* nil))
         (cl+ssl:with-global-context ((badssl-make-context)
                                      :auto-free-p t)
           ,@body)))))

(modal-test wrong.host
  (signals error
    (test-connect "wrong.host.badssl.com"))
  (signals error
    (test-connect "wrong.host.badssl.com" :verify :optional))
  (finishes
    (test-connect "wrong.host.badssl.com" :verify nil)))

(modal-test expired
  (signals error
    (test-connect "expired.badssl.com"))
  (signals error
    (test-connect "expired.badssl.com" :verify :optional))
  (finishes
    (test-connect "expired.badssl.com" :verify nil)))

(modal-test self-signed
  (signals error
    (test-connect "self-signed.badssl.com")))

(modal-test untrusted-root
  (signals error
    (test-connect "untrusted-root.badssl.com")))

(modal-test verify-error-details
  ;; When SSL_Connect fails due to certificatie
  ;; verification enabled by the SSL_VERIFY_PEER,
  ;; the error condition should include the
  ;; return value of SSL_get_verify_result.
  (let* ((ctx (badssl-make-context :verify-callback nil
                                   :verify-mode cl+ssl::+ssl-verify-peer+))
         (condition (handler-case
                        (cl+ssl:with-global-context (ctx :auto-free-p t)
                          (test-connect "expired.badssl.com" :verify nil))
                      (cl+ssl::ssl-error-ssl (c) c))))
    (is (search "SSL_get_verify_result:"
                (format nil "~A" condition)))))
