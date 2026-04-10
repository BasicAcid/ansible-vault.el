;;; test/ansible-vault-test.el --- ERT tests for ansible-vault.el  -*- lexical-binding: t; -*-

;;; Usage:
;;
;; From Emacs:
;;   M-x ert RET t RET
;;
;; From the command line (repo root):
;;   emacs --batch -L . -l test/ansible-vault-test.el -f ert-run-tests-batch-and-exit
;;
;; The test vault file (test/vault.yml) is encrypted with password "test".

(require 'ert)
(require 'ansible-vault)

(defvar ansible-vault-test-dir
  (file-name-directory (or load-file-name buffer-file-name))
  "Directory containing the test fixtures.")

(defvar ansible-vault-test-vault-file
  (expand-file-name "vault.yml" ansible-vault-test-dir)
  "Encrypted test vault file (password: \"test\").")

(defvar ansible-vault-test-password-file
  (expand-file-name ".vault-password" ansible-vault-test-dir)
  "Password file for the test vault (contains \"test\").")

(defmacro with-test-vault-config (&rest body)
  "Run BODY with test vault configuration.
Uses the test password file and disables venv search so that the
system-wide ansible-vault is used regardless of any local .venv in
parent directories of the test fixtures."
  (declare (indent 0))
  `(let ((ansible-vault-password-source 'file)
         (ansible-vault-password-file ansible-vault-test-password-file)
         (ansible-vault-venv-dirs nil))
     ,@body))

;;; Detection

(ert-deftest ansible-vault-test/detect-vault-file ()
  "Vault header is recognised; non-vault files are rejected."
  (should (ansible-vault--vault-file-p ansible-vault-test-vault-file))
  (let ((tmp (make-temp-file "av-test-")))
    (unwind-protect
        (progn
          (write-region "---\nnot: a vault\n" nil tmp nil 'silent)
          (should-not (ansible-vault--vault-file-p tmp)))
      (delete-file tmp))))

;;; Decrypt

(ert-deftest ansible-vault-test/decrypt ()
  "Test vault decrypts to the expected plaintext."
  (with-test-vault-config
    (let ((plaintext (ansible-vault--decrypt-to-string
                      ansible-vault-test-vault-file
                      (ansible-vault--password-from-file))))
      (should (string-match-p "db_password" plaintext))
      (should (string-match-p "s3cr3t"      plaintext))
      (should (string-match-p "api_key"     plaintext)))))

;;; Encrypt / decrypt round-trip

(ert-deftest ansible-vault-test/roundtrip ()
  "Encrypting then decrypting recovers the original content."
  (with-test-vault-config
    (let* ((original "---\nfoo: bar\nbaz: 42\n")
           (tmp      (make-temp-file "av-test-" nil ".yml"))
           (password (ansible-vault--password-from-file)))
      (unwind-protect
          (progn
            (ansible-vault--encrypt-string-to-file original tmp password)
            (should (ansible-vault--vault-file-p tmp))
            (should (equal original
                           (ansible-vault--decrypt-to-string tmp password))))
        (ignore-errors (delete-file tmp))))))

;;; Mode activation

(ert-deftest ansible-vault-test/mode-decrypts-buffer ()
  "Opening a vault buffer via ansible-vault-mode-maybe decrypts its content."
  (with-test-vault-config
    (let ((buf (find-file-noselect ansible-vault-test-vault-file)))
      (unwind-protect
          (with-current-buffer buf
            (ansible-vault-mode-maybe)
            (should ansible-vault--is-vault-buffer)
            (should (string-match-p "db_password" (buffer-string)))
            (should (string-match-p "s3cr3t"      (buffer-string))))
        (with-current-buffer buf
          (set-buffer-modified-p nil))
        (kill-buffer buf)))))

(ert-deftest ansible-vault-test/wrong-password ()
  "Decrypting with a wrong password signals an error."
  (with-test-vault-config
    (should-error
     (ansible-vault--decrypt-to-string ansible-vault-test-vault-file "wrong"))))

;;; ansible-vault-test.el ends here
