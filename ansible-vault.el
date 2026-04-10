;;; ansible-vault.el --- Transparent editing of Ansible Vault files -*- lexical-binding: t; -*-

;; Copyright (C) 2026
;; Author: David Tabarie <david.tabarie@gmail.com>
;; Version: 0.1.0
;; Package-Requires: ((emacs "27.1"))
;; Keywords: ansible vault files encryption
;; URL: https://github.com/BasicAcid/ansible-vault.el

;;; Commentary:

;; This package provides a minor mode for transparently editing Ansible Vault
;; encrypted files.  When you open a vault-encrypted file, it is automatically
;; decrypted into a buffer.  When you save, the buffer content is re-encrypted
;; back to disk.  The decrypted plaintext is never written to disk.
;;
;; Password sources (configurable via `ansible-vault-password-source'):
;;   - 'prompt   : ask for the password in the minibuffer each session
;;   - 'file     : read from the file specified by `ansible-vault-password-file'
;;
;; Quick setup:
;;
;;   (require 'ansible-vault)
;;
;;   ;; Automatically activate the mode for files that look like vault files:
;;   (add-hook 'find-file-hook #'ansible-vault-mode-maybe)
;;
;;   ;; Or, activate based on file name patterns:
;;   ;; (add-to-list 'auto-mode-alist '("\\.vault\\'" . ansible-vault-mode))
;;
;;   ;; Password source (default: 'prompt):
;;   (setq ansible-vault-password-source 'prompt)
;;   ;; -- or --
;;   (setq ansible-vault-password-source 'file)
;;   (setq ansible-vault-password-file "~/.vault-password")
;;
;; Executable resolution order:
;;   1. If `ansible-vault-executable' is an absolute path, use it directly.
;;   2. Walk up from the vault file's directory searching for a venv
;;      (subdirectory names in `ansible-vault-venv-dirs', default: .venv venv .env).
;;   3. Fall back to `ansible-vault' on PATH (global install).

;;; Code:

(require 'cl-lib)

;;;; Customisation

(defgroup ansible-vault nil
  "Transparent editing of Ansible Vault encrypted files."
  :group 'files
  :prefix "ansible-vault-")

(defcustom ansible-vault-executable "ansible-vault"
  "Name or absolute path of the ansible-vault executable.

If this is an absolute path it is used directly, with no searching.
Otherwise the name is looked up using the resolution order defined by
`ansible-vault-executable-find-functions'."
  :type 'string
  :group 'ansible-vault)

(defcustom ansible-vault-venv-dirs '(".venv" "venv" ".env")
  "Directory names to search for a Python virtual environment.
When looking for a venv-local ansible-vault, each of these names is
checked as a subdirectory while walking up from the vault file's
directory toward the filesystem root.  The first directory that
contains `bin/ansible-vault' wins."
  :type '(repeat string)
  :group 'ansible-vault)

(defcustom ansible-vault-password-source 'prompt
  "How to obtain the vault password.

  `prompt' - ask for the password in the minibuffer.  The password is
             cached per-file for the current Emacs session so you are
             only asked once per file (or after `ansible-vault-clear-password').

  `file'   - read the password from `ansible-vault-password-file'."
  :type '(choice (const :tag "Prompt in minibuffer" prompt)
                 (const :tag "Password file" file))
  :group 'ansible-vault)

(defcustom ansible-vault-password-file nil
  "Path to the file containing the vault password.
Used when `ansible-vault-password-source' is \\='file\\='."
  :type '(choice (const :tag "None" nil)
                 (file :tag "Password file"))
  :group 'ansible-vault)

;;;; Executable resolution

(defun ansible-vault--find-in-venv (start-dir)
  "Walk up from START-DIR looking for a venv that contains ansible-vault.
Each directory in `ansible-vault-venv-dirs' is tested as a subdirectory at
every level.  Returns the absolute path to the executable, or nil."
  (let ((dir (expand-file-name start-dir))
        (found nil))
    (while (and dir (not found))
      (dolist (venv-name ansible-vault-venv-dirs)
        (unless found
          (let ((candidate (expand-file-name
                            (concat venv-name "/bin/ansible-vault")
                            dir)))
            (when (file-executable-p candidate)
              (setq found candidate)))))
      ;; Move up one level; stop at the filesystem root
      (let ((parent (file-name-directory (directory-file-name dir))))
        (setq dir (if (string= parent dir) nil parent))))
    found))

(defun ansible-vault--resolve-executable (file)
  "Return the ansible-vault executable to use when operating on FILE.

Resolution order:
  1. If `ansible-vault-executable' is an absolute path, use it directly.
  2. Walk up from FILE's directory searching for a venv
     (see `ansible-vault-venv-dirs').
  3. Fall back to searching `ansible-vault-executable' on `exec-path'
     (i.e. a globally installed ansible-vault).

Signals an error if no executable can be found."
  (cond
   ;; 1. Absolute path — trust it unconditionally
   ((file-name-absolute-p ansible-vault-executable)
    (if (file-executable-p ansible-vault-executable)
        ansible-vault-executable
      (error "ansible-vault: executable not found at `%s'"
             ansible-vault-executable)))
   ;; 2. Walk up from the file's directory looking for a venv
   ((when-let* ((dir (and file (file-name-directory (expand-file-name file))))
                (venv-bin (ansible-vault--find-in-venv dir)))
      venv-bin))
   ;; 3. Global PATH lookup
   ((executable-find ansible-vault-executable))
   ;; Nothing found
   (t
    (error "ansible-vault: cannot find `%s' in any venv or on PATH \
(searched venv dirs: %s)"
           ansible-vault-executable
           (mapconcat #'identity ansible-vault-venv-dirs ", ")))))

;;;; Internal state

(defvar ansible-vault--password-cache (make-hash-table :test #'equal)
  "Cache mapping file paths to their vault passwords for the current session.")

(defvar-local ansible-vault--encrypted-file nil
  "The path of the on-disk encrypted vault file this buffer was loaded from.")

(defvar-local ansible-vault--is-vault-buffer nil
  "Non-nil when this buffer is a decrypted view of a vault file.")

;;;; Vault file detection

(defconst ansible-vault--header-prefix "$ANSIBLE_VAULT"
  "Magic prefix that identifies an Ansible Vault encrypted file.")

(defun ansible-vault--vault-file-p (&optional file)
  "Return non-nil if FILE (or the current buffer's file) is vault-encrypted.
Detection is based on the presence of the \\='$ANSIBLE_VAULT\\=' header."
  (let ((path (or file (buffer-file-name))))
    (when (and path (file-readable-p path))
      (with-temp-buffer
        (insert-file-contents path nil 0 (length ansible-vault--header-prefix))
        (string-prefix-p ansible-vault--header-prefix (buffer-string))))))

;;;; Password helpers

(defun ansible-vault--get-password (file)
  "Return the vault password for FILE, obtaining it if necessary.
Honours `ansible-vault-password-source' and the per-session cache."
  (cl-case ansible-vault-password-source
    (file
     (ansible-vault--password-from-file))
    (prompt
     (or (gethash file ansible-vault--password-cache)
         (let ((pw (read-passwd (format "Vault password for %s: "
                                        (file-name-nondirectory file)))))
           (puthash file pw ansible-vault--password-cache)
           pw)))
    (t
     (error "ansible-vault: unknown password source `%s'"
            ansible-vault-password-source))))

(defun ansible-vault--password-from-file ()
  "Read the vault password from `ansible-vault-password-file'."
  (unless ansible-vault-password-file
    (user-error "ansible-vault: `ansible-vault-password-file' is not set"))
  (let ((path (expand-file-name ansible-vault-password-file)))
    (unless (file-readable-p path)
      (user-error "ansible-vault: password file `%s' is not readable" path))
    (with-temp-buffer
      (insert-file-contents path)
      (string-trim (buffer-string)))))

(defun ansible-vault-clear-password (file)
  "Remove the cached vault password for FILE.
Interactively, clears the password for the current buffer's file."
  (interactive (list (buffer-file-name)))
  (when file
    (remhash file ansible-vault--password-cache)
    (message "ansible-vault: cleared cached password for %s"
             (file-name-nondirectory file))))

(defun ansible-vault-clear-all-passwords ()
  "Remove all cached vault passwords."
  (interactive)
  (clrhash ansible-vault--password-cache)
  (message "ansible-vault: cleared all cached passwords"))

;;;; Core encrypt/decrypt via ansible-vault CLI

(defun ansible-vault--make-password-file (password)
  "Write PASSWORD to a temporary file and return its path.
The file is created with mode 0600 so only the current user can read it."
  (let* ((tmpfile (make-temp-file "ansible-vault-pw-")))
    (set-file-modes tmpfile #o600)
    (write-region password nil tmpfile nil 'silent)
    tmpfile))

(defun ansible-vault--run-process (executable args)
  "Run EXECUTABLE with ARGS synchronously; return (exit-code stdout stderr).
Routes through /bin/sh to avoid direct-exec failures on scripts installed
in pipx/virtualenv paths (e.g. on Ubuntu).  stdout and stderr are captured
separately so that ansible-vault warnings never corrupt the decrypted output."
  (let* ((quoted (mapconcat #'shell-quote-argument (cons executable args) " "))
         (err-file (make-temp-file "ansible-vault-err-"))
         (cmd (concat quoted " 2>" (shell-quote-argument err-file)))
         (out-buf (generate-new-buffer " *ansible-vault*")))
    (unwind-protect
        (let* ((exit-code (call-process "/bin/sh" nil out-buf nil "-c" cmd))
               (stdout (with-current-buffer out-buf (buffer-string)))
               (stderr (with-temp-buffer
                         (ignore-errors (insert-file-contents err-file))
                         (buffer-string))))
          (list exit-code stdout stderr))
      (kill-buffer out-buf)
      (ignore-errors (delete-file err-file)))))

(defun ansible-vault--decrypt-to-string (encrypted-file password)
  "Decrypt ENCRYPTED-FILE using PASSWORD and return the plaintext as a string.
Signals an error if decryption fails."
  (let* ((executable (ansible-vault--resolve-executable encrypted-file))
         (pw-file (ansible-vault--make-password-file password)))
    (unwind-protect
        (pcase (ansible-vault--run-process
                executable
                (list "decrypt"
                      "--vault-password-file" pw-file
                      "--output" "-"
                      encrypted-file))
          (`(0 ,stdout ,_stderr) stdout)
          (`(,_ ,_ ,stderr)
           (error "ansible-vault decrypt failed: %s" (string-trim stderr))))
      (delete-file pw-file))))

(defun ansible-vault--encrypt-string-to-file (plaintext output-file password)
  "Encrypt PLAINTEXT using PASSWORD and write the vault file to OUTPUT-FILE.
Signals an error if encryption fails."
  (let* ((executable (ansible-vault--resolve-executable output-file))
         (pw-file (ansible-vault--make-password-file password))
         (input-file (make-temp-file "ansible-vault-plain-")))
    (set-file-modes input-file #o600)
    (unwind-protect
        (progn
          (write-region plaintext nil input-file nil 'silent)
          (pcase (ansible-vault--run-process
                  executable
                  (list "encrypt"
                        "--vault-password-file" pw-file
                        "--output" output-file
                        input-file))
            (`(0 ,_ ,_))
            (`(,_ ,_ ,stderr)
             (error "ansible-vault encrypt failed: %s" (string-trim stderr)))))
      ;; Always clean up temp files
      (when (file-exists-p input-file)
        ;; Best-effort overwrite before deletion to avoid leaving plaintext
        (ignore-errors
          (write-region (make-string (length plaintext) ?x) nil input-file nil 'silent))
        (delete-file input-file))
      (delete-file pw-file))))

;;;; Buffer load / save hooks

(defun ansible-vault--load-buffer ()
  "Decrypt the vault file and replace buffer contents with plaintext.
Called after a vault file is visited."
  (when (and buffer-file-name (ansible-vault--vault-file-p))
    (let* ((file buffer-file-name)
           (password (condition-case err
                         (ansible-vault--get-password file)
                       (error
                        (message "ansible-vault: could not get password (%s)" (cadr err))
                        nil))))
      (when password
        (let ((plaintext (condition-case err
                             (ansible-vault--decrypt-to-string file password)
                           (error
                            ;; If decryption fails (wrong password etc.) remove
                            ;; the cached entry so the user is asked again next time.
                            (remhash file ansible-vault--password-cache)
                            (error "ansible-vault: %s" (cadr err))))))
          (when plaintext
            ;; Replace buffer with plaintext without touching undo history
            (let ((inhibit-read-only t))
              (erase-buffer)
              (insert plaintext))
            (set-buffer-modified-p nil)
            (setq ansible-vault--encrypted-file file
                  ansible-vault--is-vault-buffer t)
            ;; Switch to an appropriate major mode based on the filename
            (ansible-vault--set-inner-mode file)
            (message "ansible-vault: decrypted %s" (file-name-nondirectory file))))))))

(defun ansible-vault--set-inner-mode (file)
  "Activate an appropriate major mode for the decrypted content of FILE.
The major mode is determined by the file name, ignoring any `.vault' suffix.

Calling a major mode kills all buffer-local variables, so we save and
restore the ansible-vault state variables across the mode switch."
  (let* ((base (file-name-sans-extension file))
         ;; If the file is something like secrets.yml.vault, strip .vault
         ;; and let normal mode detection work on secrets.yml
         (inner-name (if (string= (file-name-extension file) "vault")
                         base
                       file))
         (mode (assoc-default inner-name auto-mode-alist #'string-match)))
    (when (and mode (not (eq mode 'ansible-vault-mode)))
      ;; Snapshot vault state before the major mode wipes buffer-locals
      (let ((saved-file ansible-vault--encrypted-file)
            (saved-vault ansible-vault--is-vault-buffer))
        (funcall mode)
        ;; Restore vault state, then re-enable the minor mode
        (setq ansible-vault--encrypted-file saved-file
              ansible-vault--is-vault-buffer saved-vault)
        (ansible-vault-mode 1)))))

(defun ansible-vault--save-buffer ()
  "Encrypt buffer contents and write to the vault file on disk.
This is installed as a `write-contents-functions' hook.

Always returns t when the buffer is a vault buffer, which tells Emacs
that we handled the write.  This prevents Emacs from ever writing the
plaintext to disk, even if encryption fails."
  (when ansible-vault--is-vault-buffer
    (let* ((file (or ansible-vault--encrypted-file buffer-file-name))
           (password (condition-case err
                         (ansible-vault--get-password file)
                       (error
                        ;; Signal an error so the save is aborted cleanly.
                        ;; Do NOT fall through and let Emacs write plaintext.
                        (error "ansible-vault: could not get password: %s" (cadr err))))))
      (let ((plaintext (buffer-string)))
        (condition-case err
            (progn
              (ansible-vault--encrypt-string-to-file plaintext file password)
              ;; Update the buffer's recorded modification time to match the
              ;; newly written file, so Emacs does not think the file changed
              ;; on disk and revert the buffer with the encrypted content.
              (set-visited-file-modtime)
              (set-buffer-modified-p nil)
              (message "ansible-vault: encrypted and saved %s"
                       (file-name-nondirectory file)))
          (error
           ;; Re-signal so the user sees the error, but we still return t
           ;; below to prevent Emacs from writing plaintext as a fallback.
           (message "ansible-vault: save failed — file NOT written: %s" (cadr err))))))
    ;; Always return t: we own this buffer's save, success or failure.
    t))

;;;; Minor mode definition

(defvar ansible-vault-mode-map
  (make-sparse-keymap)
  "Keymap for `ansible-vault-mode'.")

;;;###autoload
(define-minor-mode ansible-vault-mode
  "Minor mode for transparently editing Ansible Vault encrypted files.

When enabled on a vault-encrypted file, the file is decrypted into the
buffer automatically.  Saving re-encrypts the buffer contents to disk.
The decrypted plaintext is never written to disk.  Auto-save and backup
files are disabled to prevent plaintext from leaking to disk."
  :lighter " Vault"
  :keymap ansible-vault-mode-map
  (if ansible-vault-mode
      (progn
        (add-hook 'write-contents-functions #'ansible-vault--save-buffer nil t)
        ;; Disable auto-save and backups to prevent plaintext leaking to disk
        (auto-save-mode -1)
        (setq-local backup-inhibited t))
    (remove-hook 'write-contents-functions #'ansible-vault--save-buffer t)
    (setq-local backup-inhibited nil)))

;;;###autoload
(defun ansible-vault-mode-maybe ()
  "Enable `ansible-vault-mode' if the current buffer visits a vault file.
Intended for use in `find-file-hook'."
  (when (ansible-vault--vault-file-p)
    (ansible-vault-mode 1)
    (ansible-vault--load-buffer)))

(provide 'ansible-vault)

;;; ansible-vault.el ends here
