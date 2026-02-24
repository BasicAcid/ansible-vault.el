# ansible-vault.el

An Emacs minor mode for transparently editing [Ansible Vault](https://docs.ansible.com/ansible/latest/vault_guide/index.html) encrypted files.

- Opens a vault-encrypted file decrypted in the buffer — no plaintext ever touches disk.
- Saving automatically re-encrypts the buffer back to the original file.
- Auto-detects the inner major mode from the filename (e.g. `secrets.yml` → `yaml-mode`).
- Supports both minibuffer password prompting (with per-session caching) and a password file.

## Requirements

- Emacs 27.1+
- `ansible-vault` CLI on your `PATH` (comes with [Ansible](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html))

## Installation

### Manual

Clone or copy `ansible-vault.el` somewhere on your `load-path`:

```emacs-lisp
(add-to-list 'load-path "/path/to/ansible-vault.el")
(require 'ansible-vault)
```

### use-package (straight.el)

```emacs-lisp
(use-package ansible-vault
  :straight (:host github :repo "BasicAcid/ansible-vault.el")
  :hook (find-file . ansible-vault-mode-maybe))
```

## Configuration

### Automatic activation

Add the hook so vault files are detected and decrypted on open:

```emacs-lisp
(add-hook 'find-file-hook #'ansible-vault-mode-maybe)
```

Detection is based on the `$ANSIBLE_VAULT` header — no file name pattern required.

You can also activate the mode explicitly for specific file name patterns:

```emacs-lisp
(add-to-list 'auto-mode-alist '("\\.vault\\'" . ansible-vault-mode))
```

### Password source

#### Minibuffer prompt (default)

The password is asked once per file per Emacs session and cached in memory:

```emacs-lisp
(setq ansible-vault-password-source 'prompt)
```

#### Password file

Read the password from a file on disk:

```emacs-lisp
(setq ansible-vault-password-source 'file)
(setq ansible-vault-password-file "~/.vault-password")
```

You can also switch the source on a per-directory basis using `.dir-locals.el`:

```emacs-lisp
;; .dir-locals.el
((nil . ((ansible-vault-password-source . file)
         (ansible-vault-password-file . "/home/me/.vault-password-prod"))))
```

### Custom ansible-vault executable

If `ansible-vault` is not on your `PATH`, set its full path:

```emacs-lisp
(setq ansible-vault-executable "/usr/local/bin/ansible-vault")
```

## How it works

1. **On open:** `find-file-hook` calls `ansible-vault-mode-maybe`. If the file starts with `$ANSIBLE_VAULT`, the mode is activated and `ansible-vault decrypt --output -` is called to stream the plaintext into the buffer. The encrypted file on disk is not modified.

2. **On save:** `write-contents-functions` intercepts the save. The buffer content is written to a temporary file (mode `0600`), `ansible-vault encrypt` overwrites the original file, and the temporary plaintext file is overwritten with dummy data before deletion.

3. **Inner mode:** After decryption, the mode looks at the filename (stripping a `.vault` extension if present) and activates the matching major mode from `auto-mode-alist`. `ansible-vault-mode` stays active as a minor mode on top.

## Limitations

- Only whole-file vault encryption is supported. Inline `!vault` tags in YAML files are not handled.
- Rekeying (changing the vault password) must be done manually via `ansible-vault rekey` outside Emacs.
- The mode does not support `--vault-id` labelled passwords yet; the password source is a single password or file.
