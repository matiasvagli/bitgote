package vault

import "errors"

var (
	ErrExists            = errors.New("vault already exists")
	ErrNoVault           = errors.New("vault does not exist")
	ErrWrongPassphrase   = errors.New("wrong passphrase")
	ErrWeakPassphrase    = errors.New("passphrase is too short")
	ErrInvalidPassphrase = errors.New("passphrase is invalid")
	ErrCorrupt           = errors.New("vault file is corrupt")
	ErrTooLarge          = errors.New("vault is too large")
	ErrInsecure          = errors.New("vault file or directory has insecure ownership or permissions")
	ErrConflict          = errors.New("vault changed on disk since it was opened")
	ErrNotFound          = errors.New("secret not found")
	ErrInvalidSecret     = errors.New("invalid secret")
	ErrInvalidSeal       = errors.New("invalid policy seal")
	ErrClosed            = errors.New("vault is closed")
	ErrRefHoldsValue     = errors.New("a reference would hold a value of the vault")
)
