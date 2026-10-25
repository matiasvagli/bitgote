package cli

import "errors"

var (
	ErrUsage        = errors.New("bad usage")
	ErrNotConfirmed = errors.New("not confirmed by the human")
	ErrMismatch     = errors.New("passphrases do not match")
	ErrPolicyFile   = errors.New("policy file is not a regular file")
)
