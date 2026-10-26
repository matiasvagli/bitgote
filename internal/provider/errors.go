package provider

import "errors"

var (
	ErrBadResponse   = errors.New("unexpected provider response")
	ErrBadName       = errors.New("invalid variable name")
	ErrBadValue      = errors.New("invalid variable value")
	ErrDuplicateName = errors.New("duplicate variable name")
	ErrPaginated     = errors.New("provider response has more pages")
	ErrHidden        = errors.New("provider hides variables from this token")
)
