package policy

import "errors"

var (
	ErrInvalidPolicy     = errors.New("invalid policy")
	ErrUnknownSecret     = errors.New("secret not in policy")
	ErrNotAllowed        = errors.New("secret use not allowed by policy")
	ErrHostNotAllowed    = errors.New("host not allowed by policy")
	ErrRequestNotAllowed = errors.New("request not allowed by policy")
	ErrSuspiciousPath    = errors.New("suspicious request path")
	ErrNotApproved       = errors.New("policy not approved")
	ErrPolicyChanged     = errors.New("policy changed since it was approved")
)
