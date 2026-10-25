package audit

import "errors"

var (
	ErrInsecure = errors.New("audit log file or directory has insecure ownership or permissions")
	ErrClosed   = errors.New("audit log is closed")
)
