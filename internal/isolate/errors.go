package isolate

import "errors"

var (
	ErrUserMissing   = errors.New("agent user does not exist")
	ErrUserUnsafe    = errors.New("agent user is not separate from the human user")
	ErrRunningAsRoot = errors.New("bitgote must not run as root")
	ErrHomeOpen      = errors.New("home directory is open to other users")
	ErrVaultOpen     = errors.New("vault is open to the group or to other users")
	ErrShareDir      = errors.New("share directory is not safe")
	ErrBadConfig     = errors.New("invalid isolation config")
	ErrBadLaunch     = errors.New("invalid agent launch")
)
