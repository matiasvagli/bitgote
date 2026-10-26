package cli

import "errors"

var (
	ErrUsage        = errors.New("bad usage")
	ErrNotConfirmed = errors.New("not confirmed by the human")
	ErrMismatch     = errors.New("passphrases do not match")
	ErrPolicyFile   = errors.New("policy file is not a regular file")
	ErrNoRuntimeDir = errors.New("no private runtime directory")
	ErrRelativeHome = errors.New("home directory is not an absolute path")
	ErrDoctorCheck  = errors.New("diagnostic check failed")

	ErrNoProxy        = errors.New("no proxy is running")
	ErrProxyRunning   = errors.New("a proxy is already running")
	ErrProxyOpen      = errors.New("a proxy has the vault open")
	ErrBadRunFile     = errors.New("proxy info is not valid")
	ErrInsecureRunDir = errors.New("proxy info has insecure ownership or permissions")
	ErrNoSystemRoots  = errors.New("no system CA bundle found")
	ErrAuditFailed    = errors.New("audit log stopped working")

	ErrFirewallOpen      = errors.New("the agent reached a port that is not the proxy")
	ErrFirewallUnchecked = errors.New("the firewall could not be checked as the agent")
)
