package isolate

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
)

// Spec is what run needs in place before it starts an agent.
type Spec struct {
	AgentUser string
	VaultPath string
	ShareDir  string
}

// Check verifies that the agent runs as another user that cannot read the
// human's files. Anything it cannot verify is an error. It does not see ACLs:
// the directory modes it demands are the backstop.
func Check(sys System, spec Spec) (Account, error) {
	human, err := sys.Current()
	if err != nil {
		return Account{}, err
	}
	if human.UID == 0 {
		return Account{}, ErrRunningAsRoot
	}
	agent, err := sys.Lookup(spec.AgentUser)
	if err != nil {
		return Account{}, err
	}
	for _, check := range []func() error{
		func() error { return checkSeparate(human, agent) },
		func() error { return checkHome(sys, human) },
		func() error { return checkVault(sys, spec.VaultPath) },
		func() error { return checkShareDir(sys, human, spec.ShareDir) },
	} {
		if err := check(); err != nil {
			return Account{}, err
		}
	}
	return agent, nil
}

func checkSeparate(human, agent Account) error {
	if agent.UID == 0 || agent.UID == human.UID {
		return fmt.Errorf("%w: %s has uid %d", ErrUserUnsafe, agent.Name, agent.UID)
	}
	for _, gid := range agent.Groups {
		if slices.Contains(human.Groups, gid) {
			return fmt.Errorf("%w: %s is in group %d, which %s is in too", ErrUserUnsafe, agent.Name, gid, human.Name)
		}
	}
	return nil
}

func checkHome(sys System, human Account) error {
	fi, err := sys.Stat(human.Home)
	if err != nil {
		return fmt.Errorf("stat home: %w", err)
	}
	if fi.Mode.Perm()&0o007 != 0 {
		return fmt.Errorf("%w: %s is %04o", ErrHomeOpen, human.Home, fi.Mode.Perm())
	}
	return nil
}

// checkVault looks at the vault and at its directory. What does not exist yet
// is not open: the vault is created private.
func checkVault(sys System, vaultPath string) error {
	for _, path := range []string{filepath.Dir(vaultPath), vaultPath} {
		fi, err := sys.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat vault: %w", err)
		}
		if fi.Mode.Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s is %04o", ErrVaultOpen, path, fi.Mode.Perm())
		}
	}
	return nil
}

// checkShareDir holds the public files run hands to the agent. If anyone but
// the human could write there, they could swap the CA bundle the agent trusts.
func checkShareDir(sys System, human Account, dir string) error {
	fi, err := sys.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s does not exist", ErrShareDir, dir)
	}
	if err != nil {
		return fmt.Errorf("stat share dir: %w", err)
	}
	switch {
	case fi.Mode&fs.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a link", ErrShareDir, dir)
	case !fi.Mode.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrShareDir, dir)
	case fi.UID != human.UID:
		return fmt.Errorf("%w: %s belongs to uid %d", ErrShareDir, dir, fi.UID)
	case fi.Mode.Perm()&0o022 != 0:
		return fmt.Errorf("%w: %s is %04o, others could write there", ErrShareDir, dir, fi.Mode.Perm())
	case fi.Mode.Perm()&0o001 == 0:
		return fmt.Errorf("%w: %s is %04o, the agent cannot enter", ErrShareDir, dir, fi.Mode.Perm())
	}
	return nil
}
