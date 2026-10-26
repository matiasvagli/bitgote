package isolate

import (
	"io/fs"
	"os"
)

// fakeSystem answers from maps, so the checks run without root and without
// a real bitgote-agent.
type fakeSystem struct {
	current  Account
	accounts map[string]Account
	files    map[string]FileInfo
	links    map[string]bool // paths that are symlinks for Lstat
	statErr  map[string]error
}

func (f *fakeSystem) Current() (Account, error) { return f.current, nil }

func (f *fakeSystem) Lookup(name string) (Account, error) {
	a, ok := f.accounts[name]
	if !ok {
		return Account{}, ErrUserMissing
	}
	return a, nil
}

func (f *fakeSystem) Stat(path string) (FileInfo, error) {
	if err := f.statErr[path]; err != nil {
		return FileInfo{}, err
	}
	fi, ok := f.files[path]
	if !ok {
		return FileInfo{}, &fs.PathError{Op: "stat", Path: path, Err: os.ErrNotExist}
	}
	return fi, nil
}

func (f *fakeSystem) Lstat(path string) (FileInfo, error) {
	fi, err := f.Stat(path)
	if err == nil && f.links[path] {
		fi.Mode = fs.ModeSymlink | 0o777
	}
	return fi, err
}

const (
	testVault = "/home/matias/.config/bitgote/vault.age"
	testHome  = "/home/matias"
)

// goodSystem is a machine where every check passes.
func goodSystem() *fakeSystem {
	return &fakeSystem{
		current: Account{Name: "matias", UID: 1000, Home: testHome, Groups: []int{1000, 4, 27}},
		accounts: map[string]Account{
			AgentUser: {Name: AgentUser, UID: 1001, Home: "/home/bitgote-agent", Groups: []int{1001}},
		},
		files: map[string]FileInfo{
			testHome:                       {Mode: fs.ModeDir | 0o750, UID: 1000},
			"/home/matias/.config/bitgote": {Mode: fs.ModeDir | 0o700, UID: 1000},
			testVault:                      {Mode: 0o600, UID: 1000},
			ShareDir:                       {Mode: fs.ModeDir | 0o755, UID: 1000},
		},
		links:   map[string]bool{},
		statErr: map[string]error{},
	}
}

func goodSpec() Spec {
	return Spec{AgentUser: AgentUser, VaultPath: testVault, ShareDir: ShareDir}
}
