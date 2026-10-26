package isolate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"
)

// OS is the System of the machine bitgote runs on.
type OS struct{}

func (OS) Current() (Account, error) {
	u, err := user.Current()
	if err != nil {
		return Account{}, fmt.Errorf("current user: %w", err)
	}
	return account(u)
}

func (OS) Lookup(name string) (Account, error) {
	u, err := user.Lookup(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return Account{}, ErrUserMissing
	}
	if err != nil {
		return Account{}, fmt.Errorf("look up %s: %w", name, err)
	}
	return account(u)
}

func (OS) Stat(path string) (FileInfo, error)  { return info(os.Stat(path)) }
func (OS) Lstat(path string) (FileInfo, error) { return info(os.Lstat(path)) }

func account(u *user.User) (Account, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return Account{}, fmt.Errorf("user %s: bad uid: %w", u.Username, err)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return Account{}, fmt.Errorf("groups of %s: %w", u.Username, err)
	}
	var groups []int
	for _, id := range append([]string{u.Gid}, ids...) {
		gid, err := strconv.Atoi(id)
		if err != nil {
			return Account{}, fmt.Errorf("user %s: bad gid: %w", u.Username, err)
		}
		if !slices.Contains(groups, gid) {
			groups = append(groups, gid)
		}
	}
	return Account{Name: u.Username, UID: uid, Home: u.HomeDir, Groups: groups}, nil
}

func info(fi fs.FileInfo, err error) (FileInfo, error) {
	if err != nil {
		return FileInfo{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileInfo{}, fmt.Errorf("stat %s: no owner information", fi.Name())
	}
	return FileInfo{Mode: fi.Mode(), UID: int(st.Uid)}, nil
}
