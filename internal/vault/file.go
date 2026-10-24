package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// These checks catch mistakes (a backup restored as 0644, a shared
// directory), not a process running as the same user: that one can replace
// the file anyway. threat-model.md documents it.

// openDir opens the vault directory without following a symlink and checks
// that nobody but its owner can write to it.
func openDir(dir string) (*os.File, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, ErrNoVault
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
			return nil, fmt.Errorf("%w: %s is not a plain directory", ErrInsecure, dir)
		}
		return nil, err
	}
	fi, err := d.Stat()
	if err == nil {
		err = checkOwner(fi, 0o022)
	}
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("%w: %s", err, dir)
	}
	return d, nil
}

// readFile reads the vault without following a symlink and refuses
// anything but a regular file that only its owner can read.
func readFile(path string) ([]byte, error) {
	// O_NONBLOCK keeps a fifo from blocking the open; it changes nothing for
	// a regular file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, ErrNoVault
		case errors.Is(err, syscall.ELOOP):
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecure, path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecure, path)
	}
	if err := checkOwner(fi, 0o077); err != nil {
		return nil, fmt.Errorf("%w: %s", err, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxFileSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCorrupt, maxFileSize)
	}
	return data, nil
}

func checkOwner(fi os.FileInfo, forbidden os.FileMode) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%w: not owned by the current user", ErrInsecure)
	}
	if fi.Mode().Perm()&forbidden != 0 {
		return fmt.Errorf("%w: mode %v", ErrInsecure, fi.Mode().Perm())
	}
	return nil
}

// writeTemp writes data to a new 0600 file in dir and syncs it. The caller
// renames or links it into place and removes the name it no longer needs.
func writeTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// lock takes an exclusive flock on the directory, released when d is
// closed. It serializes Saves from different processes.
func lock(d *os.File) error {
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}
