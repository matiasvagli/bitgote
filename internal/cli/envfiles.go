package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

// maxEnvFilesLen is the longest list read or written: hundreds of paths.
const maxEnvFilesLen = 64 << 10

// envFiles is the list of the .env files import-env read: paths, never
// values. run checks, as the agent, that it can read none of them.
type envFiles struct {
	Files []string `json:"files"`
}

// envFilesPath is envfiles.json in the state dir.
func envFilesPath() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "envfiles.json"), nil
}

// importedEnvFiles reads the list at its place. It never creates it.
func importedEnvFiles() ([]string, error) {
	path, err := envFilesPath()
	if err != nil {
		return nil, err
	}
	return readEnvFiles(path)
}

// validEnvFile is a path the list can hold and give back as it was: absolute,
// clean and valid UTF-8, which JSON would otherwise change.
func validEnvFile(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path &&
		utf8.ValidString(path) && !strings.ContainsRune(path, 0)
}

// readEnvFiles reads the list at path. No file is an empty list, so its dir,
// if there is one, has to be private: whoever else can write in it can take
// the list away. A file that is not what addEnvFile writes is an error: run
// stops instead of checking fewer files.
func readEnvFiles(path string) ([]string, error) {
	dir := filepath.Dir(path)
	di, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("stat state dir: %w", err)
	case !di.IsDir() || checkPrivate(di, 0o077) != nil:
		return nil, fmt.Errorf("%w: %s is not a private directory of yours", ErrBadEnvFiles, dir)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, nil
		case errors.Is(err, syscall.ELOOP):
			return nil, fmt.Errorf("%w: %s is a link", ErrBadEnvFiles, path)
		}
		return nil, fmt.Errorf("open imported env files: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() || checkPrivate(fi, 0o077) != nil {
		return nil, fmt.Errorf("%w: %s is not a private regular file", ErrBadEnvFiles, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxEnvFilesLen+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	files, err := decodeEnvFiles(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %s", ErrBadEnvFiles, path, err)
	}
	return files, nil
}

func decodeEnvFiles(raw []byte) ([]string, error) {
	if len(raw) > maxEnvFilesLen {
		return nil, errors.New("too large")
	}
	var l envFiles
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, err
	}
	// addEnvFile never writes a list without files, nor a file twice.
	if len(l.Files) == 0 {
		return nil, errors.New("no files")
	}
	for i, p := range l.Files {
		if !validEnvFile(p) {
			return nil, errors.New("a path is not absolute and clean")
		}
		if slices.Contains(l.Files[:i], p) {
			return nil, errors.New("a path is there twice")
		}
	}
	// json reads keys in any case, the last of a repeated key, spaces and
	// escapes as the same list: only the bytes addEnvFile writes are taken.
	// A Go that escaped differently would refuse older lists: run stops,
	// it never checks fewer files.
	want, err := encodeEnvFiles(l.Files)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, want) {
		return nil, errors.New("not written by bitgote")
	}
	return l.Files, nil
}

func encodeEnvFiles(files []string) ([]byte, error) {
	data, err := json.Marshal(envFiles{Files: files})
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// addEnvFile adds file to the list at path, once. The state dir is locked
// while the list is read and replaced, so two imports don't lose one of the
// files. A list that can't be read is not replaced: that would drop the
// files it has.
func addEnvFile(path, file string) error {
	if !validEnvFile(file) {
		return fmt.Errorf("%w: %q is not an absolute, clean utf-8 path", ErrEnvFilePath, file)
	}
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		if errors.Is(err, ErrInsecureRunDir) {
			err = fmt.Errorf("%w: %s is not a private directory of yours", ErrBadEnvFiles, dir)
		}
		return err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open state dir: %w", err)
	}
	defer d.Close()
	if err := lockDir(d); err != nil {
		return fmt.Errorf("lock state dir: %w", err)
	}

	files, err := readEnvFiles(path)
	if err != nil {
		return err
	}
	data, err := withEnvFile(files, file)
	if err != nil || data == nil {
		return err
	}
	if err := replaceFile(path, data); err != nil {
		return fmt.Errorf("write imported env files: %w", err)
	}
	// The file is in place once the directory says so.
	return d.Sync()
}

// withEnvFile is the list files with file added, as addEnvFile writes it, or
// nil if file is there already.
func withEnvFile(files []string, file string) ([]byte, error) {
	if slices.Contains(files, file) {
		return nil, nil
	}
	data, err := encodeEnvFiles(append(slices.Clip(files), file))
	if err != nil {
		return nil, fmt.Errorf("encode imported env files: %w", err)
	}
	if len(data) > maxEnvFilesLen {
		return nil, fmt.Errorf("%w: it would be too large", ErrEnvFilesFull)
	}
	return data, nil
}

// replaceFile writes data to a new 0600 file next to path and renames it
// over path, which a rename never follows if it is a link.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".envfiles-*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// lockDir takes an exclusive flock on d, released when d is closed.
func lockDir(d *os.File) error {
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}
