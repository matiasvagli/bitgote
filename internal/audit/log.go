// Package audit writes what the proxy did to a JSONL file. The events carry
// hosts, references and reasons, never values, and this package adds nothing
// else: it has no way to get a secret.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/proxy"
)

// maxField is the most bytes of any text field of a line. Method and Path
// come from the agent; a huge one must not fill the disk.
const maxField = 1024

// Log appends one JSON line per event. The proxy's recorder (in cli) wraps it
// and reports Err as unhealthy.
type Log struct {
	mu  sync.Mutex
	f   *os.File // nil once closed
	now func() time.Time
	err error // the first failure to write
}

// line is the shape of an event in the file. Empty fields are left out.
type line struct {
	Time   string `json:"time"`
	Kind   string `json:"kind"`
	Host   string `json:"host,omitempty"`
	Reason string `json:"reason,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Status int    `json:"status,omitempty"`
}

// Open opens the log at path for appending, creating the directory 0700 and
// the file 0600 if missing. It refuses a symlink, anything but a regular
// file, and a file or directory that is not the user's or that others can
// reach.
func Open(path string) (*Log, error) { return open(path, time.Now) }

func open(path string, now func() time.Time) (*Log, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	// O_NONBLOCK keeps a fifo from blocking the open; it changes nothing for
	// a regular file.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecure, path)
		case errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.ENXIO):
			// A directory, or a fifo nobody is reading.
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecure, path)
		}
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	fi, err := f.Stat()
	if err == nil {
		switch {
		case !fi.Mode().IsRegular():
			err = fmt.Errorf("%w: %s is not a regular file", ErrInsecure, path)
		default:
			err = checkOwner(fi, 0o077)
			if err != nil {
				err = fmt.Errorf("%w: %s", err, path)
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Log{f: f, now: now}, nil
}

// checkDir opens dir without following a symlink and checks that nobody but
// its owner can write to it.
func checkDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%w: %s is not a plain directory", ErrInsecure, dir)
		}
		return fmt.Errorf("open audit dir: %w", err)
	}
	defer d.Close()
	fi, err := d.Stat()
	if err == nil {
		err = checkOwner(fi, 0o022)
	}
	if err != nil {
		return fmt.Errorf("%w: %s", err, dir)
	}
	return nil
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

// Record writes ev as one line. It cannot return an error because the proxy
// does not wait for one; Err says if any write failed.
func (l *Log) Record(ev proxy.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// The time is taken under the lock so the lines come out in order.
	data, err := json.Marshal(line{
		Time:   l.now().UTC().Format(time.RFC3339),
		Kind:   capField(string(ev.Kind)),
		Host:   capField(ev.Host),
		Reason: capField(ev.Reason),
		Method: capField(ev.Method),
		Path:   capField(ev.Path),
		Ref:    capField(ev.Ref),
		Status: ev.Status,
	})
	if err == nil {
		if l.f == nil {
			err = ErrClosed
		} else {
			// One Write on an O_APPEND file: lines from other processes
			// do not interleave with this one.
			_, err = l.f.Write(append(data, '\n'))
		}
	}
	if err != nil && l.err == nil {
		l.err = fmt.Errorf("write audit log: %w", err)
	}
}

// Err is the first error Record hit, or nil. A log that lost an event is a
// log that cannot be trusted, so the caller should check it.
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close closes the file. Closing twice is fine.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// capField makes s valid UTF-8 and at most maxField bytes, cutting between
// runes. JSON escapes the control characters.
func capField(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= maxField {
		return s
	}
	n := maxField
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
