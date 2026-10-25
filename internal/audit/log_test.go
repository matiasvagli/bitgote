package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/proxy"
)

var fixedNow = time.Date(2026, 10, 25, 14, 30, 5, 0, time.FixedZone("UTC-3", -3*3600))

func fixedClock() time.Time { return fixedNow }

func logPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state", "bitgote", "audit.jsonl")
}

func openTest(t *testing.T, path string) *Log {
	t.Helper()
	l, err := open(path, fixedClock)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// readLines returns the lines of the log decoded as generic objects, so the
// tests see the keys the file really has.
func readLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("line is not JSON: %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRecord(t *testing.T) {
	tests := []struct {
		name string
		ev   proxy.Event
		want map[string]any
	}{
		{
			name: "denied host",
			ev:   proxy.Event{Kind: proxy.EventDenied, Host: "evil.example", Reason: "host not allowed"},
			want: map[string]any{"kind": "denied", "host": "evil.example", "reason": "host not allowed"},
		},
		{
			name: "secret use",
			ev: proxy.Event{
				Kind: proxy.EventSecret, Host: "api.vercel.com", Method: "POST",
				Path: "/v10/projects", Ref: "sistemazona/prod/API_URL",
			},
			want: map[string]any{
				"kind": "secret", "host": "api.vercel.com", "method": "POST",
				"path": "/v10/projects", "ref": "sistemazona/prod/API_URL",
			},
		},
		{
			name: "request with status",
			ev:   proxy.Event{Kind: proxy.EventRequest, Host: "github.com", Method: "GET", Path: "/", Status: 200},
			want: map[string]any{"kind": "request", "host": "github.com", "method": "GET", "path": "/", "status": float64(200)},
		},
		{
			name: "only the kind",
			ev:   proxy.Event{Kind: proxy.EventIntercept},
			want: map[string]any{"kind": "intercept"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := logPath(t)
			l := openTest(t, path)
			l.Record(tt.ev)
			if err := l.Err(); err != nil {
				t.Fatalf("Err: %v", err)
			}

			lines := readLines(t, path)
			if len(lines) != 1 {
				t.Fatalf("got %d lines, want 1", len(lines))
			}
			got := lines[0]
			if got["time"] != "2026-10-25T17:30:05Z" {
				t.Errorf("time = %v, want the injected clock in UTC", got["time"])
			}
			delete(got, "time")
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("line = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRecordAppends(t *testing.T) {
	path := logPath(t)
	first := openTest(t, path)
	first.Record(proxy.Event{Kind: proxy.EventTunnel, Host: "github.com"})
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := openTest(t, path)
	second.Record(proxy.Event{Kind: proxy.EventDenied, Host: "evil.example"})

	lines := readLines(t, path)
	if len(lines) != 2 || lines[0]["host"] != "github.com" || lines[1]["host"] != "evil.example" {
		t.Errorf("lines = %v, want the old one kept and the new one after it", lines)
	}
}

// What the agent writes in a path or a host must not break the file's
// format: one event, one line, valid UTF-8, bounded size.
func TestRecordSanitizesFields(t *testing.T) {
	tests := []struct {
		name  string
		field string
		check func(t *testing.T, got string)
	}{
		{
			name:  "newline and escape",
			field: "/a\nb\x1b[31m\r\t",
			check: func(t *testing.T, got string) {
				if got != "/a\nb\x1b[31m\r\t" {
					t.Errorf("got %q: JSON must carry it escaped, not alter it", got)
				}
			},
		},
		{
			name:  "invalid UTF-8",
			field: "/ok\xff\xfe/end",
			check: func(t *testing.T, got string) {
				if want := "/ok�/end"; got != want {
					t.Errorf("got %q, want %q", got, want)
				}
			},
		},
		{
			// JSON writes each invalid byte as a 3-byte U+FFFD, so the cap
			// has to be applied after the bytes are replaced.
			name:  "invalid UTF-8 does not grow past the cap",
			field: strings.Repeat("\xffa", 2000),
			check: func(t *testing.T, got string) {
				if len(got) > maxField {
					t.Errorf("len = %d, want at most %d", len(got), maxField)
				}
			},
		},
		{
			name:  "longer than the cap",
			field: "/" + strings.Repeat("a", 5000),
			check: func(t *testing.T, got string) {
				if len(got) != maxField {
					t.Errorf("len = %d, want %d", len(got), maxField)
				}
			},
		},
		{
			name:  "cut in the middle of a rune",
			field: strings.Repeat("a", maxField-1) + "ñññ",
			check: func(t *testing.T, got string) {
				if want := strings.Repeat("a", maxField-1); got != want {
					t.Errorf("len = %d, want the rune dropped whole (%d)", len(got), len(want))
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := logPath(t)
			l := openTest(t, path)
			l.Record(proxy.Event{Kind: proxy.EventRequest, Path: tt.field})

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(raw), "\n"); n != 1 || raw[len(raw)-1] != '\n' {
				t.Fatalf("file has %d newlines, want exactly the one that ends the line: %q", n, raw)
			}
			if strings.ContainsAny(string(raw[:len(raw)-1]), "\x1b\r\t") {
				t.Errorf("raw control character in the file: %q", raw)
			}
			lines := readLines(t, path)
			tt.check(t, lines[0]["path"].(string))
		})
	}
}

func TestRecordCapsEveryField(t *testing.T) {
	path := logPath(t)
	l := openTest(t, path)
	long := strings.Repeat("x", 3*maxField)
	l.Record(proxy.Event{Kind: proxy.EventKind(long), Host: long, Reason: long, Method: long, Path: long, Ref: long})

	for key, v := range readLines(t, path)[0] {
		if s, ok := v.(string); ok && key != "time" && len(s) > maxField {
			t.Errorf("field %q has %d bytes, want at most %d", key, len(s), maxField)
		}
	}
}

func TestRecordConcurrent(t *testing.T) {
	const workers, perWorker = 16, 50
	path := logPath(t)
	l := openTest(t, path)

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWorker {
				l.Record(proxy.Event{Kind: proxy.EventRequest, Host: fmt.Sprintf("h%d.example", w), Status: 200 + i})
			}
		}()
	}
	wg.Wait()

	if err := l.Err(); err != nil {
		t.Fatalf("Err: %v", err)
	}
	// readLines fails on a line that is not JSON, so interleaved writes show up.
	if got := len(readLines(t, path)); got != workers*perWorker {
		t.Errorf("got %d lines, want %d", got, workers*perWorker)
	}
}

// The mutex also guards the error and the file against Close; -race fails if
// Record, Err and Close touch them unsynchronized.
func TestConcurrentFailuresAndClose(t *testing.T) {
	l := openTest(t, logPath(t))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				l.Record(proxy.Event{Kind: proxy.EventDenied})
				_ = l.Err()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		l.Close()
	}()
	wg.Wait()

	// Whichever Records came after the Close failed, and the log says so.
	l.Record(proxy.Event{Kind: proxy.EventDenied})
	if err := l.Err(); !errors.Is(err, ErrClosed) {
		t.Errorf("Err = %v, want ErrClosed", err)
	}
}

func TestRecordAfterClose(t *testing.T) {
	path := logPath(t)
	l := openTest(t, path)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}

	l.Record(proxy.Event{Kind: proxy.EventDenied, Host: "evil.example"})
	if err := l.Err(); !errors.Is(err, ErrClosed) {
		t.Errorf("Err = %v, want ErrClosed", err)
	}
	if got := len(readLines(t, path)); got != 0 {
		t.Errorf("%d lines written after Close", got)
	}
}

// The first failure is the one that explains the rest; a later success or a
// later failure must not hide it.
func TestErrKeepsTheFirstFailure(t *testing.T) {
	l := openTest(t, logPath(t))
	if err := l.Err(); err != nil {
		t.Fatalf("Err before any failure = %v", err)
	}
	l.f.Close() // simulate the disk going away under the log
	l.Record(proxy.Event{Kind: proxy.EventDenied})
	first := l.Err()
	if first == nil {
		t.Fatal("Err = nil after a failed write")
	}
	l.Record(proxy.Event{Kind: proxy.EventDenied})
	if l.Err() != first {
		t.Errorf("Err changed from %v to %v", first, l.Err())
	}
}

func TestOpenCreatesPrivate(t *testing.T) {
	path := logPath(t)
	openTest(t, path)

	for p, want := range map[string]os.FileMode{
		filepath.Dir(path): 0o700,
		path:               0o600,
	} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
}

func TestOpenFailsClosed(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir, path string)
	}{
		{"file readable by others", func(t *testing.T, dir, path string) {
			writeFile(t, path, 0o644)
		}},
		{"file writable by group", func(t *testing.T, dir, path string) {
			writeFile(t, path, 0o620)
		}},
		{"directory writable by group", func(t *testing.T, dir, path string) {
			if err := os.Chmod(dir, 0o770); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory writable by others", func(t *testing.T, dir, path string) {
			if err := os.Chmod(dir, 0o707); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a symlink", func(t *testing.T, dir, path string) {
			target := filepath.Join(t.TempDir(), "elsewhere.jsonl")
			writeFile(t, target, 0o600)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory is a symlink", func(t *testing.T, dir, path string) {
			// A private target, so only the symlink itself can be the reason
			// to refuse; TempDir alone follows the umask.
			real := t.TempDir()
			if err := os.Chmod(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a directory", func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a fifo", func(t *testing.T, dir, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a fifo somebody reads", func(t *testing.T, dir, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			// With a reader the open succeeds, so only the type check refuses it.
			f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := logPath(t)
			dir := filepath.Dir(path)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			tt.setup(t, dir, path)

			l, err := open(path, fixedClock)
			if err == nil {
				l.Close()
				t.Fatal("open succeeded, want ErrInsecure")
			}
			if !errors.Is(err, ErrInsecure) {
				t.Errorf("err = %v, want ErrInsecure", err)
			}
		})
	}
}

func TestOpenOwnFileOK(t *testing.T) {
	path := logPath(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, 0o600)
	openTest(t, path)
}

func writeFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, nil, mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile applies the umask; the test wants the exact mode.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
