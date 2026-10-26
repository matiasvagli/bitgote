package isolate

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	boom := errors.New("input/output error")
	tests := []struct {
		name   string
		mutate func(f *fakeSystem)
		want   error // nil: the check passes
	}{
		{"everything in place", func(*fakeSystem) {}, nil},

		{"running as root", func(f *fakeSystem) { f.current.UID = 0 }, ErrRunningAsRoot},

		{"agent user missing", func(f *fakeSystem) { delete(f.accounts, AgentUser) }, ErrUserMissing},
		{"agent is root", func(f *fakeSystem) {
			a := f.accounts[AgentUser]
			a.UID = 0
			f.accounts[AgentUser] = a
		}, ErrUserUnsafe},
		{"agent is the human", func(f *fakeSystem) {
			a := f.accounts[AgentUser]
			a.UID = 1000
			f.accounts[AgentUser] = a
		}, ErrUserUnsafe},
		{"agent in the human's primary group", func(f *fakeSystem) {
			a := f.accounts[AgentUser]
			a.Groups = []int{1001, 1000}
			f.accounts[AgentUser] = a
		}, ErrUserUnsafe},
		{"agent in one of the human's other groups", func(f *fakeSystem) {
			a := f.accounts[AgentUser]
			a.Groups = []int{1001, 27}
			f.accounts[AgentUser] = a
		}, ErrUserUnsafe},

		{"home readable by others", func(f *fakeSystem) { f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o755, UID: 1000} }, ErrHomeOpen},
		{"home searchable by others", func(f *fakeSystem) { f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o751, UID: 1000} }, ErrHomeOpen},
		{"home listable by others", func(f *fakeSystem) { f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o704, UID: 1000} }, ErrHomeOpen},
		{"home writable by others", func(f *fakeSystem) { f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o702, UID: 1000} }, ErrHomeOpen},
		{"home closed to the group too", func(f *fakeSystem) { f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o700, UID: 1000} }, nil},
		{"home missing", func(f *fakeSystem) { delete(f.files, testHome) }, fs.ErrNotExist},
		{"home cannot be read", func(f *fakeSystem) { f.statErr[testHome] = boom }, boom},

		{"vault dir open to the group", func(f *fakeSystem) {
			f.files["/home/matias/.config/bitgote"] = FileInfo{Mode: fs.ModeDir | 0o750, UID: 1000}
		}, ErrVaultOpen},
		{"vault dir searchable by others", func(f *fakeSystem) {
			f.files["/home/matias/.config/bitgote"] = FileInfo{Mode: fs.ModeDir | 0o701, UID: 1000}
		}, ErrVaultOpen},
		{"vault file readable by the group", func(f *fakeSystem) { f.files[testVault] = FileInfo{Mode: 0o640, UID: 1000} }, ErrVaultOpen},
		{"vault file readable by others", func(f *fakeSystem) { f.files[testVault] = FileInfo{Mode: 0o604, UID: 1000} }, ErrVaultOpen},
		{"no vault dir yet", func(f *fakeSystem) {
			delete(f.files, "/home/matias/.config/bitgote")
			delete(f.files, testVault)
		}, nil},
		{"no vault file yet", func(f *fakeSystem) { delete(f.files, testVault) }, nil},
		{"vault dir cannot be read", func(f *fakeSystem) { f.statErr["/home/matias/.config/bitgote"] = boom }, boom},
		{"vault file cannot be read", func(f *fakeSystem) { f.statErr[testVault] = boom }, boom},

		{"share dir missing", func(f *fakeSystem) { delete(f.files, ShareDir) }, ErrShareDir},
		{"share dir is a link", func(f *fakeSystem) { f.links[ShareDir] = true }, ErrShareDir},
		{"share dir is a file", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: 0o755, UID: 1000} }, ErrShareDir},
		{"share dir of someone else", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o755, UID: 0} }, ErrShareDir},
		{"share dir of the agent", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o755, UID: 1001} }, ErrShareDir},
		{"share dir writable by the group", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o775, UID: 1000} }, ErrShareDir},
		{"share dir writable by others", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o757, UID: 1000} }, ErrShareDir},
		{"share dir the agent cannot enter", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o750, UID: 1000} }, ErrShareDir},
		{"share dir only searchable", func(f *fakeSystem) { f.files[ShareDir] = FileInfo{Mode: fs.ModeDir | 0o711, UID: 1000} }, nil},
		{"share dir cannot be read", func(f *fakeSystem) { f.statErr[ShareDir] = boom }, boom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodSystem()
			tt.mutate(f)
			agent, err := Check(f, goodSpec())
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				if agent.Name != AgentUser || agent.UID != 1001 {
					t.Errorf("agent = %+v, want bitgote-agent (1001)", agent)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if agent.UID != 0 || agent.Name != "" {
				t.Errorf("Check returned an agent with its error: %+v", agent)
			}
		})
	}
}

// The error names the path or the group, never anything else, so the human
// knows what to fix.
func TestCheckErrorsSayWhatToFix(t *testing.T) {
	f := goodSystem()
	f.files[testHome] = FileInfo{Mode: fs.ModeDir | 0o755, UID: 1000}
	_, err := Check(f, goodSpec())
	if err == nil || !strings.Contains(err.Error(), testHome) {
		t.Errorf("err = %v, want it to name %s", err, testHome)
	}

	f = goodSystem()
	a := f.accounts[AgentUser]
	a.Groups = []int{1001, 27}
	f.accounts[AgentUser] = a
	_, err = Check(f, goodSpec())
	if err == nil || !strings.Contains(err.Error(), "27") {
		t.Errorf("err = %v, want it to name group 27", err)
	}

	f = goodSystem()
	f.links[ShareDir] = true
	_, err = Check(f, goodSpec())
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("err = %v, want it to say the share dir is a link", err)
	}
}
