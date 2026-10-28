//go:build linux && bitgote_ptyprobe

package main

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/matiasvagli/bitgote/internal/audit"
	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// Deliberately public fixture; never accept or load production credentials.
const fixtureValue = "SYNTHETIC-PTY-PROBE-NOT-A-REAL-CREDENTIAL"

type fixture struct {
	dir, token, target string
	hits               atomic.Int32
	cleanups           []func()
}

func (f *fixture) close() {
	for i := len(f.cleanups) - 1; i >= 0; i-- {
		f.cleanups[i]()
	}
}

func newFixture(pass []byte, a *approver) (f *fixture, err error) {
	dir, err := os.MkdirTemp("", "bitgote-pty-probe-")
	if err != nil {
		return nil, err
	}
	f = &fixture{dir: dir, token: proxy.NewToken(), cleanups: []func(){func() { os.RemoveAll(dir) }}}
	run := f
	defer func() {
		if err != nil {
			run.close()
		}
	}()
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != fixtureValue {
			http.Error(w, "invalid fixture credential", http.StatusUnauthorized)
			return
		}
		run.hits.Add(1)
		fmt.Fprint(w, fixtureValue)
	}))
	f.cleanups = append(f.cleanups, up.Close)
	f.target = up.URL + "/fixture"
	policyText := fmt.Sprintf(`version: 1
project: ptyprobe
secrets:
  ptyprobe/test/TOKEN:
    approval: always
    allow:
      - host: %s
        method: POST
        path: /fixture
        in: header:X-Api-Key
`, up.Listener.Addr().String())
	p, err := policy.Parse([]byte(policyText))
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "vault.age")
	v, err := vault.Create(path, pass)
	if err != nil {
		return nil, err
	}
	createdVault := v
	f.cleanups = append(f.cleanups, func() { createdVault.Close() })
	ref := secret.Ref{Project: "ptyprobe", Env: "test", Name: "TOKEN"}
	value, err := secret.NewValue([]byte(fixtureValue))
	if err != nil {
		return nil, err
	}
	s, err := secret.New(ref, value, secret.OriginSet, time.Now())
	if err != nil {
		return nil, err
	}
	if err = v.Put(s); err != nil {
		return nil, err
	}
	if err = v.SetSeal(p.Project(), p.Fingerprint()); err != nil {
		return nil, err
	}
	if err = v.Save(); err != nil {
		return nil, err
	}
	if err = v.Close(); err != nil {
		return nil, err
	}
	v, err = vault.Open(path, pass)
	if err != nil {
		return nil, err
	}
	f.cleanups = append(f.cleanups, func() { v.Close() })
	fp, err := v.Seal(p.Project())
	if err != nil {
		return nil, err
	}
	if err = p.CheckSeal(fp); err != nil {
		return nil, err
	}
	redactor, err := v.Redactor()
	if err != nil {
		return nil, err
	}
	log, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		return nil, err
	}
	f.cleanups = append(f.cleanups, func() { log.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	srv, err := proxy.New(proxy.Config{
		Policy: p, Token: f.token, Events: probeRecorder{log}, Secrets: v,
		Redactor: redactor, Approver: a, UpstreamRoots: roots,
	})
	if err != nil {
		return nil, err
	}
	f.cleanups = append(f.cleanups, srv.Close)
	if err = os.WriteFile(filepath.Join(dir, "ca.pem"), srv.CACert(), 0600); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "proxy.sock"))
	if err != nil {
		return nil, err
	}
	f.cleanups = append(f.cleanups, func() { ln.Close() })
	if err = os.Chmod(ln.Addr().String(), 0600); err != nil {
		return nil, err
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 5 * time.Second}
	f.cleanups = append(f.cleanups, func() { hs.Close() })
	go hs.Serve(ln)
	return f, nil
}

type probeRecorder struct{ log *audit.Log }

func (r probeRecorder) Record(e proxy.Event) { r.log.Record(e) }
func (r probeRecorder) Healthy() bool        { return r.log.Err() == nil }
