package cli

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	caFileName = "ca.pem"
	// maxRunFileLen is far more than the file ever holds.
	maxRunFileLen = 4 << 10
	// minRunTokenLen is the length of proxy.NewToken.
	minRunTokenLen = 26
)

// proxyInfo is what bitgote proxy leaves for bitgote run: where it listens,
// the token its clients must send and the certificate they have to trust.
// The token is not a vault secret; it is the agent's credential for the
// proxy, and the file is private to the user.
type proxyInfo struct {
	Addr  string `json:"addr"`  // 127.0.0.1:PORT
	Token string `json:"token"` // letters and digits only
	CA    string `json:"ca"`    // path of the CA certificate, PEM
}

// writeProxyInfo writes the CA certificate next to path and then path
// itself, which only exists once the CA does. It refuses to replace a file:
// whoever starts first owns the name.
func writeProxyInfo(path, addr, token string, caPEM []byte) error {
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		return err
	}
	// Before touching the CA: it is the live proxy's, if there is one.
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("write proxy info: %w", ErrProxyRunning)
	}
	caPath := filepath.Join(dir, caFileName)
	// A CA left by a proxy that crashed belongs to a key that is gone.
	if err := os.Remove(caPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove old ca: %w", err)
	}
	if err := createFile(caPath, caPEM); err != nil {
		return fmt.Errorf("write ca: %w", err)
	}
	data, err := json.Marshal(proxyInfo{Addr: addr, Token: token, CA: caPath})
	if err == nil {
		err = createFile(path, data)
	}
	if err != nil {
		os.Remove(caPath)
		if errors.Is(err, os.ErrExist) {
			err = ErrProxyRunning
		}
		return fmt.Errorf("write proxy info: %w", err)
	}
	return nil
}

// removeProxyInfo deletes what writeProxyInfo wrote.
func removeProxyInfo(path string) {
	os.Remove(path)
	os.Remove(filepath.Join(filepath.Dir(path), caFileName))
}

// createFile makes path, 0600, and fails if it already exists.
func createFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// readProxyInfo reads and validates the file. It is strict because the
// token goes into an environment variable and a URL: a file that was
// tampered with must not send it somewhere else.
func readProxyInfo(path string) (proxyInfo, error) {
	var info proxyInfo
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return info, ErrNoProxy
		case errors.Is(err, syscall.ELOOP):
			return info, fmt.Errorf("proxy info %s: %w", path, ErrBadRunFile)
		}
		return info, fmt.Errorf("open proxy info: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err == nil {
		err = checkPrivate(fi, 0o077)
	}
	if err == nil && !fi.Mode().IsRegular() {
		err = ErrBadRunFile
	}
	if err != nil {
		return info, fmt.Errorf("proxy info %s: %w", path, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRunFileLen+1))
	if err != nil || len(raw) > maxRunFileLen {
		return info, fmt.Errorf("proxy info %s: %w", path, ErrBadRunFile)
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return info, fmt.Errorf("proxy info %s: %w", path, ErrBadRunFile)
	}
	if err := info.validate(filepath.Dir(path)); err != nil {
		return proxyInfo{}, fmt.Errorf("proxy info %s: %w", path, err)
	}
	return info, nil
}

// validate checks every field. The address has to be a loopback IP literal,
// so the token can't leave the machine, and the CA has to be the file next
// to proxy.json.
func (i proxyInfo) validate(dir string) error {
	ap, err := netip.ParseAddrPort(i.Addr)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return fmt.Errorf("%w: address is not a loopback IP and port", ErrBadRunFile)
	}
	if len(i.Token) < minRunTokenLen || len(i.Token) > 128 {
		return fmt.Errorf("%w: token has an unexpected length", ErrBadRunFile)
	}
	for _, c := range i.Token {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return fmt.Errorf("%w: token has unexpected characters", ErrBadRunFile)
		}
	}
	if i.CA != filepath.Join(dir, caFileName) {
		return fmt.Errorf("%w: ca is not next to the proxy info", ErrBadRunFile)
	}
	return nil
}

// readCA reads the proxy's certificate and checks that it is PEM with
// certificates and nothing else.
func readCA(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open ca: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err == nil {
		err = checkPrivate(fi, 0o077)
	}
	if err == nil && !fi.Mode().IsRegular() {
		err = ErrBadRunFile
	}
	if err != nil {
		return nil, fmt.Errorf("ca %s: %w", path, err)
	}
	pem, err := io.ReadAll(io.LimitReader(f, maxRunFileLen+1))
	if err != nil || len(pem) > maxRunFileLen || !x509.NewCertPool().AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ca %s: %w", path, ErrBadRunFile)
	}
	return pem, nil
}

// checkProxyClosed fails with ErrProxyOpen if a proxy answers. It keeps its
// own copy of the vault and of what to redact, so a change saved now would
// not reach it: it would go on sending the old value and leave the new one
// unredacted. Info left by a dead proxy doesn't count, and without a runtime
// dir no proxy can run.
func checkProxyClosed() error {
	path, err := runFilePath()
	if err != nil {
		return nil
	}
	info, err := readProxyInfo(path)
	switch {
	case errors.Is(err, ErrNoProxy):
		return nil
	case err != nil:
		return err
	case info.alive():
		return ErrProxyOpen
	}
	return nil
}

// alive says whether something accepts connections at addr.
func (i proxyInfo) alive() bool {
	c, err := net.DialTimeout("tcp", i.Addr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// withProxyClosed runs save, the vault's, after checkProxyClosed, and keeps
// a proxy from starting until it returns. A proxy reads the vault before its
// info exists, so the check alone could miss one that would keep the copy
// from before the save.
func withProxyClosed(save func() error) error {
	path, err := runFilePath()
	if err != nil {
		return save() // no proxy can run
	}
	release, err := lockRunDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer release()
	if err := checkProxyClosed(); err != nil {
		return err
	}
	return save()
}

// checkCanSave is a command's check before the passphrase. It also takes the
// lock and lets go: a proxy that is starting, or a runtime dir that can't be
// locked, shows before the human types, not after.
func checkCanSave() error {
	return withProxyClosed(func() error { return nil })
}

// lockRunDir takes the runtime dir's lock, held by a proxy from before it
// reads the vault until its info is written, and by a command from its last
// check until it saved. It doesn't wait: a proxy holds it while the human
// types the passphrase.
func lockRunDir(dir string) (release func(), err error) {
	d, err := openPrivateDir(dir)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrVaultBusy
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return func() { d.Close() }, nil
}

// privateDir makes dir, 0700, and checks that it is the user's, that it is
// not a link and that nobody else can read or write in it.
func privateDir(dir string) error {
	d, err := openPrivateDir(dir)
	if err != nil {
		return err
	}
	return d.Close()
}

// openPrivateDir is privateDir that returns the directory open.
func openPrivateDir(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not a plain directory", ErrInsecureRunDir, dir)
	}
	fi, err := d.Stat()
	if err == nil {
		err = checkPrivate(fi, 0o077)
	}
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return d, nil
}

// checkPrivate wants fi owned by the current user, with none of the
// forbidden permission bits.
func checkPrivate(fi os.FileInfo, forbidden os.FileMode) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() || fi.Mode().Perm()&forbidden != 0 {
		return ErrInsecureRunDir
	}
	return nil
}
