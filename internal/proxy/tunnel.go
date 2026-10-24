package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// extECH is the encrypted_client_hello extension.
const extECH = 0xfe0d

var errHelloRead = errors.New("hello read")

// helloReader keeps every byte the TLS server reads and writes nothing, so
// the client never sees the proxy's side of the handshake.
type helloReader struct {
	net.Conn
	r   io.Reader
	buf bytes.Buffer
}

func (h *helloReader) Read(b []byte) (int, error) {
	n, err := h.r.Read(b)
	h.buf.Write(b[:n])
	return n, err
}

func (h *helloReader) Write([]byte) (int, error) { return 0, errHelloRead }

// peekHello reads the client's ClientHello from r without answering it. It
// returns every byte it read, which have to be sent on to the server, and
// the parsed hello.
func peekHello(c net.Conn, r io.Reader) ([]byte, *tls.ClientHelloInfo, error) {
	hr := &helloReader{Conn: c, r: r}
	var info *tls.ClientHelloInfo
	cfg := &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		info = h
		return nil, errHelloRead
	}}
	_ = tls.Server(hr, cfg).Handshake()
	if info == nil {
		return nil, nil, ErrNoClientHello
	}
	return hr.buf.Bytes(), info, nil
}

// checkHello requires the hello to name host, the host of the CONNECT, so
// a tunnel to an allowed host can't carry a connection meant for another
// one on the same server. With an IP literal there must be no name at all.
// Errors never echo the name the client sent.
func checkHello(h *tls.ClientHelloInfo, host string) error {
	if slices.Contains(h.Extensions, extECH) {
		return ErrECH
	}
	name, _, err := splitHost(host)
	if err != nil {
		return err
	}
	if _, err := netip.ParseAddr(name); err == nil {
		if h.ServerName != "" {
			return ErrSNIMismatch
		}
		return nil
	}
	// The ASCII check goes before lowering, as in policy.
	if !isASCII(h.ServerName) || strings.TrimSuffix(strings.ToLower(h.ServerName), ".") != name {
		return ErrSNIMismatch
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// splice copies bytes both ways and closes both connections as soon as
// either side is done.
func splice(client net.Conn, fromClient io.Reader, up net.Conn) {
	var once sync.Once
	closeBoth := func() {
		client.Close()
		up.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, fromClient)
		once.Do(closeBoth)
	}()
	_, _ = io.Copy(client, up)
	once.Do(closeBoth)
	<-done
}
