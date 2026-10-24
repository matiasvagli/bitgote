package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheckHello(t *testing.T) {
	tests := []struct {
		name string
		host string
		sni  string
		ext  []uint16
		want error
	}{
		{name: "same name", host: "example.com", sni: "example.com"},
		{name: "case and trailing dot", host: "example.com", sni: "Example.COM."},
		{name: "host with port", host: "example.com:8443", sni: "example.com"},
		{name: "other extensions", host: "example.com", sni: "example.com", ext: []uint16{0, 10, 0xff01}},
		{name: "ip host without sni", host: "127.0.0.1:8443"},
		{name: "other name", host: "example.com", sni: "other.example.com", want: ErrSNIMismatch},
		{name: "longer name", host: "example.com", sni: "example.com.evil.com", want: ErrSNIMismatch},
		{name: "no sni", host: "example.com", want: ErrSNIMismatch},
		// strings.ToLower turns the Kelvin sign into an ASCII k.
		{name: "non-ascii lookalike", host: "kubernetes.io", sni: "Kubernetes.io", want: ErrSNIMismatch},
		{name: "ip host with ip sni", host: "127.0.0.1:8443", sni: "127.0.0.1", want: ErrSNIMismatch},
		{name: "ip host with name sni", host: "127.0.0.1:8443", sni: "example.com", want: ErrSNIMismatch},
		// With ECH the real server name is encrypted: the one in the clear
		// says nothing about where the connection goes.
		{name: "ech", host: "example.com", sni: "example.com", ext: []uint16{0, 0xfe0d}, want: ErrECH},
		{name: "ech to ip", host: "127.0.0.1:8443", ext: []uint16{0xfe0d}, want: ErrECH},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkHello(&tls.ClientHelloInfo{ServerName: tt.sni, Extensions: tt.ext}, tt.host)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("checkHello = %v, want %v", err, tt.want)
			}
			if err != nil && tt.sni != "" && bytes.Contains([]byte(err.Error()), []byte(tt.sni)) {
				t.Errorf("error %q echoes the sni", err)
			}
		})
	}
}

// recordConn keeps a copy of everything written to it.
type recordConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func TestPeekHello(t *testing.T) {
	client, server := net.Pipe()
	rec := &recordConn{Conn: client}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tls.Client(rec, &tls.Config{ServerName: "example.com"}).Handshake()
	}()

	raw, info, err := peekHello(server, server)
	server.Close()
	<-done
	if err != nil {
		t.Fatalf("peekHello: %v", err)
	}
	if info.ServerName != "example.com" {
		t.Errorf("ServerName = %q, want example.com", info.ServerName)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !bytes.Equal(raw, rec.written.Bytes()) {
		t.Errorf("peekHello returned %d bytes, the client wrote %d", len(raw), rec.written.Len())
	}
	if len(raw) < 6 || raw[0] != 0x16 {
		t.Errorf("raw does not start with a tls handshake record")
	}
}

func TestSplice(t *testing.T) {
	tests := []struct {
		name        string
		upstreamEnd bool // the upstream closes first, else the client
	}{
		{name: "client ends"},
		{name: "upstream ends", upstreamEnd: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, proxyIn := net.Pipe()
			proxyOut, upstream := net.Pipe()
			deadline := time.Now().Add(5 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = upstream.SetDeadline(deadline)
			// What the proxy already read past the hello comes first.
			fromClient := io.MultiReader(strings.NewReader("hello "), proxyIn)
			done := make(chan struct{})
			go func() {
				defer close(done)
				splice(proxyIn, fromClient, proxyOut)
			}()

			go func() { _, _ = io.WriteString(client, "hola") }()
			b := make([]byte, len("hello hola"))
			if _, err := io.ReadFull(upstream, b); err != nil || string(b) != "hello hola" {
				t.Fatalf("upstream read %q, %v", b, err)
			}
			go func() { _, _ = io.WriteString(upstream, "chau") }()
			b = make([]byte, len("chau"))
			if _, err := io.ReadFull(client, b); err != nil || string(b) != "chau" {
				t.Fatalf("client read %q, %v", b, err)
			}

			closed, other := client, upstream
			if tt.upstreamEnd {
				closed, other = upstream, client
			}
			closed.Close()
			if _, err := other.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("other side read = %v, want EOF", err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("splice did not return")
			}
			other.Close()
		})
	}
}

func TestPeekHelloNotTLS(t *testing.T) {
	tests := []struct {
		name string
		send string
	}{
		{name: "http", send: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{name: "nothing", send: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			go func() {
				_, _ = io.WriteString(client, tt.send)
				client.Close()
			}()
			_, _, err := peekHello(server, server)
			server.Close()
			if !errors.Is(err, ErrNoClientHello) {
				t.Fatalf("peekHello = %v, want %v", err, ErrNoClientHello)
			}
		})
	}
}
