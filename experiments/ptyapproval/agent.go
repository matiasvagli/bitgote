//go:build linux && bitgote_ptyprobe

package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

// The synthetic agent keeps reading its own /dev/tty while a worker asks
// the proxy for a secret. Approval keystrokes must never reach this reader.
func runChild() error {
	b, err := startBridge()
	if err != nil {
		return err
	}
	defer b.close()
	t, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer t.Close()
	fd, err := fileFD(t)
	if err != nil {
		return err
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, old)
	var out sync.Mutex
	show := func(s string) { out.Lock(); defer out.Unlock(); fmt.Fprint(t, s) }
	resizes := make(chan os.Signal, 1)
	signal.Notify(resizes, syscall.SIGWINCH)
	defer signal.Stop(resizes)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-resizes:
				show("\r\nREDIBUJADO\r\n")
			case <-done:
				return
			}
		}
	}()
	show("\r\nAGENTE-LISTO — p: pedir; q: salir\r\n")
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		var key [1]byte
		if _, err := io.ReadFull(t, key[:]); err != nil {
			return err
		}
		switch key[0] {
		case 'q':
			return nil
		case 'p':
			workers.Add(1)
			go func() {
				defer workers.Done()
				noisy := make(chan struct{})
				noisyDone := make(chan struct{})
				go func() {
					defer close(noisyDone)
					tick := time.NewTicker(10 * time.Millisecond)
					defer tick.Stop()
					for {
						select {
						case <-tick.C:
							show("SALIDA-NO-CONFIABLE\r\n")
						case <-noisy:
							return
						}
					}
				}()
				status, body, err := fixtureRequest(b.listener.Addr().String())
				close(noisy)
				<-noisyDone
				if err != nil {
					show("\r\nPETICION-FALLO\r\n")
					return
				}
				show(fmt.Sprintf("\r\nRESPUESTA:%d %s\r\n", status, body))
			}()
		default:
			show(fmt.Sprintf("\r\nTECLA:%02x\r\n", key[0]))
		}
	}
}

func fixtureRequest(addr string) (int, string, error) {
	cert, err := os.ReadFile("/run/bitgote/ca.pem")
	if err != nil {
		return 0, "", err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return 0, "", fmt.Errorf("invalid fixture ca")
	}
	proxyURL := &url.URL{Scheme: "http", Host: addr, User: url.UserPassword("bitgote", os.Getenv("BITGOTE_PROBE_PROXY_TOKEN"))}
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	r, err := http.NewRequest(http.MethodPost, os.Getenv("BITGOTE_PROBE_TARGET"), nil)
	if err != nil {
		return 0, "", err
	}
	r.Header.Set("X-Api-Key", "{{bitgote:ptyprobe/test/TOKEN}}")
	resp, err := client.Do(r)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(body), err
}
