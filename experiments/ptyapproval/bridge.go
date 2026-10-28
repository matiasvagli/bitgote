//go:build linux && bitgote_ptyprobe

package main

import (
	"io"
	"net"
	"sync"
)

type bridge struct {
	listener    net.Listener
	mu          sync.Mutex
	connections map[net.Conn]bool
	closed      bool
	wg          sync.WaitGroup
}

func startBridge() (*bridge, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &bridge{listener: l, connections: make(map[net.Conn]bool)}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			if b.closed {
				b.mu.Unlock()
				c.Close()
				return
			}
			b.connections[c] = true
			b.wg.Add(1)
			b.mu.Unlock()
			go b.forward(c)
		}
	}()
	return b, nil
}

func (b *bridge) forward(c net.Conn) {
	defer b.wg.Done()
	defer c.Close()
	defer func() { b.mu.Lock(); delete(b.connections, c); b.mu.Unlock() }()
	u, err := net.Dial("unix", "/run/bitgote/proxy.sock")
	if err != nil {
		return
	}
	defer u.Close()
	var once sync.Once
	closeBoth := func() { c.Close(); u.Close() }
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(u, c); once.Do(closeBoth) }()
	io.Copy(c, u)
	once.Do(closeBoth)
	<-done
}

func (b *bridge) close() {
	b.mu.Lock()
	b.closed = true
	b.listener.Close()
	for c := range b.connections {
		c.Close()
	}
	b.mu.Unlock()
	b.wg.Wait()
}
