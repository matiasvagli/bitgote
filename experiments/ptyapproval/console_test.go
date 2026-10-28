//go:build linux && bitgote_ptyprobe

package main

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/term"
)

type capture struct {
	mu sync.Mutex
	b  strings.Builder
}

func (c *capture) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(b)
}

func (c *capture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

func testPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	m, s, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := fileFD(s)
	if err != nil {
		t.Fatal(err)
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { term.Restore(fd, old); s.Close(); m.Close() })
	return m, s
}

func await(t *testing.T, check func() bool) {
	t.Helper()
	limit := time.Now().Add(5 * time.Second)
	for !check() {
		if time.Now().After(limit) {
			t.Fatal("timed out waiting for probe")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestConsolePauseOwnsBothDirections(t *testing.T) {
	human, outer := testPTY(t)
	inner, agent := testPTY(t)
	out := new(capture)
	console := newConsole(outer, inner, out)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- console.pump(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	if _, err := agent.WriteString("BEFORE"); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return strings.Contains(out.String(), "BEFORE") })
	resume, err := console.pause(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer resume()
	if _, err := agent.WriteString("UNTRUSTED"); err != nil {
		t.Fatal(err)
	}
	if _, err := human.WriteString("s\r"); err != nil {
		t.Fatal(err)
	}
	// An approval reader, in the real probe internal/tty, exclusively owns
	// the outer terminal after pause has acknowledged the hand-off.
	answer := make([]byte, 2)
	if err := outer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(outer, answer); err != nil || string(answer) != "s\r" {
		t.Fatalf("approval input = %q, %v", answer, err)
	}
	if err := outer.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "UNTRUSTED") {
		t.Fatal("agent output reached the approval screen")
	}
	if err := agent.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := agent.Read(make([]byte, 8)); n != 0 || !os.IsTimeout(err) {
		t.Fatalf("agent received approval input: n=%d err=%v", n, err)
	}
	if err := agent.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	resume()
	await(t, func() bool { return strings.Contains(out.String(), "UNTRUSTED") })
	if _, err := human.WriteString("z"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	if err := agent.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(agent, b); err != nil || string(b) != "z" {
		t.Fatalf("resumed input = %q, %v", b, err)
	}
}

func TestConsoleCanceledPauseDoesNotHang(t *testing.T) {
	_, outer := testPTY(t)
	inner, _ := testPTY(t)
	c := newConsole(outer, inner, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.pause(ctx); err == nil {
		t.Fatal("canceled pause succeeded")
	}
}

func TestConsoleUnresponsiveAgentCannotBlockHandoffForever(t *testing.T) {
	human, outer := testPTY(t)
	inner, _ := testPTY(t) // The agent intentionally never reads its terminal.
	c := newConsole(outer, inner, io.Discard)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.pump(ctx) }()
	written := make(chan struct{})
	go func() { defer close(written); human.Write(make([]byte, 1<<20)) }()
	defer func() { human.Close(); <-written }()
	select {
	case err := <-done:
		if !os.IsTimeout(err) {
			t.Fatalf("unresponsive agent ended pump with %v, want bounded write timeout", err)
		}
	case <-ctx.Done():
		t.Fatal("agent blocked the console indefinitely")
	}
}
