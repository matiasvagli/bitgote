//go:build linux && bitgote_ptyprobe

package main

import (
	"context"
	"fmt"
	"io"
	"sync"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/tty"
	"golang.org/x/sys/unix"
)

type approver struct {
	mu       sync.Mutex
	console  *console
	terminal *tty.Terminal
}

func (a *approver) ApproveSecret(ctx context.Context, p proxy.SecretPrompt) (proxy.Answer, error) {
	return a.ask(ctx, fmt.Sprintf("¿Usar %s en %s %s%s? [s]í / [n]o: ", p.Ref, p.Method, p.Host, p.Path))
}

func (a *approver) ApproveHost(ctx context.Context, host string) (proxy.Answer, error) {
	return a.ask(ctx, fmt.Sprintf("¿Conectar a %s? [s]í / [n]o: ", host))
}

func (a *approver) ApproveImport(context.Context, proxy.ImportPrompt) (proxy.Answer, error) {
	return proxy.AnswerNo, fmt.Errorf("imports not available in probe")
}

func (a *approver) ask(ctx context.Context, question string) (proxy.Answer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	resume, err := a.console.pause(ctx)
	if err != nil {
		return proxy.AnswerNo, err
	}
	defer resume()
	// Cancel a possibly incomplete terminal escape and disable the input
	// modes that could make terminal-generated reports look like an answer.
	_, err = io.WriteString(a.console.out, "\x18\x1b\\\x1b[0m\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?25h\r\n[BITGOTE CONTROL — PRUEBA]\r\n")
	if err != nil {
		return proxy.AnswerNo, err
	}
	choice, err := a.terminal.Approve(ctx, question)
	if _, werr := io.WriteString(a.console.out, "\r\n[BITGOTE FIN]\r\n"); werr != nil && err == nil {
		err = werr
	}
	// Only the foreground group of the agent's separate PTY is signaled.
	// Real clients still need manual verification of their redraw behavior.
	fd, gerr := fileFD(a.console.agent)
	if gerr != nil {
		return proxy.AnswerNo, gerr
	}
	pgid, gerr := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if gerr != nil {
		return proxy.AnswerNo, gerr
	}
	if pgid <= 0 || pgid == syscall.Getpgrp() {
		return proxy.AnswerNo, fmt.Errorf("agent terminal is not separate")
	}
	if serr := syscall.Kill(-pgid, syscall.SIGWINCH); serr != nil && err == nil {
		err = serr
	}
	if err != nil || choice != tty.ChoiceOnce {
		return proxy.AnswerNo, err
	}
	return proxy.AnswerOnce, nil
}
