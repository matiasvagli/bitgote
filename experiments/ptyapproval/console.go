//go:build linux && bitgote_ptyprobe

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type handoff struct {
	ack    chan struct{}
	resume chan struct{}
}

// console has one pump. A pause is acknowledged only after it stops reading
// the human's terminal and stops forwarding any untrusted agent output.
// No goroutine keeps a pending read on the terminal during an approval.
type console struct {
	human, agent *os.File
	out          io.Writer
	handoffs     chan handoff
	done         chan struct{}
}

func newConsole(human, agent *os.File, out io.Writer) *console {
	return &console{human: human, agent: agent, out: out, handoffs: make(chan handoff), done: make(chan struct{})}
}

func (c *console) pause(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := handoff{ack: make(chan struct{}), resume: make(chan struct{})}
	select {
	case c.handoffs <- h:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, io.ErrClosedPipe
	}
	var once sync.Once
	resume := func() { once.Do(func() { close(h.resume) }) }
	select {
	case <-h.ack:
		return resume, nil
	case <-ctx.Done():
		resume()
		return nil, ctx.Err()
	case <-c.done:
		resume()
		return nil, io.ErrClosedPipe
	}
}

func (c *console) pump(ctx context.Context) error {
	defer close(c.done)
	humanFD, err := fileFD(c.human)
	if err != nil {
		return err
	}
	agentFD, err := fileFD(c.agent)
	if err != nil {
		return err
	}
	fds := []unix.PollFd{
		{Fd: int32(humanFD), Events: unix.POLLIN},
		{Fd: int32(agentFD), Events: unix.POLLIN},
	}
	buf := make([]byte, 4096)
	defer clear(buf)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case h := <-c.handoffs:
			close(h.ack)
			select {
			case <-h.resume:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		default:
		}
		if _, err := unix.Poll(fds, 20); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		for i, fd := range fds {
			if fd.Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
				return io.ErrClosedPipe
			}
			if fd.Revents&unix.POLLIN == 0 {
				if fd.Revents&unix.POLLHUP != 0 {
					return io.EOF
				}
				continue
			}
			src, dst := c.human, io.Writer(c.agent)
			if i == 1 {
				src, dst = c.agent, c.out
			}
			n, err := src.Read(buf)
			if err != nil {
				return err
			}
			// An agent that stops reading must not leave the pump blocked
			// forever and prevent it from handing the terminal to BitGoTe.
			if file, ok := dst.(*os.File); ok {
				if err := file.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
					return err
				}
			}
			written, err := dst.Write(buf[:n])
			if file, ok := dst.(*os.File); ok {
				if clearErr := file.SetWriteDeadline(time.Time{}); clearErr != nil && err == nil {
					err = clearErr
				}
			}
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			clear(buf[:n])
		}
	}
}
