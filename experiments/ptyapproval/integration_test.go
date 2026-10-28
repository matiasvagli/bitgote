//go:build linux && bitgote_ptyprobe

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test owns the outer PTY; the probe opens that controlling terminal
// through internal/tty. Its synthetic agent gets a second, distinct PTY.
func TestProbeProcess(t *testing.T) {
	if os.Getenv("BITGOTE_PTY_PROBE_HELPER") != "1" {
		return
	}
	if os.Getenv("BITGOTE_PTY_PROBE_CHILD") == "1" {
		if err := runChild(); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	if err := runProbe([]byte("fixture-passphrase-only")); err != nil {
		os.Stderr.WriteString("probe failed: " + err.Error() + "\n")
		os.Exit(2)
	}
	os.Exit(0)
}

func TestApprovalThroughRealProxyAndUnixBridge(t *testing.T) {
	for _, tc := range []struct {
		name, answer, status, hits string
	}{
		{"allow", "s\r", "RESPUESTA:200", "UPSTREAM:1"},
		{"deny", "n\r", "RESPUESTA:403", "UPSTREAM:0"},
		{"cancel", "\x03", "RESPUESTA:403", "UPSTREAM:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, slave, err := openPTY()
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			defer slave.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestProbeProcess$")
			cmd.Env = append(os.Environ(), "BITGOTE_PTY_PROBE_HELPER=1")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := make(chan error, 1)
			go func() { waited <- cmd.Wait() }()
			finished := false
			defer func() {
				if !finished {
					cmd.Process.Kill()
					<-waited
				}
			}()
			output := new(capture)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := master.Read(buf)
					output.Write(buf[:n])
					if err != nil {
						return
					}
				}
			}()
			waitFor := func(s string) {
				t.Helper()
				limit := time.Now().Add(8 * time.Second)
				for !strings.Contains(output.String(), s) {
					if time.Now().After(limit) {
						t.Fatalf("waiting for %q; output: %s", s, output.String())
					}
					time.Sleep(time.Millisecond)
				}
			}
			waitFor("AGENTE-LISTO")
			master.WriteString("p")
			waitFor("[s]í / [n]o:")
			master.WriteString(tc.answer)
			waitFor(tc.status)
			waitFor("REDIBUJADO")
			master.WriteString("z")
			waitFor("TECLA:7a")
			master.WriteString("q")
			err = <-waited
			finished = true
			if err != nil {
				t.Fatalf("probe process: %v; output: %s", err, output.String())
			}
			waitFor(tc.hits)
			got := output.String()
			start, end := strings.Index(got, "[BITGOTE CONTROL"), strings.Index(got, "[BITGOTE FIN]")
			if start < 0 || end <= start || strings.Contains(got[start:end], "SALIDA-NO-CONFIABLE") {
				t.Fatal("untrusted output contaminated the approval screen")
			}
			if !strings.Contains(got, tc.hits) {
				t.Fatalf("upstream count missing: %s", got)
			}
			if strings.Contains(got, "TECLA:73") || strings.Contains(got, "TECLA:6e") || strings.Contains(got, fixtureValue) {
				t.Fatal("approval key or fixture secret reached agent output")
			}
			if tc.name == "allow" && !strings.Contains(got, "[BITGOTE:REDACTED]") {
				t.Fatal("real proxy did not redact upstream response")
			}
		})
	}
}
