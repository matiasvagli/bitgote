package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/isolate"
)

func init() {
	commands = append(commands, command{
		name: readProbeCommand, args: "<ruta absoluta>", hidden: true,
		help: "uso interno de run: prueba como el agente si puede leer un archivo",
		run:  runProbeRead,
	})
}

const readProbeCommand = "probe-read"

// What the read probe exits with. None is a code that bitgote, sudo or the
// firewall probe end with, so any other end is not an answer.
const (
	readProbeReadable = 4
	readProbeDenied   = 5
	readProbeMissing  = 6
)

// runProbeRead runs as the agent: it opens the path the way a read would,
// following links, closes it without reading and says how it went with its
// exit code. The kernel decides, ACLs included: the mode bits seen from
// outside don't tell.
func runProbeRead(_ *app, args []string) error {
	rest, err := parseFlags(readProbeCommand, args, 1, 1, nil)
	if err != nil {
		return err
	}
	path := rest[0]
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%w: probe path is not absolute and clean", ErrUsage)
	}
	// O_NONBLOCK keeps a fifo from blocking the open, O_NOCTTY a terminal
	// from becoming the probe's.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	switch {
	case err == nil:
		f.Close()
		return ExitError{Code: readProbeReadable}
	case errors.Is(err, fs.ErrPermission):
		return ExitError{Code: readProbeDenied}
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return ExitError{Code: readProbeMissing}
	}
	return fmt.Errorf("probe: %w", err)
}

// checkImportedFiles checks the .env files import-env noted. A list that
// can't be read stops run: checking fewer files would let one through.
func (a *app) checkImportedFiles() error {
	files, err := importedEnvFiles()
	if err != nil {
		return err
	}
	return a.checkEnvFiles(files)
}

// checkEnvFiles asks, as the agent, whether it can read each of files. Only
// "denied" and "missing" are fine: a file the agent reads hands it every value
// in it, and a probe that can't tell stops run too.
func (a *app) checkEnvFiles(files []string) error {
	if len(files) == 0 {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("%w: find bitgote: %w", ErrEnvFileUnchecked, err)
	}
	for _, path := range files {
		launch, err := isolate.NewLaunch(isolate.SudoPath, isolate.AgentUser, probeEnv,
			[]string{self, readProbeCommand, path})
		if err != nil {
			return fmt.Errorf("probe launch: %w", err)
		}
		switch code, why := a.runProbe(launch); code {
		case readProbeDenied, readProbeMissing:
		case readProbeReadable:
			return fmt.Errorf("%w: %s", ErrEnvFileReadable, path)
		default:
			return fmt.Errorf("%w: %s: %s", ErrEnvFileUnchecked, path, why)
		}
	}
	return nil
}
