// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package serverupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"feuerwache.local/monitor/internal/updates"
)

type supervisor struct {
	root, dir, base string
	out             io.Writer
	launch          func(context.Context, string, func()) error
}

// Run keeps the installed executable as the offline fallback. Both the base
// server and child processes must have exited before a successor can start.
func Run(ctx context.Context, root, baseVersion string, out io.Writer, ready func(), runBase func(context.Context, func()) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !updates.ValidVersion(baseVersion) {
		fmt.Fprintln(out, "Server-Updates deaktiviert. Installierte Versionsnummer prüfen.")
		return runBase(ctx, ready)
	}
	dir, err := updateDir(root)
	if err != nil {
		fmt.Fprintln(out, "Server-Updates deaktiviert. Datenordner und Zugriffsrechte prüfen.")
		return runBase(ctx, ready)
	}
	s := supervisor{root: root, dir: dir, base: baseVersion, out: out}
	s.launch = s.child
	return s.run(ctx, ready, runBase)
}

func (s *supervisor) result(message string) {
	if err := writeAtomic(filepath.Join(s.dir, "result.txt"), []byte(message+"\n")); err != nil {
		fmt.Fprintln(s.out, "Ergebnis des Server-Updates konnte nicht gespeichert werden.")
	}
}

func (s *supervisor) discard(r Release) {
	if path := binaryPath(s.dir, r.Version); path != "" {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			os.Remove(path)
		}
	}
}

// A manual installation at or above the active version supersedes both
// records. A rollback must never replace it with an older release.
func (s *supervisor) current() (Release, error) {
	active, err := readRelease(filepath.Join(s.dir, "active.json"))
	if errors.Is(err, os.ErrNotExist) {
		if _, prevErr := os.Lstat(filepath.Join(s.dir, "previous.json")); errors.Is(prevErr, os.ErrNotExist) {
			return Release{}, nil
		}
	}
	if err == nil && newer(s.base, active.Version) && verifyBinary(binaryPath(s.dir, active.Version), active) == nil {
		return active, nil
	}
	return s.rollback(active)
}

// Publishing a successor can leave duplicate records after a power cut.
// Only a strictly older, verified predecessor is eligible for rollback.
func (s *supervisor) rollback(active Release) (Release, error) {
	current := filepath.Join(s.dir, "active.json")
	previous := filepath.Join(s.dir, "previous.json")
	r, err := readRelease(previous)
	if err == nil && newer(s.base, r.Version) && (active.Version == "" || newer(r.Version, active.Version)) &&
		verifyBinary(binaryPath(s.dir, r.Version), r) == nil {
		if err := os.Rename(previous, current); err != nil {
			return Release{}, err
		}
		s.discard(active)
		s.result("Server-Update fehlgeschlagen. Rückkehr zu " + r.Version + ".")
		return r, nil
	}
	for _, path := range []string{previous, current} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Release{}, err
		}
	}
	s.discard(active)
	s.discard(r)
	if active.Version != "" && !newer(s.base, active.Version) {
		s.result("Die installierte Version " + s.base + " ersetzt das bisherige Server-Update.")
	} else {
		s.result("Server-Update fehlgeschlagen. Rückkehr zur installierten Version " + s.base + ".")
	}
	return Release{}, nil
}

// The signed pending file becomes the active record in one rename. Publishing
// the predecessor first leaves the current selection intact on write failure.
func (s *supervisor) activate(active Release) (Release, bool) {
	pending := filepath.Join(s.dir, "pending.json")
	r, err := readRelease(pending)
	if errors.Is(err, os.ErrNotExist) {
		return active, false
	}
	previous := filepath.Join(s.dir, "previous.json")
	old, _ := readRelease(previous)
	if err != nil || !newer(s.base, r.Version) || (active.Version != "" && !newer(active.Version, r.Version)) ||
		verifyBinary(binaryPath(s.dir, r.Version), r) != nil {
		os.Remove(pending)
		if r.Version != active.Version && r.Version != old.Version {
			s.discard(r)
		}
		s.result("Server-Update verworfen. Version, Signatur oder Programmdatei ungültig.")
		return active, false
	}
	if active.Version != "" {
		var data []byte
		data, err = json.Marshal(active)
		if err == nil {
			err = writeAtomic(previous, data)
		}
	} else if err = os.Remove(previous); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		err = os.Rename(pending, filepath.Join(s.dir, "active.json"))
	}
	if err != nil {
		os.Remove(pending)
		s.result("Server-Update konnte nicht aktiviert werden. Zugriffsrechte prüfen.")
		return active, false
	}
	if old.Version != active.Version && old.Version != r.Version {
		s.discard(old)
	}
	s.result("Server-Update auf " + r.Version + " übernommen.")
	return r, true
}

func (s *supervisor) run(ctx context.Context, ready func(), runBase func(context.Context, func()) error) error {
	ready = sync.OnceFunc(ready)
	for ctx.Err() == nil {
		active, err := s.current()
		if err != nil {
			return runBase(ctx, ready)
		}
		active, changed := s.activate(active)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		started := false
		if active.Version == "" {
			err = runBase(ctx, ready)
		} else {
			err = s.launch(ctx, binaryPath(s.dir, active.Version), func() {
				started = true
				if changed {
					s.result("Server-Update auf " + active.Version + " erfolgreich.")
				}
				ready()
			})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Only a requested handover can cause a normal exit of a worker.
		handover := started && err == nil
		if active.Version == "" {
			handover = err == nil || errors.Is(err, context.Canceled)
		}
		if pending, statErr := os.Lstat(filepath.Join(s.dir, "pending.json")); handover && statErr == nil && pending.Mode().IsRegular() {
			continue
		}
		if active.Version == "" {
			return err
		}
		if _, err := s.rollback(active); err != nil {
			return runBase(ctx, ready)
		}
	}
	return ctx.Err()
}

func (s *supervisor) child(ctx context.Context, path string, ready func()) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// Preserve the base service environment, including site-specific LDAP
	// and Keycloak credential variable names. Never pass secrets in argv.
	cmd := exec.CommandContext(ctx, path, "_updated-server", s.root)
	cmd.Dir = s.root
	if runtime.GOOS != "windows" {
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	}
	cmd.WaitDelay = 10 * time.Second
	timer := time.AfterFunc(time.Minute, stop)
	defer timer.Stop()
	cmd.Stdout = &readyMarker{stop: stop, signal: func() {
		if timer.Stop() && ctx.Err() == nil {
			ready()
		}
	}}
	cmd.Stderr = s.out
	return cmd.Run()
}

// Stdout is reserved for exactly one bounded readiness marker. Logs use stderr.
type readyMarker struct {
	n            int
	stop, signal func()
}

func (m *readyMarker) Write(data []byte) (int, error) {
	const marker = "ARGUSWACHT_READY\n"
	if !strings.HasPrefix(marker[m.n:], string(data)) {
		m.stop()
		return 0, errors.New("Ungültige Startmeldung der Zentrale")
	}
	m.n += len(data)
	if m.n == len(marker) && len(data) > 0 {
		m.signal()
	}
	return len(data), nil
}
