// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package serverupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type supervisorSite struct {
	supervisor
	key ed25519.PrivateKey
	t   *testing.T
}

func testSupervisor(t *testing.T) *supervisorSite {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := publicKey
	publicKey = hex.EncodeToString(pub)
	t.Cleanup(func() { publicKey = old })
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := updateDir(root)
	if err != nil {
		t.Fatal(err)
	}
	return &supervisorSite{supervisor: supervisor{root: root, dir: dir, base: "v1.0.0", out: io.Discard}, key: key, t: t}
}

func (s *supervisorSite) stage(name, version string) Release {
	s.t.Helper()
	path := binaryPath(s.dir, version)
	if err := os.WriteFile(path, []byte("worker "+version), 0700); err != nil {
		s.t.Fatal(err)
	}
	r, err := Sign(path, runtime.GOOS, runtime.GOARCH, version, s.key)
	if err != nil {
		s.t.Fatal(err)
	}
	s.save(name, r)
	return r
}

func (s *supervisorSite) save(name string, r Release) {
	s.t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(s.dir, name+".json"), raw); err != nil {
		s.t.Fatal(err)
	}
}

func (s *supervisorSite) expect(name, version string) {
	s.t.Helper()
	r, err := readRelease(filepath.Join(s.dir, name+".json"))
	if version == "" && errors.Is(err, os.ErrNotExist) {
		return
	}
	if version == "" || err != nil || r.Version != version || verifyBinary(binaryPath(s.dir, version), r) != nil {
		s.t.Fatalf("%s got %s (%v), want %s", name, r.Version, err, version)
	}
}

func TestServerSupervisorHandover(t *testing.T) {
	s := testSupervisor(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	versions := []string{"v1.1.0-rc.2", "v1.1.0", "v1.2.0"}
	var ready, launched, running int
	base := func(_ context.Context, signal func()) error {
		if running != 0 || ready != 0 {
			t.Fatal("duplicate base start")
		}
		running++
		defer func() { running-- }()
		signal()
		s.stage("pending", versions[0])
		return context.Canceled
	}
	s.launch = func(_ context.Context, path string, signal func()) error {
		if running != 0 || launched >= len(versions) || path != binaryPath(s.dir, versions[launched]) {
			t.Fatal("overlapping or incorrect worker", path)
		}
		running++
		defer func() { running-- }()
		launched++
		s.expect("pending", "")
		signal()
		if launched == len(versions) {
			stop()
		} else {
			s.stage("pending", versions[launched])
		}
		return nil
	}
	if err := s.run(ctx, func() { ready++ }, base); !errors.Is(err, context.Canceled) || ready != 1 || launched != 3 || running != 0 {
		t.Fatal("handover failed", err, ready, launched, running)
	}
	s.expect("active", versions[2])
	s.expect("previous", versions[1])
	if _, err := os.Stat(binaryPath(s.dir, versions[0])); !errors.Is(err, os.ErrNotExist) {
		t.Error("superseded binary retained")
	}
	result, err := os.ReadFile(filepath.Join(s.dir, "result.txt"))
	if err != nil || !strings.Contains(string(result), versions[2]) {
		t.Fatal("missing success report", err)
	}
}

func TestServerSupervisorRollback(t *testing.T) {
	for _, mode := range []string{"launch", "after-ready", "no-marker", "signature", "binary", "missing", "predecessor"} {
		t.Run(mode, func(t *testing.T) {
			s := testSupervisor(t)
			old := s.stage("active", "v1.1.0")
			next := s.stage("pending", "v1.2.0")
			invalid := mode == "signature" || mode == "binary" || mode == "missing"
			if invalid {
				s.save("previous", old)
				switch mode {
				case "signature":
					next.Signature[0] ^= 1
					s.save("active", next)
				case "binary":
					if err := os.WriteFile(binaryPath(s.dir, next.Version), []byte("modified"), 0700); err != nil {
						t.Fatal(err)
					}
					s.save("active", next)
				case "missing":
					if err := os.Remove(filepath.Join(s.dir, "active.json")); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(filepath.Join(s.dir, "pending.json")); err != nil {
					t.Fatal(err)
				}
			}
			failed := 0
			for boot := range 2 {
				ctx, stop := context.WithCancel(t.Context())
				var running string
				s.launch = func(_ context.Context, path string, signal func()) error {
					if path == binaryPath(s.dir, next.Version) {
						failed++
						if boot != 0 || failed > 1 || invalid {
							t.Fatal("invalid or failed worker relaunched")
						}
						switch mode {
						case "after-ready":
							signal()
						case "no-marker":
							return nil
						case "predecessor":
							old.Signature[0] ^= 1
							s.save("previous", old)
						}
						return errors.New("startup failure")
					}
					if path != binaryPath(s.dir, old.Version) {
						t.Fatal("wrong fallback path", path)
					}
					running = old.Version
					signal()
					stop()
					return ctx.Err()
				}
				err := s.run(ctx, func() {}, func(_ context.Context, signal func()) error {
					running = s.base
					signal()
					stop()
					return ctx.Err()
				})
				stop()
				want := old.Version
				if mode == "predecessor" {
					want = s.base
				}
				if !errors.Is(err, context.Canceled) || running != want {
					t.Fatal("rollback failed", err, running, want)
				}
				s.expect("pending", "")
				s.expect("previous", "")
			}
			result, err := os.ReadFile(filepath.Join(s.dir, "result.txt"))
			if err != nil || !strings.Contains(string(result), "Rückkehr") {
				t.Fatal("missing rollback report", err)
			}
		})
	}
}

func TestServerSupervisorRejectsPending(t *testing.T) {
	for _, mode := range []string{"equal", "older", "signature", "program", "manual"} {
		t.Run(mode, func(t *testing.T) {
			s := testSupervisor(t)
			active := s.stage("active", "v1.2.0")
			switch mode {
			case "equal":
				s.save("pending", active)
			case "older":
				s.stage("pending", "v1.1.0")
			case "signature":
				r := s.stage("pending", "v1.3.0")
				r.Signature[0] ^= 1
				s.save("pending", r)
			case "program":
				r := s.stage("pending", "v1.3.0")
				if err := os.Remove(binaryPath(s.dir, r.Version)); err != nil {
					t.Fatal(err)
				}
			case "manual":
				s.base = "v2.0.0"
				s.stage("previous", "v1.1.0")
				s.stage("pending", "v1.5.0")
			}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s.launch = func(_ context.Context, path string, _ func()) error {
				if mode == "manual" || path != binaryPath(s.dir, active.Version) {
					t.Fatal("unexpected downgrade or invalid program", path)
				}
				stop() // A system stop before readiness is not a failed update.
				return ctx.Err()
			}
			err := s.run(ctx, func() {}, func(context.Context, func()) error {
				if mode != "manual" {
					t.Fatal("lost installed worker")
				}
				stop()
				return ctx.Err()
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			s.expect("pending", "")
			if mode == "manual" {
				s.expect("active", "")
				s.expect("previous", "")
			} else {
				s.expect("active", active.Version)
			}
		})
	}
}

func TestServerSupervisorReadyMarker(t *testing.T) {
	var ready, stopped int
	w := readyMarker{stop: func() { stopped++ }, signal: func() { ready++ }}
	for _, b := range []string{"ARGUS", "WACHT_READY", "\n", ""} {
		if n, err := w.Write([]byte(b)); err != nil || n != len(b) {
			t.Fatal("split signal rejected", err)
		}
	}
	if _, err := w.Write([]byte("unexpected")); err == nil || ready != 1 || stopped != 1 {
		t.Fatal("unexpected child output accepted")
	}
}

func TestServerSupervisorChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	s := testSupervisor(t)
	var out strings.Builder
	s.out = &out
	path := binaryPath(s.dir, "v1.1.0")
	program := "#!/bin/sh\n[ \"$1\" = _updated-server ] && [ \"$2\" = \"$PWD\" ] || exit 1\necho ARGUSWACHT_READY\necho log >&2\n"
	if err := os.WriteFile(path, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	ready := false
	if err := s.child(t.Context(), path, func() { ready = true }); err != nil || !ready || out.String() != "log\n" {
		t.Fatal("child invocation", err, ready, out.String())
	}
}

func TestServerSupervisorRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	s := testSupervisor(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var out strings.Builder
	var starts, ready int
	err := Run(ctx, s.root, s.base, &out, func() { ready++ }, func(ctx context.Context, signal func()) error {
		starts++
		signal()
		if starts > 1 {
			stop()
			return ctx.Err()
		}
		const version = "v1.1.0"
		path := binaryPath(s.dir, version)
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho boot >&2\necho invalid-marker\n"), 0700); err != nil {
			t.Fatal(err)
		}
		r, err := Sign(path, runtime.GOOS, runtime.GOARCH, version, s.key)
		if err != nil {
			t.Fatal(err)
		}
		s.save("pending", r)
		return nil
	})
	if !errors.Is(err, context.Canceled) || starts != 2 || ready != 1 || out.String() != "boot\n" {
		t.Fatal("unexpected startup result", err, starts, ready, out.String())
	}
	s.expect("pending", "")
	s.expect("active", "")
	s.expect("previous", "")
}
