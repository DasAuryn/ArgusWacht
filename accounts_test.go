// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/users"
)

func testInitialPassword(t *testing.T, root string) string {
	t.Helper()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	const password = "initial-test-password"
	if err := os.WriteFile(filepath.Join(private, "admin-password.txt"), []byte(password+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return password
}

func TestMigrateConsoleOnce(t *testing.T) {
	for _, kind := range []string{"manual", "installed"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "state")
			var installed *installedServer
			const manual = "example-test-password"
			previous := manual
			if kind == "installed" {
				installed = &installedServer{}
				previous = testInitialPassword(t, root)
			}
			t.Setenv("MONITOR_ADMIN_PASSWORD", manual)
			store, err := openAccounts(state, installed)
			if err != nil {
				t.Fatal(err)
			}
			u, err := store.Authenticate("admin", previous)
			if err != nil || u.Role != users.Owner {
				t.Fatal("previous login not migrated", err)
			}
			const next = "new-local-user-password"
			if err := store.ResetPassword(u, next); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			// No fallback to a stale password or an environmental override.
			t.Setenv("MONITOR_ADMIN_PASSWORD", previous)
			store, err = openAccounts(state, installed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Authenticate("admin", previous); err != users.ErrCredentials {
				t.Fatal("old password still accepted", err)
			}
			if _, err := store.Authenticate("admin", next); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(state, "users"), filepath.Join(state, "backup")); err != nil {
				t.Fatal(err)
			}
			if _, err := openAccounts(state, installed); err == nil || exists(filepath.Join(state, "users")) {
				t.Fatal("replaced lost account database")
			}
		})
	}
}

func TestResetPasswordFromTerminal(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	code := testInitialPassword(t, root)
	const old = "chosen-by-the-owner"
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := initializeOwner(filepath.Join(root, "private"), "Einsatzleitung", ""); err != nil {
		t.Fatal(err)
	}
	installed := &installedServer{owner: "Einsatzleitung"}
	live, err := openAccounts(state, installed)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	actor, err := live.ClaimOwner(code, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := live.Apply(actor, users.Change{Operation: "create", Username: "Team", Role: users.Viewer, Password: old}); err != nil {
		t.Fatal(err)
	}
	const next = "new-long-test-password"
	var out bytes.Buffer
	read := func(context.Context, io.Writer) ([]byte, error) { return []byte(next), nil }
	if err := resetPassword(t.Context(), []string{"-state", state, "-user", "team"}, &out, read); err != nil {
		t.Fatal(err)
	}
	if u, err := live.Authenticate("Team", next); err != nil || u.Role != users.Viewer {
		t.Fatal(err)
	}
	if _, err := live.Authenticate("Einsatzleitung", old); err != nil || !exists(filepath.Join(root, "private", "admin-password.txt")) {
		t.Fatal("owner modified by reset of another account", err)
	}
	if err := resetPassword(t.Context(), []string{"-dir", root}, &out, read); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), next) || strings.Contains(out.String(), old) || !strings.Contains(out.String(), actor.Username) {
		t.Fatal("incorrect terminal output")
	}
	if exists(filepath.Join(root, "private", "admin-password.txt")) {
		t.Fatal("obsolete bootstrap password still present")
	}
	if _, err := live.Authenticate(actor.Username, old); !errors.Is(err, users.ErrCredentials) {
		t.Fatal("old login still valid")
	}
	if u, err := live.Authenticate(actor.Username, next); err != nil || u.Version == actor.Version {
		t.Fatal("server did not see live reset", err)
	}
	restarted, err := openAccounts(state, installed)
	if err != nil {
		t.Fatal("bootstrap file still required", err)
	}
	restarted.Close()
}

func TestResetRefusesBadTargetsAndCancelledInput(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	wrong := filepath.Join(root, "unknown")
	t.Setenv("MONITOR_ADMIN_PASSWORD", "manual-test-password")
	if _, err := openAccounts(state, &installedServer{owner: "chief"}); err == nil {
		t.Fatal("silently recreated a missing owner")
	}
	live, err := openAccounts(state, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	for _, args := range [][]string{{"-dir", wrong}, {"-state", wrong}, {"-dir", root, "-state", state}, {"-dir", root, "-user", "absent"}, {"-dir", root, "password"}, {"-password", "secret"}} {
		if err := resetPassword(t.Context(), args, io.Discard, func(context.Context, io.Writer) ([]byte, error) {
			t.Fatal("unexpected password prompt")
			return nil, nil
		}); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if exists(wrong) {
		t.Fatal("unexpected file creation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	err = resetPassword(ctx, []string{"-dir", root}, io.Discard, func(context.Context, io.Writer) ([]byte, error) {
		cancel()
		return []byte("would-be-new-password"), nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := live.Authenticate("admin", "manual-test-password"); err != nil {
		t.Fatal("changed on cancel", err)
	}
	if err := os.WriteFile(filepath.Join(root, "installation.json"), []byte(`{"role":"client","server":"host.example:9443","sources":"native"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := resetPassword(t.Context(), []string{"-dir", root}, io.Discard, nil); err == nil {
		t.Fatal("reset via client installation")
	}
}

func TestSetupForUnchangedInstalledOwner(t *testing.T) {
	for _, changed := range []bool{false, true} {
		root := t.TempDir()
		state := filepath.Join(root, "state")
		if err := os.Mkdir(state, 0700); err != nil {
			t.Fatal(err)
		}
		code := testInitialPassword(t, root)
		const chosen = "my-personal-password"
		password := code
		if changed {
			password = chosen
		}
		previous, err := users.Open(filepath.Join(state, "users"), "admin", password)
		if err != nil {
			t.Fatal(err)
		}
		previous.Close()
		installed := &installedServer{owner: "admin"}
		store, err := openAccounts(state, installed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Authenticate("admin", code); err != users.ErrCredentials {
			t.Fatal("setup code was usable for login", err)
		}
		if changed {
			if _, err := store.ClaimOwner(code, "different-new-password"); err != users.ErrForbidden {
				t.Fatal("setup reopened", err)
			}
		} else if _, err := store.ClaimOwner(code, chosen); err != nil {
			t.Fatal(err)
		}
		store.Close()
		// The root-owned code file may remain after the switch.
		check, err := openAccounts(state, installed)
		if err != nil {
			t.Fatal(err)
		}
		if u, err := check.Authenticate("admin", chosen); err != nil || u.Role != users.Owner {
			t.Fatal("chosen password lost", err)
		}
		if _, err := check.ClaimOwner(code, "different-new-password"); err != users.ErrForbidden {
			t.Fatal("replayed setup after restart", err)
		}
		check.Close()
	}
}

func TestPresetContainerRequiresPasswordChoice(t *testing.T) {
	root := t.TempDir()
	code, err := initializeContainer(root, "192.168.10.8")
	if err != nil {
		t.Fatal(err)
	}
	store, err := openAccounts(filepath.Join(root, "state"), &installedServer{bridge: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if name, err := store.PendingOwner(); err != nil || name != "admin" {
		t.Fatal("no pending owner", err)
	}
	if _, err := store.Authenticate("admin", code); err != users.ErrCredentials {
		t.Fatal("used code as password")
	}
}
