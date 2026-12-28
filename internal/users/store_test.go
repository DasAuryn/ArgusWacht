// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package users

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	first  = "initial-test-password"
	second = "a-new-local-password"
)

func openTest(t *testing.T, dir, owner, password string) *Store {
	t.Helper()
	s, err := Open(dir, owner, password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func login(t *testing.T, s *Store, name, password string) User {
	t.Helper()
	u, err := s.Authenticate(name, password)
	if err != nil || u.Version == "" || u.Disabled {
		t.Fatalf("login %q: %v", name, err)
	}
	return u
}

func TestLoginAndSharedReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "local # % users")
	if _, err := Open(dir, "Root", ""); err == nil {
		t.Fatal("bootstrapped without password")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("directory created on failed bootstrap")
	}
	legacy := strings.Repeat("ä", 8)
	server := openTest(t, dir, "Root", legacy)
	original := login(t, server, "ROOT", legacy)
	if original.Username != "Root" || original.Role != Owner {
		t.Fatal("owner not preserved")
	}
	cli := openTest(t, dir, "Other", first)
	if got, err := cli.List(); err != nil || len(got) != 1 || got[0] != original {
		t.Fatal("existing directory bootstrapped twice", err)
	}
	if err := cli.ResetPassword(original, legacy); !errors.Is(err, errPassword) {
		t.Fatal("new passwords must contain at least 16 characters", err)
	}
	if err := cli.ResetPassword(original, second); err != nil {
		t.Fatal(err)
	}
	if err := cli.ResetPassword(original, first); err == nil {
		t.Fatal("stale reset replaced a newer login")
	}
	updated := login(t, server, "root", second)
	if updated.Version == original.Version {
		t.Fatal("CLI reset retained old session")
	}
	for _, name := range []string{"root", "Other", "unknown", "invalid name"} {
		if _, err := server.Authenticate(name, legacy); !errors.Is(err, ErrCredentials) {
			t.Fatalf("unexpected result for %q: %v", name, err)
		}
	}
	if err := server.Apply(original, Change{Operation: "create", Username: "staff", Role: Admin, Password: first}); !errors.Is(err, ErrForbidden) {
		t.Fatal("stale owner was allowed to write", err)
	}
	restart := openTest(t, dir, "", "")
	if got := login(t, restart, "Root", second); got != updated {
		t.Fatal("credentials changed on restart")
	}
	raw, err := json.Marshal(updated)
	if err != nil || string(raw) != `{"username":"Root","role":"owner","disabled":false}` {
		t.Fatal("unexpected public account fields")
	}
}

func TestUserLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	s := openTest(t, dir, "chief", first)
	owner := login(t, s, "chief", first)
	apply := func(c Change) {
		t.Helper()
		if err := s.Apply(owner, c); err != nil {
			t.Fatalf("%s: %v", c.Operation, err)
		}
	}
	create := Change{Operation: "create", Username: "Desk.A-1", Role: Viewer, Password: first}
	apply(create)
	create.Username = "desk.a-1"
	if err := s.Apply(owner, create); err == nil {
		t.Fatal("case-insensitive duplicate")
	}
	var same bool
	if err := s.db.QueryRow("SELECT a.salt=b.salt OR a.digest=b.digest FROM users a, users b WHERE a.role='owner' AND b.role='viewer'").Scan(&same); err != nil || same {
		t.Fatal("independent salts missing", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, database))
	if err != nil || bytes.Contains(data, []byte(first)) {
		t.Fatal("plaintext password in database", err)
	}
	v := login(t, s, "Desk.a-1", first)
	if v.Role != Viewer || v.Username != "Desk.A-1" {
		t.Fatal("wrong role or spelling")
	}
	change := Change{Operation: "password", Username: v.Username, CurrentPassword: first, Password: second}
	wrong := change
	wrong.CurrentPassword = second
	if err := s.Apply(v, wrong); err != ErrCredentials {
		t.Fatal("current password not verified", err)
	}
	if err := s.Apply(v, change); err != nil {
		t.Fatal(err)
	}
	changed := login(t, s, v.Username, second)
	if changed.Version == v.Version {
		t.Fatal("password change retained session")
	}
	apply(Change{Operation: "role", Username: v.Username, Role: Admin})
	admin, err := s.Lookup(v.Username)
	if err != nil || admin.Role != Admin || admin.Version == changed.Version {
		t.Fatal("role change retained session", err)
	}
	forged := admin
	forged.Role = Owner
	for _, actor := range []User{v, changed, admin, forged, {}} {
		for _, action := range []Change{create, {Operation: "disable", Username: "chief"}, {Operation: "password", Username: "chief", CurrentPassword: first, Password: second}} {
			if err := s.Apply(actor, action); err != ErrForbidden {
				t.Fatalf("unauthorized %s: %v", action.Operation, err)
			}
		}
	}
	apply(Change{Operation: "disable", Username: v.Username})
	disabled, err := s.Lookup(v.Username)
	if err != nil || !disabled.Disabled || disabled.Version == admin.Version {
		t.Fatal("account not disabled", err)
	}
	if _, err := s.Authenticate(v.Username, second); err != ErrCredentials {
		t.Fatal("disabled login", err)
	}
	if err := s.Apply(disabled, change); err != ErrForbidden {
		t.Fatal("disabled mutation", err)
	}
	cli := openTest(t, dir, "", "")
	if _, err := cli.ResetTarget("unknown"); err == nil {
		t.Fatal("CLI reset created a missing user")
	}
	target, err := cli.ResetTarget("DESK.a-1")
	if err != nil || target != disabled {
		t.Fatal("wrong reset target", err)
	}
	if err := cli.ResetPassword(target, first); err != nil {
		t.Fatal(err)
	}
	cliReset, err := s.Lookup(v.Username)
	if err != nil || !cliReset.Disabled || cliReset.Version == disabled.Version {
		t.Fatal("named CLI reset did not preserve the account lock", err)
	}
	apply(Change{Operation: "reset", Username: v.Username, Password: first})
	reset, err := s.Lookup(v.Username)
	if err != nil || !reset.Disabled || reset.Version == cliReset.Version {
		t.Fatal("reset changed enabled state or retained session", err)
	}
	apply(Change{Operation: "enable", Username: v.Username})
	live := login(t, s, v.Username, first)
	if live.Version == reset.Version {
		t.Fatal("enable retained session")
	}
	apply(Change{Operation: "delete", Username: v.Username})
	if _, err := s.Lookup(v.Username); err != ErrCredentials {
		t.Fatal("deleted user returned", err)
	}
	create.Username, create.Role = live.Username, live.Role
	apply(create)
	if got := login(t, s, v.Username, first); got.Version == live.Version {
		t.Fatal("reused session on re-creation")
	}
	if err := s.Apply(live, change); err != ErrForbidden {
		t.Fatal("deleted session changed replacement password", err)
	}
}

func TestProtectedOwnerAndInputBoundaries(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "users"), "Chief", first)
	owner := login(t, s, "chief", first)
	for _, c := range []Change{
		{Operation: "delete", Username: "chief"}, {Operation: "enable", Username: "chief"}, {Operation: "disable", Username: "CHIEF"},
		{Operation: "role", Username: "chief", Role: Viewer}, {Operation: "reset", Username: "chief", Password: second},
		{Operation: "create", Username: "new", Role: Owner, Password: first},
		{Operation: "create", Username: "new", Role: Admin, Password: strings.Repeat("ü", 15)},
		{Operation: "create", Username: "bad name", Role: Admin, Password: first},
		{Operation: "password", Username: "new", CurrentPassword: first, Password: second},
	} {
		if err := s.Apply(owner, c); err == nil {
			t.Fatalf("accepted %s for %s", c.Operation, c.Username)
		}
	}
	if u, err := s.Lookup("chief"); err != nil || u != owner {
		t.Fatal("failed change mutated owner", err)
	}
	if err := s.Apply(owner, Change{Operation: "password", Username: owner.Username, CurrentPassword: first, Password: second}); err != nil {
		t.Fatal(err)
	}
	login(t, s, "CHIEF", second)
	for _, name := range []string{"a", "0", "A-z_0.2", strings.Repeat("x", 64)} {
		if !ValidUsername(name) {
			t.Fatalf("rejected %q", name)
		}
	}
	for _, name := range []string{"", "_user", "-user", ".user", "Ä", "abc/def", "a:b", "a\x00b", "a ", "a\n", strings.Repeat("x", 65)} {
		if ValidUsername(name) {
			t.Fatalf("accepted %q", name)
		}
	}
	if !validPassword(strings.Repeat("ä", 16)) || !validPassword(strings.Repeat("ä", 512)) || validPassword(strings.Repeat("ä", 512)+"a") {
		t.Fatal("invalid Unicode or byte boundary")
	}
}

func TestFailClosed(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "users")
	reject := func(path string) {
		t.Helper()
		if s, err := Open(path, "fallback", second); err != ErrStorage {
			if s != nil {
				s.Close()
			}
			t.Fatalf("unsafe state %s: %v", path, err)
		}
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reject(dir)
	file := filepath.Join(dir, database)
	if err := os.WriteFile(file, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(dir)
	if runtime.GOOS != "windows" {
		actual := filepath.Join(root, "actual")
		s := openTest(t, actual, "Root", first)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(actual, filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		reject(filepath.Join(root, "link"))
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(actual, database), file); err != nil {
			t.Fatal(err)
		}
		reject(dir)
		if err := os.Chmod(actual, 0755); err != nil {
			t.Fatal(err)
		}
		reject(actual)
		if err := os.Chmod(actual, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(actual, database), 0644); err != nil {
			t.Fatal(err)
		}
		reject(actual)
	}
}

func TestConcurrentBootstrapAndPasswordChanges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	type result struct {
		s   *Store
		err error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for _, name := range []string{"north", "south"} {
		go func() {
			<-start
			s, err := Open(dir, name, first)
			done <- result{s, err}
		}()
	}
	close(start)
	a, b := <-done, <-done
	if a.err != nil || b.err != nil {
		t.Fatal("parallel initialization", a.err, b.err)
	}
	defer a.s.Close()
	defer b.s.Close()
	all, err := a.s.List()
	if err != nil || len(all) != 1 || all[0].Role != Owner {
		t.Fatal("expected one owner", err)
	}
	u := all[0]
	if other, err := b.s.Lookup(u.Username); err != nil || other != u {
		t.Fatal("databases diverged", err)
	}
	changes := make(chan error, 2)
	for _, s := range []*Store{a.s, b.s} {
		go func() {
			changes <- s.Apply(u, Change{Operation: "password", Username: u.Username, Password: second, CurrentPassword: first})
		}()
	}
	x, y := <-changes, <-changes
	if !(x == nil && y == ErrForbidden || y == nil && x == ErrForbidden) {
		t.Fatalf("same session authorized two simultaneous changes: %v / %v", x, y)
	}
	login(t, a.s, u.Username, second)
	login(t, b.s, u.Username, second)
}

func TestRejectMalformedDatabaseAndSidecars(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	s := openTest(t, dir, "chief", first)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, database)
	if runtime.GOOS != "windows" {
		for _, suffix := range []string{"-journal", "-wal", "-shm"} {
			if err := os.Symlink(path, path+suffix); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(dir, "other", second); err != ErrStorage {
				t.Fatal("symlink accepted", suffix, err)
			}
			if err := os.Remove(path + suffix); err != nil {
				t.Fatal(err)
			}
		}
	}
	s = openTest(t, dir, "", "")
	if _, err := s.db.Exec("DELETE FROM users"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "other", second); err != ErrStorage {
		t.Fatal("accepted ownerless database", err)
	}
	if _, err := s.Authenticate("chief", first); err != ErrStorage {
		t.Fatal("closed database produced credentials error", err)
	}
}
