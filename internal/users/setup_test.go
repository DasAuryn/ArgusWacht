// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package users

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pendingTest(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := OpenPending(dir, "Chief", first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func checkPending(t *testing.T, s *Store, name string) {
	t.Helper()
	if got, err := s.PendingOwner(); err != nil || got != name {
		t.Fatalf("pending owner %q, want %q (%v)", got, name, err)
	}
}

func TestOwnerSetupClaim(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	for _, invalid := range []struct{ name, code string }{
		{"-bad", first}, {"owner", ""}, {"owner", "short"}, {"owner", strings.Repeat("a", 1025)},
	} {
		if _, err := OpenPending(dir, invalid.name, invalid.code); err != ErrCredentials {
			t.Fatal("invalid initialization", err)
		}
	}
	s := pendingTest(t, dir)
	if _, err := OpenPending(dir, "Other", second); err != ErrStorage {
		t.Fatal("replaced existing database", err)
	}
	checkPending(t, s, "Chief")
	before, err := s.ResetTarget("")
	if err != nil {
		t.Fatal(err)
	}
	// verify uses the original v1 credential format without the new state check.
	if _, err := verify(s.db, before.Username, first); err != ErrCredentials {
		t.Fatal("legacy login accepted setup code", err)
	}
	if _, err := s.Authenticate("chief", first); err != ErrCredentials {
		t.Fatal("setup code was usable for login", err)
	}
	for _, change := range []Change{
		{Operation: "password", Username: "chief", CurrentPassword: first, Password: second},
		{Operation: "create", Username: "staff", Role: Admin, Password: second},
	} {
		if err := s.Apply(before, change); err != ErrForbidden {
			t.Fatal("pending owner permitted to edit users", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, database))
	if err != nil || bytes.Contains(data, []byte(first)) {
		t.Fatal("setup code persisted in plaintext", err)
	}
	for _, test := range []struct {
		code, password string
		want           error
	}{
		{"", second, ErrCredentials}, {second, second, ErrCredentials},
		{first, first, errCodeReuse}, {first, strings.Repeat("ö", 15), errPassword},
		{first, strings.Repeat("a", 1025), errPassword},
	} {
		if u, err := s.ClaimOwner(test.code, test.password); err != test.want || u != (User{}) {
			t.Fatal("incorrect claim result", u, err)
		}
	}
	reopened := openTest(t, dir, "", "")
	checkPending(t, reopened, "Chief")
	u, err := reopened.ClaimOwner(first, second)
	if err != nil || u.Username != "Chief" || u.Role != Owner || u.Disabled || u.Version == before.Version {
		t.Fatal("invalid new owner", u, err)
	}
	checkPending(t, s, "")
	if got := login(t, s, "chief", second); got != u {
		t.Fatal("claim returned a stale session")
	}
	if _, err := s.ClaimOwner(first, "another-new-password"); err != ErrForbidden {
		t.Fatal("setup replay", err)
	}
	if _, err := s.Authenticate("Chief", first); err != ErrCredentials {
		t.Fatal("setup code remained valid after claim", err)
	}
	if err := s.ResetPassword(before, "stale-reset-password"); err == nil {
		t.Fatal("stale CLI reset succeeded")
	}
	restart := openTest(t, dir, "", "")
	if err := restart.RequireSetup("Chief", second); err != nil {
		t.Fatal(err)
	}
	checkPending(t, restart, "")
	login(t, restart, "Chief", second)
}

func TestOwnerSetupLegacyMigration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	s := openTest(t, dir, "Chief", first)
	original := login(t, s, "chief", first)
	for _, mismatch := range []struct{ owner, code string }{
		{"Other", first}, {"chief", first}, {"Chief", second}, {"Chief", ""},
	} {
		if err := s.RequireSetup(mismatch.owner, mismatch.code); err != nil {
			t.Fatal(err)
		}
		checkPending(t, s, "")
	}
	if current := login(t, s, "Chief", first); current != original {
		t.Fatal("changed credentials without a matching code")
	}
	if err := s.RequireSetup("Chief", first); err != nil {
		t.Fatal(err)
	}
	checkPending(t, s, "Chief")
	after, err := s.ResetTarget("")
	if err != nil || after.Version == original.Version {
		t.Fatal("migration retained old sessions", err)
	}
	if _, err := verify(s.db, "Chief", first); err != ErrCredentials {
		t.Fatal("legacy application accepts code after migration", err)
	}
	if err := s.RequireSetup("Chief", second); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimOwner(first, second); err != nil {
		t.Fatal(err)
	}
	if err := s.RequireSetup("Chief", first); err != nil {
		t.Fatal(err)
	}
	checkPending(t, s, "")

	other := openTest(t, filepath.Join(t.TempDir(), "users"), "Chief", first)
	chief := login(t, other, "Chief", first)
	if err := other.Apply(chief, Change{Operation: "create", Username: "staff", Role: Viewer, Password: second}); err != nil {
		t.Fatal(err)
	}
	if err := other.Apply(chief, Change{Operation: "disable", Username: "staff"}); err != nil {
		t.Fatal(err)
	}
	if err := other.RequireSetup("Chief", first); err != nil {
		t.Fatal(err)
	}
	checkPending(t, other, "")
	if current := login(t, other, "Chief", first); current != chief {
		t.Fatal("migration changed existing multi-user installation")
	}
}

func TestOwnerSetupReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	s := pendingTest(t, dir)
	cli := openTest(t, dir, "", "")
	target, err := cli.ResetTarget("")
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.ResetPassword(target, first); err != errCodeReuse {
		t.Fatal("reset reused code", err)
	}
	if err := cli.ResetPassword(target, "short"); err != errPassword {
		t.Fatal("weak reset succeeded", err)
	}
	checkPending(t, s, "Chief")
	if err := cli.ResetPassword(target, second); err != nil {
		t.Fatal(err)
	}
	checkPending(t, s, "")
	if _, err := s.ClaimOwner(first, "late-claim-password"); err != ErrForbidden {
		t.Fatal("claim undid local reset", err)
	}
	login(t, s, "Chief", second)
}

func TestOwnerSetupConcurrentClaims(t *testing.T) {
	for _, mode := range []string{"claim", "reset"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "users")
			a := pendingTest(t, dir)
			b := openTest(t, dir, "", "")
			before, err := b.ResetTarget("")
			if err != nil {
				t.Fatal(err)
			}
			const alt = "a-different-local-password"
			start := make(chan struct{})
			doneA, doneB := make(chan error, 1), make(chan error, 1)
			go func() {
				<-start
				_, err := a.ClaimOwner(first, second)
				doneA <- err
			}()
			go func() {
				<-start
				if mode == "reset" {
					doneB <- b.ResetPassword(before, alt)
				} else {
					_, err := b.ClaimOwner(first, alt)
					doneB <- err
				}
			}()
			close(start)
			x, y := <-doneA, <-doneB
			if (x == nil) == (y == nil) || x != nil && x != ErrForbidden ||
				y != nil && (errors.Is(y, ErrStorage) || mode == "claim" && y != ErrForbidden) {
				t.Fatal("expected exactly one committed change", x, y)
			}
			want := second
			if y == nil {
				want = alt
			}
			checkPending(t, a, "")
			login(t, b, "Chief", want)
		})
	}
}

func TestOwnerSetupConcurrentBootstrap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	type result struct {
		name, code string
		store      *Store
		err        error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for name, code := range map[string]string{"north": first, "south": second} {
		go func() {
			<-start
			store, err := OpenPending(dir, name, code)
			done <- result{name, code, store, err}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.store != nil {
		defer winner.store.Close()
	}
	if loser.store != nil {
		defer loser.store.Close()
	}
	if winner.err != nil || loser.err != ErrStorage {
		t.Fatal("expected a single successful bootstrap", winner.err, loser.err)
	}
	checkPending(t, winner.store, winner.name)
	const password = "fresh-owner-password"
	if _, err := winner.store.ClaimOwner(loser.code, password); err != ErrCredentials {
		t.Fatal("competing code remained valid", err)
	}
	if u, err := winner.store.ClaimOwner(winner.code, password); err != nil || u.Username != winner.name {
		t.Fatal("winning code lost", err)
	}
}

func TestOwnerSetupRejectsInconsistentState(t *testing.T) {
	for _, statement := range []string{
		"PRAGMA application_id=42",
		"INSERT INTO users SELECT 'extra','viewer',0,version,salt,digest FROM users",
	} {
		dir := filepath.Join(t.TempDir(), "users")
		s := pendingTest(t, dir)
		if _, err := s.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PendingOwner(); err != ErrStorage {
			t.Fatal("inconsistent setup state", err)
		}
		if _, err := s.ClaimOwner(first, second); err != ErrStorage {
			t.Fatal("claim accepted on inconsistent state", err)
		}
		if _, err := Open(dir, "", ""); err != ErrStorage {
			t.Fatal("invalid database reopened", err)
		}
	}
}
