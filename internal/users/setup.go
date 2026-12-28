// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package users

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strconv"
)

// SQLite's application_id is part of the same transaction as the account.
// Keep the v1 table layout and distinguish an unmarked legacy database from
// a completed setup even if a read-only setup file survives the first login.
const (
	setupLegacy   = 0
	setupPending  = 0x41575031 // AWP1
	setupComplete = 0x41574331 // AWC1
)

var errCodeReuse = errors.New("Das Passwort muss sich vom Einrichtungscode unterscheiden")

func setupState(q querier) (int, error) {
	var state int
	if q.QueryRow("PRAGMA application_id").Scan(&state) != nil ||
		(state != setupLegacy && state != setupPending && state != setupComplete) {
		return 0, ErrStorage
	}
	return state, nil
}

func markSetup(tx *sql.Tx, state int) error {
	if _, err := tx.Exec("PRAGMA application_id=" + strconv.Itoa(state)); err != nil {
		return ErrStorage
	}
	return nil
}

// A setup digest must never match the regular credential verifier, including
// in older executables unaware of the setup marker. The extended Argon2 salt
// cannot be supplied by a caller through the password field.
func codeDigest(code string, salt []byte) []byte {
	return derive(code, append(salt[:len(salt):len(salt)], "ArgusWacht owner setup v1"...))
}

func prepareOwner(tx *sql.Tx, owner, code string) error {
	salt := make([]byte, 16)
	rand.Read(salt)
	if err := mutate(tx, `INSERT INTO users(username,role,version,salt,digest) VALUES(?,'owner',?,?,?)
 ON CONFLICT(username) DO UPDATE SET version=excluded.version,salt=excluded.salt,digest=excluded.digest
 WHERE users.role='owner' AND users.disabled=0`, owner, rand.Text(), salt, codeDigest(code, salt)); err != nil {
		return err
	}
	return markSetup(tx, setupPending)
}

func matchesCode(tx *sql.Tx, owner, code string) (bool, error) {
	if len(code) < 16 || len(code) > 1024 {
		return false, nil
	}
	var salt, digest []byte
	if tx.QueryRow("SELECT salt,digest FROM users WHERE username=? AND role='owner' AND disabled=0", owner).Scan(&salt, &digest) != nil ||
		len(salt) != 16 || len(digest) != 32 {
		return false, ErrStorage
	}
	return subtle.ConstantTimeCompare(codeDigest(code, salt), digest) == 1, nil
}

func setOwnerPassword(tx *sql.Tx, username, password string) error {
	if err := setPassword(tx, username, password); err != nil {
		return err
	}
	return markSetup(tx, setupComplete)
}

// RequireSetup exchanges only an untouched legacy owner's initial password
// for a one-time code. The comparison and version change are serialized with
// claims, CLI resets and account edits across processes.
func (s *Store) RequireSetup(owner, code string) error {
	if !ValidUsername(owner) || len(code) < 16 || len(code) > 1024 {
		return nil
	}
	return s.update(func(tx *sql.Tx) error {
		state, err := setupState(tx)
		if err != nil || state != setupLegacy {
			return err
		}
		var count int
		if tx.QueryRow("SELECT count(*) FROM users").Scan(&count) != nil {
			return ErrStorage
		}
		if count != 1 {
			return nil
		}
		u, err := verify(tx, owner, code)
		if err == ErrCredentials {
			return nil
		}
		if err != nil || u.Role != Owner || u.Username != owner {
			return err
		}
		return prepareOwner(tx, owner, code)
	})
}

func pendingOwner(q querier) (string, error) {
	state, err := setupState(q)
	if err != nil || state != setupPending {
		return "", err
	}
	var name string
	if q.QueryRow("SELECT username FROM users WHERE role='owner' AND disabled=0 AND (SELECT count(*) FROM users)=1").Scan(&name) != nil ||
		!ValidUsername(name) {
		return "", ErrStorage
	}
	return name, nil
}

func (s *Store) PendingOwner() (string, error) {
	return pendingOwner(s.db)
}

// ClaimOwner returns a session identity only after the commit has succeeded.
func (s *Store) ClaimOwner(code, password string) (User, error) {
	var claimed User
	err := s.update(func(tx *sql.Tx) error {
		name, err := pendingOwner(tx)
		if err != nil {
			return err
		}
		if name == "" {
			return ErrForbidden
		}
		ok, err := matchesCode(tx, name, code)
		if err != nil {
			return err
		}
		if !ok {
			return ErrCredentials
		}
		if code == password {
			return errCodeReuse
		}
		if err := setOwnerPassword(tx, name, password); err != nil {
			return err
		}
		claimed, err = lookup(tx, name)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return claimed, nil
}
