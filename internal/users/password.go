// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package users

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Schema version 1 uses Argon2id with 32 MiB, two passes and one lane.
// Bound memory-intensive work across all stores in this process.
var workers = make(chan struct{}, 2)

func derive(password string, salt []byte) []byte {
	workers <- struct{}{}
	defer func() { <-workers }()
	return argon2.IDKey([]byte(password), salt, 2, 32*1024, 1, 32)
}

func newPassword(password string) ([]byte, []byte) {
	salt := make([]byte, 16)
	rand.Read(salt)
	return salt, derive(password, salt)
}

func validPassword(password string) bool {
	return len(password) <= 1024 && utf8.ValidString(password) && utf8.RuneCountInString(password) >= 16
}

var errPassword = errors.New("Das Passwort muss mindestens 16 Zeichen lang sein und darf höchstens 1024 Bytes umfassen")

func verify(q querier, username, password string) (User, error) {
	if len(password) > 1024 {
		return User{}, ErrCredentials
	}
	var u User
	var salt, digest []byte
	err := sql.ErrNoRows
	if ValidUsername(username) {
		err = q.QueryRow("SELECT "+publicColumns+",salt,digest FROM users WHERE username=?", username).
			Scan(&u.Username, &u.Role, &u.Disabled, &u.Version, &salt, &digest)
	}
	if errors.Is(err, sql.ErrNoRows) {
		// Unknown and disabled accounts must incur the same hashing cost.
		salt, digest = make([]byte, 16), make([]byte, 32)
	} else if err != nil || len(salt) != 16 || len(digest) != 32 {
		return User{}, ErrStorage
	}
	if subtle.ConstantTimeCompare(derive(password, salt), digest) != 1 || err != nil || u.Disabled {
		return User{}, ErrCredentials
	}
	return u, nil
}

func (s *Store) Authenticate(username, password string) (User, error) {
	state, err := setupState(s.db)
	if err != nil {
		return User{}, err
	}
	if state == setupPending {
		return User{}, ErrCredentials
	}
	u, err := verify(s.db, username, password)
	if err != nil {
		return User{}, err
	}
	// A CLI reset, revocation or deletion may have committed during Argon2.
	current, err := s.Lookup(username)
	if err != nil {
		return User{}, err
	}
	if current != u {
		return User{}, ErrCredentials
	}
	return u, nil
}
