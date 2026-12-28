// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"feuerwache.local/monitor/internal/users"
	"golang.org/x/term"
)

func initialPassword(private string) (string, error) {
	raw, err := privateFile(filepath.Join(private, "admin-password.txt"), 1024)
	defer clear(raw)
	password := strings.TrimSpace(string(raw))
	if err != nil || len(password) < 16 {
		return "", errors.New("Einrichtungscode und Zugriffsrechte für private/admin-password.txt prüfen")
	}
	return password, nil
}

// The terminal installer leaves the owner pending. A protected web setup
// completes the same one-time claim before publishing installation.json.
func initializeOwner(private, username, chosen string) error {
	code, err := initialPassword(private)
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(private), "state", "users")
	if exists(dir) {
		return errors.New("Benutzerverwaltung ist bereits eingerichtet")
	}
	if username == "" {
		username = "admin"
	}
	store, err := users.OpenPending(dir, username, code)
	if err != nil {
		return err
	}
	if chosen != "" {
		_, err = store.ClaimOwner(code, chosen)
	}
	return errors.Join(err, store.Close())
}

// A legacy installation or a manual server imports its single admin login
// once. A missing or unreadable account database must never revive that login.
func openAccounts(state string, installed *installedServer) (*users.Store, error) {
	if state == "" {
		return nil, errors.New("Datenordner der Zentrale angeben")
	}
	dir := filepath.Join(state, "users")
	marker := filepath.Join(state, ".users-initialized")
	var password string
	create := users.Open
	if !exists(dir) {
		if exists(marker) || installed != nil && installed.owner != "" {
			return nil, errors.New("Benutzerdatenbank fehlt. state/users aus der Sicherung wiederherstellen")
		}
		if installed != nil {
			// With ARGUSWACHT_ROLE=server a new container skips the wizard.
			if installed.bridge && !exists(state) {
				create = users.OpenPending
			}
			var err error
			password, err = initialPassword(filepath.Join(filepath.Dir(state), "private"))
			if err != nil {
				return nil, err
			}
		} else {
			password = os.Getenv("MONITOR_ADMIN_PASSWORD")
			if len(password) < 16 || len(password) > 1024 {
				return nil, errors.New("Für den ersten Start MONITOR_ADMIN_PASSWORD für den Owner admin setzen (16 bis 1024 Bytes)")
			}
		}
		if err := os.MkdirAll(state, 0700); err != nil {
			return nil, err
		}
	}
	store, err := create(dir, "admin", password)
	if err != nil {
		return nil, err
	}
	// A previous installer generated a real owner password. Convert it
	// only if this exact credential still matches the sole configured owner.
	if installed != nil && installed.owner != "" {
		if code, readErr := initialPassword(filepath.Join(filepath.Dir(state), "private")); readErr == nil {
			if err := store.RequireSetup(installed.owner, code); err != nil {
				store.Close()
				return nil, err
			}
		}
	}
	if !exists(marker) {
		f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			err = f.Close()
		}
		if err != nil && !errors.Is(err, os.ErrExist) {
			store.Close()
			return nil, err
		}
	}
	return store, nil
}

// Some service accounts may read the installation secret but cannot delete
// files in private. It is already invalid once the database change commits.
func retireInitialPassword(root string) error {
	private := filepath.Join(root, "private")
	if info, err := os.Lstat(private); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil || !info.IsDir() {
		return errors.New("Privaten Ordner prüfen")
	}
	path := filepath.Join(private, "admin-password.txt")
	data, err := privateFile(path, 1024)
	clear(data)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.Remove(path)
}

func resetPassword(ctx context.Context, args []string, out io.Writer, read func(context.Context, io.Writer) ([]byte, error)) error {
	flags := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	flags.SetOutput(out)
	root := flags.String("dir", "", "Datenordner der Zentrale mit installation.json oder private und state")
	state := flags.String("state", "", "Datenordner wie bei serve -state für eine manuelle Zentrale")
	name := flags.String("user", "", "Benutzername (Standard ist der Owner)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var empty bool
	flags.Visit(func(f *flag.Flag) { empty = empty || f.Value.String() == "" })
	if empty || flags.NArg() != 0 || *root != "" && *state != "" || *name != "" && !users.ValidUsername(*name) {
		return errors.New("Aufruf mit reset-password [-dir ORDNER | -state ORDNER] [-user NAME]. Passwort nur im Terminal eingeben")
	}
	if *state == "" {
		if *root == "" {
			dir, err := executableDir()
			if err != nil {
				return err
			}
			if !exists(filepath.Join(dir, "installation.json")) {
				dir = filepath.Join(dir, dataFolder)
			}
			*root = dir
		}
		*root = filepath.Clean(*root)
		if exists(filepath.Join(*root, "installation.json")) {
			c, err := loadInstallation(*root, runtime.GOOS)
			if err != nil {
				return err
			}
			if c.Role != "server" {
				return errors.New("Passwort-Reset ist nur auf der Zentrale möglich")
			}
		}
		if exists(filepath.Join(*root, "private", "setup-pending")) {
			return errors.New("Zuerst die Einrichtung der Zentrale abschließen")
		}
		*state = filepath.Join(*root, "state")
	}
	dir := filepath.Join(*state, "users")
	if !exists(dir) {
		return errors.New("Keine Benutzerverwaltung gefunden. Zentrale einmal mit der neuen Version starten und -dir oder -state prüfen")
	}
	store, err := users.Open(dir, "", "")
	if err != nil {
		return err
	}
	defer store.Close()
	target, err := store.ResetTarget(*name)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Passwort für %s zurücksetzen · %s\n", target.Username, dir)
	password, err := read(ctx, out)
	defer clear(password)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.ResetPassword(target, string(password)); err != nil {
		return err
	}
	fmt.Fprintln(out, "Passwort geändert. Alle bisherigen Sitzungen dieses Kontos sind ungültig.")
	if target.Role == users.Owner && *root != "" && retireInitialPassword(*root) != nil {
		fmt.Fprintln(out, "Die ungültige Codedatei private/admin-password.txt bitte manuell entfernen.")
	}
	return nil
}

func readNewPassword(ctx context.Context, out io.Writer) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	original, err := term.GetState(fd)
	if err != nil {
		return nil, errors.New("Für die verdeckte Passworteingabe ein interaktives Terminal öffnen")
	}
	// ReadPassword can stay blocked after a signal. Restore echo on cancellation.
	defer term.Restore(fd, original)
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(out, prompt)
		defer fmt.Fprintln(out)
		type result struct {
			input []byte
			err   error
		}
		ch := make(chan result, 1)
		go func() {
			line, err := term.ReadPassword(fd)
			ch <- result{line, err}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			return r.input, r.err
		}
	}
	first, err := read("Neues Passwort (mindestens 16 Zeichen) · ")
	if err != nil {
		clear(first)
		return nil, err
	}
	second, err := read("Passwort wiederholen · ")
	defer clear(second)
	if err != nil || !bytes.Equal(first, second) {
		clear(first)
		return nil, errors.New("Passwörter stimmen nicht überein. Keine Änderung vorgenommen")
	}
	return first, nil
}
