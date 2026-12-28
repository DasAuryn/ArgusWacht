// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLinuxInstallExistingUnit(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		for _, prefix := range []string{"arguswacht-", "smart-psa-"} {
			dir := t.TempDir()
			name := prefix + role + ".service"
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
			c := installation{Role: role, Server: "127.0.0.1:0"}
			if err := c.checkLinuxInstall(dir, ""); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("unexpected result for %s: %v", name, err)
			}
		}
	}
}

func TestLinuxInstallPorts(t *testing.T) {
	dir := t.TempDir()
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port
	c := installation{Role: "client", Server: "127.0.0.1:0", Web: port}
	if err := c.checkLinuxInstall(dir, ""); err != nil {
		t.Fatal("client should never bind server ports", err)
	}
	c.Role = "server"
	if err := c.checkLinuxInstall(dir, "10.0.0.8"); err == nil || !strings.Contains(err.Error(), "/etc/hosts") {
		t.Fatal("private web IP must match the server address", err)
	}
	if err := c.checkLinuxInstall(dir, ""); err == nil || !strings.Contains(err.Error(), "Verwaltungsport "+strconv.Itoa(port)) {
		t.Fatal("accepted unavailable web port", err)
	}
	// With the wizard already listening, the client address must still be checked.
	if err := c.checkServerPorts(port); err == nil || !strings.Contains(err.Error(), "/etc/hosts") {
		t.Fatal("wizard did not check the client address", err)
	}
	c.Web = 0
	c.Server = busy.Addr().String()
	if err := c.checkLinuxInstall(dir, ""); err == nil || !strings.Contains(err.Error(), "Client-Port") {
		t.Fatal("accepted unavailable client port", err)
	}
	c.Server = "127.0.0.1:0"
	err = c.checkLinuxInstall(dir, "")
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1") || !strings.Contains(err.Error(), "feste LAN-IP") {
		t.Fatal("missing loopback diagnosis", err)
	}
}

func TestLinuxServerWebReady(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		challenge bool
		retry     bool
		wantReady bool
	}{
		{"protected", 401, true, false, true},
		{"starting", 401, true, true, true},
		{"unprotected", 200, false, false, false},
		{"no challenge", 401, false, false, false},
		{"redirect", 302, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 && tc.retry {
					panic(http.ErrAbortHandler)
				}
				if r.Method != http.MethodGet || r.RequestURI != "/api/state" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unexpected request to local API")
				}
				if tc.challenge {
					w.Header().Set("WWW-Authenticate", `Basic realm="Monitor", charset="UTF-8"`)
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/unexpected")
				}
				w.WriteHeader(tc.status)
			}))
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			c := installation{Web: s.Listener.Addr().(*net.TCPAddr).Port}
			var out strings.Builder
			err := c.confirmLinuxServer(ctx, "/opt/arguswacht-server", "", &out)
			if (err == nil) != tc.wantReady || strings.Contains(out.String(), "läuft als Dienst") != tc.wantReady {
				t.Fatal("unexpected readiness result", err)
			}
			if !tc.wantReady && !strings.Contains(err.Error(), "journalctl -u arguswacht-server.service") {
				t.Fatal("missing diagnostic for failed startup", err)
			}
			if n := calls.Load(); n != 1 && !tc.retry || n != 2 && tc.retry {
				t.Fatalf("unexpected request count %d", n)
			}
		})
	}
}

func TestLinuxServerWebTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer s.Close()
	c := installation{Web: s.Listener.Addr().(*net.TCPAddr).Port}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	var out strings.Builder
	if err := c.confirmLinuxServer(ctx, "/opt/arguswacht-server", "", &out); !errors.Is(err, context.DeadlineExceeded) || out.Len() != 0 {
		t.Fatal("listener without an HTTP response marked ready", err)
	}
}
