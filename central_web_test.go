// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/console"
	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/identity"
	"feuerwache.local/monitor/internal/link"
	"feuerwache.local/monitor/internal/spectrum"
	"feuerwache.local/monitor/internal/updates"
	"feuerwache.local/monitor/internal/users"
)

func TestCollectorRoutesWithUpdatesAndSpectrum(t *testing.T) {
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	radio, err := spectrum.Open(state, false, cfg.SpectrumTargets, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	hub := updates.Open(state, cfg)
	// Previously constructing this mux panicked before either port served.
	handler := collectorRoutes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), cfg, radio, hub)
	for _, tc := range []struct {
		method, path string
		want         int
		update       bool
	}{
		{"POST", "/v1/linux/spectrum", 403, false},
		{"POST", "/v1/windows/spectrum", 403, false},
		{"POST", "/v1/updates/check", 403, true},
		{"GET", "/v1/updates/package", 403, true},
		{"POST", "/v1/updates/spectrum", 403, true},
		{"GET", "/v1/linux/sources", 204, false},
		{"POST", "/v1/linux/native/events", 204, false},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want || (w.Header().Get("Cache-Control") == "no-store") != tc.update {
			t.Errorf("%s %s: %d %v", tc.method, tc.path, w.Code, w.Header())
		}
	}
}

func TestInstalledHTTPSLogin(t *testing.T) {
	dir := t.TempDir()
	const ip = "192.168.10.22"
	const password = "long-temporary-test-secret"
	private := filepath.Join(dir, "private")
	if err := identity.Provision(private, ip, nil); err != nil {
		t.Fatal(err)
	}
	ingress, err := identity.Server(filepath.Join(private, "server"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := installedWebIP(private); err != nil || got != "" {
		t.Fatal("LAN enabled by default", err)
	}
	for _, bad := range []string{"", "0.0.0.0", "127.0.0.1", "192.168.10.23", "203.0.113.43", "::1"} {
		if _, _, err := installedWebServer(bad, ip+":9443", 8787, ingress); err == nil {
			t.Errorf("accepted wrong IP %s", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(private, "web-ip.txt"), []byte(ip+"\n"), 0400); err != nil {
		t.Fatal(err)
	}
	selected, err := installedWebIP(private)
	if err != nil || selected != ip {
		t.Fatal("LAN settings", err)
	}
	web, host, err := installedWebServer(selected, ip+":9443", 8787, ingress)
	if err != nil || web.Addr != ip+":8787" || host != web.Addr || web.TLSConfig.ClientAuth != tls.NoClientCert || ingress.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("LAN exposure", err)
	}
	store, err := users.Open(filepath.Join(dir, "users"), "owner", password)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(console.HandlerWithLearning(nil, cfg, new(console.Logs), "", "", slog.Default(), console.Learning{Users: store}, "", host))
	s.TLS = web.TLSConfig
	s.StartTLS()
	defer s.Close()
	ca, err := os.ReadFile(filepath.Join(private, "server", "ca.pem"))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: ip, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true}}
	login := func(target string) *http.Response {
		req, err := http.NewRequestWithContext(t.Context(), "POST", s.URL+"/api/login", strings.NewReader(`{"username":"owner","password":"`+password+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = target
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Monitor", "1")
		req.Header.Set("Origin", "https://"+target)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if login("foreign.example:8787").StatusCode != 403 {
		t.Fatal("wrong Host accepted")
	}
	response := login(host)
	if response.StatusCode != 200 || len(response.Cookies()) != 1 || !response.Cookies()[0].Secure {
		t.Fatal("HTTPS login failed")
	}
}

func TestInstalledServerUpdateAndLegacyPaths(t *testing.T) {
	for _, prefix := range []string{"smart-psa", "arguswacht"} {
		t.Run(prefix, func(t *testing.T) {
			base := t.TempDir()
			name := prefix + "-server"
			root := filepath.Join(base, name)
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			current := filepath.Join(root, "monitor")
			tmpl := fmt.Sprintf("ExecStart=\"%s\" start\n", current)
			unit := filepath.Join(base, name+".service")
			write(unit, "ExecStart=/bin/false\n")
			if _, _, err := serverPaths(base, base); err == nil {
				t.Fatal("nonstandard ExecStart accepted")
			}
			write(unit, tmpl)
			got, service, err := serverPaths(base, base)
			if err != nil || got != root || service != name+".service" {
				t.Fatal("unit not selected", err)
			}
			private := filepath.Join(root, "private")
			if err := identity.Provision(private, "10.0.0.10", nil); err != nil {
				t.Fatal(err)
			}
			c := installation{Role: "server", Server: "10.0.0.10:9443", Web: 8787}
			source := filepath.Join(base, "new")
			write(source, "new binary")
			write(current, "old binary")
			write(filepath.Join(root, "installation.json"), "preserved")
			if err := stageServerUpdate(root, source, "10.0.0.11", c, io.Discard); err == nil {
				t.Fatal("wrong LAN address accepted")
			}
			if err := stageServerUpdate(root, source, "", c, io.Discard); err != nil {
				t.Fatal(err)
			}
			saved, err := filepath.Glob(filepath.Join(root, "backup-*", "monitor"))
			if err != nil || len(saved) != 1 {
				t.Fatal("backup missing", err)
			}
			for path, want := range map[string]string{current: "new binary", saved[0]: "old binary", filepath.Join(root, "installation.json"): "preserved"} {
				data, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(data, []byte(want)) {
					t.Fatal("unexpected contents", path, err)
				}
			}
			if runtime.GOOS != "windows" {
				if info, err := os.Stat(current); err != nil || info.Mode().Perm() != 0755 {
					t.Fatal("new executable unusable")
				}
			}
			if exists(filepath.Join(private, "web-ip.txt")) {
				t.Fatal("silently enabled LAN access")
			}
			other := "smart-psa-server.service"
			if prefix == "smart-psa" {
				other = "arguswacht-server.service"
			}
			write(filepath.Join(base, other), tmpl)
			if _, _, err := serverPaths(base, base); err == nil {
				t.Fatal("ambiguous service selection")
			}
		})
	}
}

func TestInstalledWebHost(t *testing.T) {
	for _, tc := range []struct {
		host string
		port int
		want string
	}{
		{"Zentrale", 8787, "zentrale:8787"}, {"Zentrale", 443, "zentrale"}, {"fd00::10", 443, "[fd00::10]"},
	} {
		if got := installedWebHost(tc.host, tc.port); got != tc.want {
			t.Errorf("%s != %s", got, tc.want)
		}
	}
}

func TestDockerProvisionSourcePlan(t *testing.T) {
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.NewCollector("gateway")
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.AcceptCollector(cfg.View().Revision, "gateway", "linux", []string{"native"}, cert.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	disabled := []string{}
	if err = cfg.Update(control.Patch{Revision: cfg.View().Revision, Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	host := cfg.Servers()[0]
	if _, err = cfg.Configure(control.ServerChange{Revision: cfg.View().Revision, Server: host.Registration, Operation: "enable_source", Source: "docker"}, nil); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	site := filepath.Join(root, "keys")
	if err = identity.Provision(site, "127.0.0.1", nil); err != nil {
		t.Fatal(err)
	}
	tc, err := identity.Server(filepath.Join(site, "server"))
	if err != nil {
		t.Fatal(err)
	}
	hub := updates.Open(root, cfg)
	base, _ := link.Handler(t.Context(), cfg, nil, slog.New(slog.DiscardHandler), "")
	srv := httptest.NewUnstartedServer(collectorRoutes(base, cfg, nil, hub))
	srv.TLS = identity.Dynamic(tc, cfg.Certificates)
	srv.StartTLS()
	defer srv.Close()
	clientTLS := &tls.Config{RootCAs: tc.ClientCAs, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	web := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}}
	defer web.CloseIdleConnections()
	resp, err := web.Post(srv.URL+"/v1/updates/check", "application/json", strings.NewReader(`{"platform":"linux","arch":"amd64","version":"v0.1.0-rc.6","build":10,"status":"current"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	c, err := link.NewClient(srv.Listener.Addr().String(), "linux", "native", clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.SourcesWithDocker(t.Context(), "needs_permission")
	if _, ok := plan["docker"]; err != nil || !ok || hub.View().Clients[0].Docker != "needs_permission" {
		t.Fatal(plan, err, hub.View())
	}
	disabled = []string{"gateway/docker"}
	if err = cfg.Update(control.Patch{Revision: cfg.View().Revision, Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	plan, err = c.Sources(t.Context())
	if _, ok := plan["docker"]; err != nil || ok {
		t.Fatal("paused source in plan", plan, err)
	}
}
