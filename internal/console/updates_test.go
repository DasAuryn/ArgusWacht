// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/behavior"
	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/identity"
	"feuerwache.local/monitor/internal/updates"
	"feuerwache.local/monitor/internal/users"
)

func TestClientUpdatesAPI(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "updates")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "publisher.pub"), pub, 0600); err != nil {
		t.Fatal(err)
	}
	path := updates.BinaryPath(dir, "windows", "amd64")
	if err = os.WriteFile(path, []byte("windows fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	release, err := updates.SignRelease(path, "windows", "amd64", "v0.1.0-rc.4", 123, priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".json", data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.NewCollector("keller")
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.AcceptCollector(1, "keller", "windows", nil, cert.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	hub := updates.Open(state, cfg)
	var logs Logs
	h := HandlerWithLearning(nil, cfg, &logs, "", adminPassword, slog.New(slog.NewJSONHandler(&logs, nil)), Learning{Updates: hub}, "")
	api := func(body string) *http.Request {
		r := serverPost(body)
		r.URL.Path = "/api/updates"
		if body == "" {
			r.Method = "GET"
		}
		return r
	}
	const approve = `{"operation":"approve","name":"keller","build":123}`
	for _, tc := range []struct {
		body, header string
		want         int
	}{
		{"", "X-Monitor", 403},
		{approve, "X-Monitor", 403},
		{approve, "Authorization", 401},
		{approve, "Content-Type", 415},
		{approve, "", 409},
		{`{"operation":"refresh"}`, "", 403},
		{strings.Repeat("x", 1025), "", 413},
		{strings.Replace(approve, `123`, `123,"url":"https://other.invalid"`, 1), "", 400},
		{strings.Replace(approve, `123`, `123,"build":1`, 1), "", 400},
		{strings.Replace(approve, `approve`, `all`, 1), "", 400},
	} {
		r := api(tc.body)
		r.Header.Del(tc.header)
		if w := request(h, r); w.Code != tc.want {
			t.Error("wrong guard", w.Code, tc.want)
		}
	}
	r := api(approve)
	r.Header.Set("Origin", "https://other.invalid")
	if request(h, r).Code != 403 {
		t.Fatal("cross-origin approval")
	}
	unsupported, _ := dashboard(t, false, adminPassword, "")
	demoCfg, _ := control.Open("", nil, "", true)
	demo := HandlerWithLearning(nil, demoCfg, &logs, "", adminPassword, slog.Default(), Learning{Updates: hub}, "")
	if request(unsupported, api("")).Code != 404 || request(demo, api(approve)).Code != 404 {
		t.Fatal("demo or unsupported access")
	}
	check := func(body, status string) {
		t.Helper()
		w := request(h, api(body))
		var v updates.View
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &v) != nil || !v.Ready ||
			v.Catalog != "local" || len(v.Clients) != 1 || v.Clients[0].Name != "keller" || v.Clients[0].Status != status ||
			(status != "unknown" && v.Clients[0].PackageStatus != "verified") {
			t.Fatal("unexpected dashboard state", status, w.Code)
		}
		for _, private := range []string{"signature", "publisher", "client_der", dir, "windows fixture"} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatal("sensitive update data in console")
			}
		}
	}
	check("", "unknown")
	raw, _ := json.Marshal(updates.Report{Platform: "windows", Arch: "amd64", Version: "v0.1.0-rc.3", Status: "current"})
	report := httptest.NewRequest("POST", "https://localhost/v1/updates/check", bytes.NewReader(raw))
	report.Header.Set("Content-Type", "application/json")
	report.TLS.VerifiedChains = [][]*x509.Certificate{{cert.Leaf}}
	if request(hub, report).Code != 200 {
		t.Fatal("missing report")
	}
	check("", "available")
	check(approve, "pending")
	check(strings.Replace(approve, "approve", "cancel", 1), "available")
	if cfg.Enabled("keller", "") || cfg.View().Revision != 2 {
		t.Fatal("update approval changed monitoring settings")
	}
}

func TestClientPackageRefresh(t *testing.T) {
	const path = "/api/updates"
	const refresh = `{"operation":"refresh"}`
	store, err := users.Open(filepath.Join(t.TempDir(), "users"), "Leitung", testLoginSecret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	// No reports, so no client package can be downloaded during this test.
	hub := updates.Open(t.TempDir(), cfg)
	hub.StartOfficial(t.Context(), "v0.1.0-rc.5")
	h := HandlerWithLearning(nil, cfg, new(Logs), "", "", slog.Default(), Learning{Users: store, Updates: hub}, "")
	site := &userConsole{t: t, h: h}
	owner := site.login("Leitung")
	for _, role := range []string{"admin", "viewer"} {
		body := fmt.Sprintf(`{"operation":"create","username":"%s1","role":%q,"password":%q}`, role, role, testLoginSecret)
		site.check(owner, "POST", "/api/users", body, 200)
	}
	admin, viewer := site.login("admin1"), site.login("viewer1")
	site.check(nil, "POST", path, refresh, 401)
	site.check(viewer, "POST", path, refresh, 403)
	site.check(owner, "POST", path+"?name=keller", refresh, 403)
	for _, invalid := range []string{
		`{"operation":"refresh","name":"keller"}`, `{"operation":"refresh","build":0}`,
		`{"operation":"refresh","url":"https://other.invalid"}`, `{"operation":"refresh","operation":"approve"}`,
	} {
		site.check(admin, "POST", path, invalid, 400)
	}
	r := accountRequest("POST", path, refresh, owner)
	r.Header.Set("Origin", "https://other.invalid")
	if request(h, r).Code != 403 {
		t.Fatal("cross-origin package refresh")
	}
	for _, account := range []*http.Cookie{owner, admin} {
		w := site.check(account, "POST", path, refresh, 200)
		var data updates.View
		if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Catalog != "official" || data.Ready || len(data.Clients) != 0 {
			t.Fatal("refresh must not imply a verified package or client approval")
		}
	}
}

func TestDockerClientFeedback(t *testing.T) {
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.NewCollector("leitstelle")
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.AcceptCollector(1, "leitstelle", "linux", nil, cert.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	profiles, err := behavior.Open("")
	if err != nil {
		t.Fatal(err)
	}
	hub := updates.Open(t.TempDir(), cfg)
	h := HandlerWithLearning(nil, cfg, new(Logs), "", adminPassword, slog.Default(), Learning{Store: profiles, Updates: hub}, "")
	activate := serverPost(`{"revision":2,"disabled":[]}`)
	activate.URL.Path = "/api/settings"
	if request(h, activate).Code != 200 {
		t.Fatal("could not enable client")
	}
	enable := serverPost(`{"revision":3,"operation":"enable_source","server":{"name":"leitstelle"},"source":"docker"}`)
	if request(h, enable).Code != 200 || !cfg.Enabled("leitstelle", "docker") {
		t.Fatal("coupled Linux client requires Docker in the service inventory")
	}
	raw, _ := json.Marshal(updates.Report{Platform: "linux", Arch: "arm64", Version: "v0.1.0-rc.5", Status: "current"})
	report := httptest.NewRequest("POST", "https://localhost/v1/updates/check", bytes.NewReader(raw))
	report.Header.Set("Content-Type", "application/json")
	report.TLS.VerifiedChains = [][]*x509.Certificate{{cert.Leaf}}
	if request(hub, report).Code != 200 {
		t.Fatal("missing client report")
	}
	for _, status := range []string{"", "needs_permission", "missing_engine", "waiting", "starting", "error", "ready"} {
		if status != "" {
			hub.ObserveDocker("leitstelle", cert.Leaf.Raw, status)
		}
		r := serverPost("")
		r.Method, r.URL.Path = "GET", "/api/updates"
		w := request(h, r)
		var data updates.View
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Clients) != 1 || data.Clients[0].Docker != status {
			t.Fatalf("Docker status must reflect the client's report %q", status)
		}
	}
}
