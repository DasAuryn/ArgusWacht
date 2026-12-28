// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"net/http"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/users"
)

const (
	setupCode = "one-time-setup-code-123"
	claimPath = "/api/claim-owner"
	claimBody = `{"code":"` + setupCode + `","password":"` + testLoginSecret + `","confirmation":"` + testLoginSecret + `"}`
)

func TestFirstOwnerLogin(t *testing.T) {
	site := newLoginConsole(t, users.OpenPending, setupCode)
	page := func() string {
		t.Helper()
		r := accountRequest("GET", "/", "", nil)
		r.Header.Set("Accept", "text/html")
		w := request(site.h, r)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), setupCode) {
			t.Fatal("login page unavailable or exposed the setup secret")
		}
		return w.Body.String()
	}
	setup := page()
	for _, field := range []string{`action="/api/claim-owner"`, "Leitung", "private/admin-password.txt", `autocomplete="one-time-code"`, `name="confirmation"`} {
		if !strings.Contains(setup, field) {
			t.Fatalf("missing setup field %q", field)
		}
	}
	if strings.Count(setup, `autocomplete="new-password"`) != 2 || strings.Contains(setup, `action="/api/login"`) || strings.Contains(setup, "current-password") {
		t.Fatal("expected only the first password form")
	}
	site.check(nil, "GET", "/api/state", "", 401)
	site.check(nil, "POST", "/api/login", `{"username":"Leitung","password":"`+setupCode+`"}`, 401)
	basic := accountRequest("GET", "/api/state", "", nil)
	basic.SetBasicAuth("Leitung", setupCode)
	if request(site.h, basic).Code != 401 {
		t.Fatal("setup code granted Basic access")
	}
	site.check(nil, "POST", claimPath, strings.Replace(claimBody, setupCode, "wrong", 1), 401)
	site.check(nil, "POST", claimPath, strings.Replace(claimBody, testLoginSecret, "mismatched-password", 1), 422)
	site.check(nil, "POST", claimPath, strings.ReplaceAll(claimBody, testLoginSecret, "too-short"), 422)
	site.check(nil, "POST", claimPath, strings.ReplaceAll(claimBody, testLoginSecret, setupCode), 422)
	if site.retired != 0 || page() != setup {
		t.Fatal("failed setup changed the pending account")
	}
	w := site.check(nil, "POST", claimPath, claimBody, 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Value == "" {
		t.Fatal("missing protected owner session")
	}
	state := site.check(cookies[0], "GET", "/api/state", "", 200).Body.String()
	if !strings.Contains(state, `"role":"owner"`) || strings.Contains(state, setupCode) || strings.Contains(w.Body.String(), setupCode) {
		t.Fatal("unexpected session or setup secret in response/logs")
	}
	login := page()
	if !strings.Contains(login, `action="/api/login"`) || strings.Contains(login, claimPath) || strings.Contains(login, "Leitung") {
		t.Fatal("owner setup still visible")
	}
	site.check(nil, "POST", claimPath, strings.ReplaceAll(claimBody, testLoginSecret, "different-owner-passphrase"), 409)
	site.check(nil, "POST", "/api/login", `{"username":"Leitung","password":"`+setupCode+`"}`, 401)
	site.login("Leitung")
	if site.retired != 1 {
		t.Fatalf("setup secret retired %d times", site.retired)
	}
}

func TestFirstOwnerRequestGuards(t *testing.T) {
	site := newLoginConsole(t, users.OpenPending, setupCode)
	site.check(nil, "GET", claimPath, "", 405)
	site.check(nil, "POST", claimPath+"?code=unused", claimBody, 403)
	site.check(nil, "POST", claimPath, "", 415)
	site.check(nil, "POST", claimPath, strings.Repeat("x", 16385), 413)
	site.check(nil, "POST", claimPath, strings.Replace(claimBody, "{", `{"code":"ignored",`, 1), 400)
	site.check(nil, "POST", claimPath, strings.Replace(claimBody, "{", `{"username":"other",`, 1), 400)
	for _, header := range []string{"Origin", "Sec-Fetch-Site", "X-Monitor"} {
		r := accountRequest("POST", claimPath, claimBody, nil)
		r.Header.Set(header, "cross-site")
		if request(site.h, r).Code != 403 {
			t.Fatal("missing protection for", header)
		}
	}
	for range 8 {
		site.check(nil, "POST", claimPath, strings.Replace(claimBody, setupCode, "wrong", 1), 401)
	}
	site.check(nil, "POST", claimPath, claimBody, 429)
	site.check(nil, "POST", "/api/login", `{"username":"Leitung","password":"wrong"}`, 429)
	if site.retired != 0 {
		t.Fatal("blocked request consumed setup code")
	}
}
