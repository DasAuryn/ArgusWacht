// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/serverupdate"
	"feuerwache.local/monitor/internal/users"
)

type testServerUpdater struct {
	status            serverupdate.Status
	checks, approvals int
}

func (u *testServerUpdater) View() serverupdate.Status { return u.status }

func (u *testServerUpdater) Check() error {
	u.checks++
	if u.status.Pending {
		return errors.New("Update läuft bereits")
	}
	u.status.Checking = true
	return nil
}

func (u *testServerUpdater) Approve(version string) error {
	u.approvals++
	if version != u.status.Available {
		return errors.New("Version nicht verfügbar")
	}
	u.status.Pending = true
	return nil
}

func TestServerUpdatesAPI(t *testing.T) {
	const path = "/api/server-update"
	const check = `{"operation":"check"}`
	const approve = `{"operation":"approve","version":"v0.1.0-rc.5"}`
	updater := &testServerUpdater{status: serverupdate.Status{Current: "v0.1.0-rc.4"}}
	handler := func(demo bool, learning Learning) http.Handler {
		t.Helper()
		cfg, err := control.Open("", nil, "", demo)
		if err != nil {
			t.Fatal(err)
		}
		return HandlerWithLearning(nil, cfg, new(Logs), "", adminPassword, slog.Default(), learning, "")
	}
	for _, tc := range []struct {
		h    http.Handler
		want int
	}{
		{handler(false, Learning{}), 404},
		{handler(true, Learning{ServerUpdates: updater}), 404},
		{handler(false, Learning{ServerUpdates: updater}), 403},
	} {
		for _, method := range []string{"GET", "POST"} {
			r := serverPost(approve)
			r.Method, r.URL.Path = method, path
			if got := request(tc.h, r).Code; got != tc.want {
				t.Fatalf("%s without user roles: got %d, want %d", method, got, tc.want)
			}
		}
	}

	store, err := users.Open(filepath.Join(t.TempDir(), "users"), "Leitung", testLoginSecret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	site := &userConsole{t: t, h: handler(false, Learning{Users: store, ServerUpdates: updater})}
	owner := site.login("Leitung")
	for _, role := range []string{"admin", "viewer"} {
		body := fmt.Sprintf(`{"operation":"create","username":"%s1","role":%q,"password":%q}`, role, role, testLoginSecret)
		site.check(owner, "POST", "/api/users", body, 200)
	}
	admin, viewer := site.login("admin1"), site.login("viewer1")
	for _, method := range []string{"GET", "POST"} {
		site.check(nil, method, path, approve, 401)
		site.check(viewer, method, path, approve, 403)
		r := accountRequest(method, path, approve, admin)
		r.Header.Del("X-Monitor")
		if request(site.h, r).Code != 403 {
			t.Fatal("accepted request without marker")
		}
		r.Header.Set("X-Monitor", "1")
		r.Header.Set("Origin", "https://other.invalid")
		if request(site.h, r).Code != 403 {
			t.Fatal("accepted cross-origin request")
		}
	}
	site.check(owner, "DELETE", path, "", 405)
	site.check(owner, "POST", path+"?version=v1.0.0", approve, 403)
	site.check(admin, "POST", path, "", 415)
	site.check(owner, "POST", path, strings.Repeat("x", 1025), 413)
	for _, body := range []string{
		`{"operation":"unknown"}`, `{"operation":"approve"}`, `{"operation":"approve","version":"latest"}`,
		`{"operation":"check","version":null}`, `{"operation":"check","operation":"check"}`,
		`{"operation":"approve","version":"v1.0.0","url":"https://other.invalid"}`,
	} {
		site.check(owner, "POST", path, body, 400)
	}
	if updater.checks != 0 || updater.approvals != 0 {
		t.Fatal("rejected update triggered work")
	}
	verify := func(cookie *http.Cookie, method, body string) {
		t.Helper()
		w := site.check(cookie, method, path, body, 200)
		var got serverupdate.Status
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || got != updater.status {
			t.Fatalf("unexpected server status %s", w.Body.String())
		}
	}
	verify(admin, "GET", "")
	verify(owner, "POST", check)
	updater.status.Checking = false
	updater.status.Checked = "2026-12-28T13:45:00Z"
	updater.status.Available = "v0.1.0-rc.5"
	verify(owner, "GET", "")
	site.check(admin, "POST", path, `{"operation":"approve","version":"v0.1.0-rc.6"}`, 409)
	verify(admin, "POST", approve)
	site.check(admin, "POST", path, check, 409)
	if updater.checks != 2 || updater.approvals != 2 || !updater.status.Pending {
		t.Fatal("unexpected server update actions")
	}
}
