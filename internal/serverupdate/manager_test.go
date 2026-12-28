// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package serverupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"feuerwache.local/monitor/internal/releasefeed"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func waitStatus(t *testing.T, m *Manager, finished func(Status) bool) Status {
	t.Helper()
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
		s := m.View()
		if finished(s) {
			return s
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("status timed out: %+v", m.View())
	return Status{}
}

func TestSignedServerUpdateRequiresApproval(t *testing.T) {
	for _, mode := range []string{"valid", "tampered", "bad signature", "withdrawn", "stable", "old", "offline"} {
		t.Run(mode, func(t *testing.T) {
			s := testSupervisor(t)
			const next = "v1.0.0-rc.10"
			program := []byte("signed worker")
			path := filepath.Join(t.TempDir(), "worker")
			if err := os.WriteFile(path, program, 0700); err != nil {
				t.Fatal(err)
			}
			r, err := Sign(path, runtime.GOOS, runtime.GOARCH, next, s.key)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "bad signature" {
				r.Signature[0] ^= 1
			}
			meta, _ := json.Marshal(r)
			current := "v1.0.0-rc.3"
			if mode == "stable" {
				current = "v0.9.9"
			}
			if mode == "old" {
				current = "v1.0.0-rc.11"
			}
			var stop, downloads, lookups atomic.Int32
			m, err := Open(t.Context(), s.root, current, func() { stop.Add(1) })
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			base := releasefeed.AssetBase + next + "/" + assetName()
			m.web.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method != "GET" || req.Header.Get("Authorization") != "" || req.Body != nil {
					t.Error("unexpected request")
				}
				var data []byte
				switch req.URL.String() {
				case releasefeed.FeedURL:
					if mode == "offline" {
						return nil, errors.New("offline")
					}
					data = []byte(`[{"tag_name":"v9.0.0","draft":true},{"tag_name":"../v2"},{"tag_name":"v1.0.0-rc.10","prerelease":true},{"tag_name":"v1.0.0-rc.9"}]`)
				case base + ".json":
					if lookups.Add(1) > 1 && mode == "withdrawn" {
						return nil, errors.New("withdrawn")
					}
					data = meta
				case base:
					downloads.Add(1)
					data = program
					if mode == "tampered" {
						data = bytes.Repeat([]byte{0}, len(data))
					}
				default:
					t.Errorf("unexpected request %s", req.URL)
					return nil, invalidRelease
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
			})
			if m.Approve(next) == nil {
				t.Fatal("unseen release accepted")
			}
			m.Start()
			status := waitStatus(t, m, func(s Status) bool { return s.Checked != "" || s.Error != "" })
			if downloads.Load() != 0 || stop.Load() != 0 || m.Approve(current) == nil || m.Approve("v1.0.0-rc.9") == nil {
				t.Fatal("implicit or wrong approval")
			}
			switch mode {
			case "bad signature", "offline":
				if status.Error == "" || status.Available != "" || m.Approve(next) == nil {
					t.Fatal(status)
				}
				return
			case "stable", "old":
				if status.Error != "" || status.Available != "" || m.Approve(next) == nil {
					t.Fatal(status)
				}
				return
			}
			if status.Available != next || m.Approve(next) != nil {
				t.Fatal(status)
			}
			if mode == "valid" {
				waitStatus(t, m, func(Status) bool { return stop.Load() > 0 })
				if downloads.Load() != 1 || stop.Load() != 1 || m.Check() == nil || m.Approve(next) == nil {
					t.Fatal("approval was not exclusive")
				}
				s.expect("pending", next)
				s.expect("active", "")
			} else {
				waitStatus(t, m, func(s Status) bool { return !s.Pending && s.Error != "" })
				if stop.Load() != 0 {
					t.Fatal("failed download stopped running server")
				}
				s.expect("pending", "")
			}
		})
	}
}

func TestServerUpdateRedirectPolicy(t *testing.T) {
	for _, raw := range []string{"https://release-assets.githubusercontent.com/asset", "https://github.com.evil.example/site", "http://github.com/file", "https://test@github.com", "https://127.0.0.1/"} {
		req, err := http.NewRequest("GET", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (releasefeed.NewClient().CheckRedirect(req, nil) == nil) != strings.HasPrefix(raw, "https://release-assets.") || releasefeed.NewClient().CheckRedirect(req, make([]*http.Request, 4)) == nil {
			t.Fatal(raw)
		}
	}
}

func TestReleaseTargetIntegrity(t *testing.T) {
	s := testSupervisor(t)
	release := s.stage("pending", "v1.2.3")
	for _, edit := range []func(*Release){
		func(r *Release) { r.Platform = "other" }, func(r *Release) { r.Arch = "other" },
		func(r *Release) { r.Size++ }, func(r *Release) { r.Version = "v1.2.4" }, func(r *Release) { r.SHA256 = strings.Repeat("a", 64) },
	} {
		changed := release
		edit(&changed)
		if Verify(changed, runtime.GOOS, runtime.GOARCH) == nil {
			t.Fatal("accepted altered metadata")
		}
	}
}
