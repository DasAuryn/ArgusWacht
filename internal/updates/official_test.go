// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package updates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/identity"
	"feuerwache.local/monitor/internal/releasefeed"
)

type assetTransport func(*http.Request) (*http.Response, error)

func (f assetTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func waitPackage(t *testing.T, h *Hub, status string) ClientView {
	t.Helper()
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
		if v := h.View(); len(v.Clients) == 1 && v.Clients[0].PackageStatus == status {
			return v.Clients[0]
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("expected %s, got %+v", status, h.View())
	return ClientView{}
}

func TestOfficialCatalogToNativeClient(t *testing.T) {
	if len(OfficialPublisher()) != ed25519.PublicKeySize {
		t.Fatal("missing embedded client key")
	}
	state, pub := hubCatalog(t)
	path := BinaryPath(filepath.Join(state, "updates"), "linux", "amd64")
	metadata, err := os.ReadFile(path + ".json")
	if err != nil {
		t.Fatal(err)
	}
	const version = "v0.1.0-rc.4"
	const base = releasefeed.AssetBase + version + "/arguswacht-client-linux-amd64"
	cfg, err := control.Open("", nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cert := hubClient(t, cfg, "gateway", "linux")
	web := releasefeed.NewClient()
	var calls atomic.Int32
	web.Transport = assetTransport(func(req *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		data := metadata
		switch req.URL.String() {
		case base + ".json":
		case base:
			data = []byte(hubProgram)
			if n == 2 {
				data[0] ^= 1
			}
		default:
			t.Errorf("unexpected request %s", req.URL)
			return nil, invalid
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})
	root := t.TempDir()
	h := Open(root, cfg)
	h.startCatalog(t.Context(), version, pub, web)
	if h.View().Catalog != "official" || h.View().Ready || calls.Load() != 0 {
		t.Fatal("eager download")
	}
	site := filepath.Join(t.TempDir(), "keys")
	if err = identity.Provision(site, "127.0.0.1", nil); err != nil {
		t.Fatal(err)
	}
	tc, err := identity.Server(filepath.Join(site, "server"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = identity.Dynamic(tc, cfg.Certificates)
	srv.StartTLS()
	defer srv.Close()
	report := Report{Platform: "linux", Arch: "amd64", Version: hubVersion, Status: "current"}
	clientRoot := t.TempDir()
	if err = os.Mkdir(filepath.Join(clientRoot, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	client, err := openNativeClient(clientRoot, srv.Listener.Addr().String(), &tls.Config{RootCAs: tc.ClientCAs, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, report, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.web.CloseIdleConnections()
	stage := func(want bool) {
		t.Helper()
		if staged, err := client.stage(t.Context()); err != nil || staged != want {
			t.Fatalf("stage %t: %v", staged, err)
		}
	}
	stage(false)
	waitPackage(t, h, "failed")
	approve := Change{Operation: "approve", Name: "gateway", Build: 123}
	if h.View().Ready || h.Change(approve) == nil || len(client.record.Publisher) > 0 {
		t.Fatal("corrupt download accepted")
	}
	if err = h.Change(Change{Operation: "refresh"}); err != nil {
		t.Fatal(err)
	}
	if v := waitPackage(t, h, "verified"); v.Status != "available" || v.Available != version || calls.Load() != 4 {
		t.Fatal(v, calls.Load())
	}
	stage(false)
	if !bytes.Equal(client.record.Publisher, pub) || client.record.Active != nil {
		t.Fatal("pin or approval")
	}
	if err = h.Change(approve); err != nil {
		t.Fatal(err)
	}
	stage(true)
	if client.report().Version != version || VerifyBinary(client.path(123), *client.record.Active) != nil {
		t.Fatal("client did not receive approved release")
	}
	stage(false)
	if h.View().Clients[0].Status != "current" {
		t.Fatal(h.View())
	}
	h.ObserveDocker("gateway", []byte("wrong"), "ready")
	h.ObserveDocker("gateway", cert.Leaf.Raw, "invalid")
	if h.View().Clients[0].Docker != "" {
		t.Fatal("untrusted docker report")
	}
	h.ObserveDocker("gateway", cert.Leaf.Raw, "needs_permission")
	if h.View().Clients[0].Docker != "needs_permission" {
		t.Fatal("missing docker report")
	}
	cached := Open(root, cfg)
	cached.startCatalog(t.Context(), version, pub, web)
	report.Version = version
	cached.check("gateway", cert.Leaf.Raw, report)
	if v := waitPackage(t, cached, "verified"); v.Status != "current" || calls.Load() != 4 || cached.Change(approve) == nil {
		t.Fatal("same version or cache", v, calls.Load())
	}
	local := Open(state, cfg)
	local.StartOfficial(t.Context(), version)
	if local.official != nil || local.View().Catalog != "local" || !bytes.Equal(local.publisher, pub) {
		t.Fatal("replaced site key")
	}
	if err = os.Remove(filepath.Join(state, "updates", "publisher.pub")); err != nil {
		t.Fatal(err)
	}
	broken := Open(state, cfg)
	broken.StartOfficial(t.Context(), version)
	if broken.official != nil || broken.View().Catalog != "invalid" {
		t.Fatal("replaced broken site catalog")
	}
}

func TestOfficialReleaseValidation(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "program")
	if err = os.WriteFile(p, []byte(hubProgram), 0600); err != nil {
		t.Fatal(err)
	}
	const version = "v0.1.0-rc.6"
	for _, mode := range []string{"windows", "arm64", "wrong key", "wrong target", "wrong version", "oversize", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			platform, arch := "windows", "amd64"
			target := "windows-amd64.exe"
			if mode == "arm64" {
				platform, arch, target = "linux", "arm64", "linux-arm64"
			}
			r, err := SignRelease(p, platform, arch, version, 123, key)
			if mode == "wrong target" {
				r, err = SignRelease(p, "linux", "amd64", version, 123, key)
			}
			if mode == "wrong version" {
				r, err = SignRelease(p, platform, arch, "v0.1.0-rc.7", 123, key)
			}
			if err != nil {
				t.Fatal(err)
			}
			metadata, _ := json.Marshal(r)
			if mode == "oversize" {
				metadata = []byte(strings.Repeat(" ", 4097))
			}
			o := officialCatalog{version: version, web: releasefeed.NewClient()}
			gets := 0
			o.web.Transport = assetTransport(func(req *http.Request) (*http.Response, error) {
				gets++
				base := releasefeed.AssetBase + version + "/arguswacht-client-" + target
				data := metadata
				if req.URL.String() == base {
					data = []byte(hubProgram)
					if mode == "trailing" {
						data = append(data, 0)
					}
				} else if req.URL.String() != base+".json" {
					t.Fatal(req.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: -1}, nil
			})
			issuer := pub
			if mode == "wrong key" {
				issuer = OfficialPublisher()
			}
			_, err = o.load(t.Context(), t.TempDir(), platform, arch, issuer)
			switch mode {
			case "windows", "arm64":
				if err != nil || gets != 2 {
					t.Fatal(err, gets)
				}
			case "trailing":
				if err == nil || gets != 2 {
					t.Fatal("accepted oversized program")
				}
			default:
				if err == nil || gets != 1 {
					t.Fatal("untrusted metadata requested program", gets)
				}
			}
		})
	}
}
